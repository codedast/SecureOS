use core::fmt::{self, Write};

use super::{local_ip, log, reply_to, send_ipv4, sum};

const PROTOCOL: u8 = 6;
const MIN_HEADER: usize = 20;
const MAX_SEGMENT: usize = 1480;
const PSEUDO_HEADER: usize = 12;

const FIN: u8 = 0x01;
const SYN: u8 = 0x02;
const RST: u8 = 0x04;
const PSH: u8 = 0x08;
const ACK: u8 = 0x10;

const CONNECTIONS: usize = 4;
const PER_BADGE: usize = 2;
const RX_CAPACITY: usize = 8192;
const TX_CAPACITY: usize = 480;
const READ_LIMIT: usize = 590;

const FIRST_PORT: u16 = 49152;
const LAST_PORT: u16 = 65000;
const INITIAL_RTO: u64 = 2000;
const MAX_RTO: u64 = 32000;
const MAX_RETRIES: u8 = 6;
const CLOSE_TICKS: u64 = 20000;
const ORPHAN_TICKS: u64 = 50_000_000;

#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    Free,
    SynSent,
    Open,
}

struct Timer {
    since: u64,
    rto: u64,
    retries: u8,
}

impl Timer {
    const fn new(now: u64) -> Self {
        Self {
            since: now,
            rto: INITIAL_RTO,
            retries: 0,
        }
    }
}

struct Connection {
    state: State,
    badge: u64,
    remote_ip: [u8; 4],
    remote_port: u16,
    local_port: u16,
    snd_una: u32,
    snd_nxt: u32,
    rcv_nxt: u32,
    rx_head: usize,
    rx_len: usize,
    tx_len: usize,
    tx_end: u32,
    read_pending: bool,
    ack_pending: bool,
    peer_closed: bool,
    fin_sent: bool,
    closing_since: Option<u64>,
    finished_since: Option<u64>,
    timer: Timer,
}

impl Connection {
    const EMPTY: Self = Self {
        state: State::Free,
        badge: 0,
        remote_ip: [0; 4],
        remote_port: 0,
        local_port: 0,
        snd_una: 0,
        snd_nxt: 0,
        rcv_nxt: 0,
        rx_head: 0,
        rx_len: 0,
        tx_len: 0,
        tx_end: 0,
        read_pending: false,
        ack_pending: false,
        peer_closed: false,
        fin_sent: false,
        closing_since: None,
        finished_since: None,
        timer: Timer::new(0),
    };

    fn window(&self) -> usize {
        RX_CAPACITY - self.rx_len
    }

    fn outstanding(&self) -> bool {
        self.snd_una != self.snd_nxt
    }
}

struct Slot {
    conn: Connection,
    rx: [u8; RX_CAPACITY],
    tx: [u8; TX_CAPACITY],
}

impl Slot {
    const EMPTY: Self = Self {
        conn: Connection::EMPTY,
        rx: [0; RX_CAPACITY],
        tx: [0; TX_CAPACITY],
    };

    fn send_ack(&mut self) {
        self.conn.ack_pending = !send_segment(&self.conn, self.conn.snd_nxt, ACK, &[]);
    }

    fn send_data(&self) {
        let start = self.conn.tx_end.wrapping_sub(self.conn.tx_len as u32);
        let offset = self.conn.snd_una.wrapping_sub(start) as usize;
        if offset < self.conn.tx_len {
            send_segment(
                &self.conn,
                self.conn.snd_una,
                PSH | ACK,
                &self.tx[offset..self.conn.tx_len],
            );
        }
    }

    fn send_fin(&self) {
        send_segment(&self.conn, self.conn.snd_nxt.wrapping_sub(1), FIN | ACK, &[]);
    }

    fn start_fin(&mut self, now: u64) {
        if self.conn.fin_sent {
            return;
        }
        if !self.conn.outstanding() {
            self.conn.timer = Timer::new(now);
        }
        self.conn.fin_sent = true;
        self.conn.snd_nxt = self.conn.snd_nxt.wrapping_add(1);
        self.send_fin();
    }

    fn accept_ack(&mut self, ack: u32, now: u64) {
        if !seq_after(ack, self.conn.snd_una) {
            return;
        }
        self.conn.snd_una = ack;
        self.conn.timer = Timer::new(now);

        if self.conn.tx_len != 0 && !seq_after(self.conn.tx_end, ack) {
            let count = (self.conn.tx_len as u16).to_le_bytes();
            self.conn.tx_len = 0;
            if self.conn.closing_since.is_none() {
                reply_to(self.conn.badge, &[b'O', count[0], count[1]]);
            }
        }
    }

    fn receive(&mut self, seq: u32, data: &[u8], fin: bool) {
        if self.conn.peer_closed || seq_after(seq, self.conn.rcv_nxt) {
            return;
        }

        let skip = self.conn.rcv_nxt.wrapping_sub(seq) as usize;
        if skip > data.len() {
            return;
        }

        let window = self.conn.window();
        let count = (data.len() - skip).min(window);
        if self.conn.closing_since.is_none() {
            let tail = (self.conn.rx_head + self.conn.rx_len) % RX_CAPACITY;
            let first = count.min(RX_CAPACITY - tail);
            self.rx[tail..tail + first].copy_from_slice(&data[skip..skip + first]);
            self.rx[..count - first].copy_from_slice(&data[skip + first..skip + count]);
            self.conn.rx_len += count;
        }
        self.conn.rcv_nxt = self.conn.rcv_nxt.wrapping_add(count as u32);

        if fin && skip + count == data.len() && count < window {
            self.conn.rcv_nxt = self.conn.rcv_nxt.wrapping_add(1);
            self.conn.peer_closed = true;
        }
    }

    // Returns whether the receive window grew.
    fn deliver_read(&mut self) -> bool {
        if !self.conn.read_pending {
            return false;
        }

        let count = self.conn.rx_len.min(READ_LIMIT);
        if count == 0 {
            if self.conn.peer_closed {
                self.conn.read_pending = false;
                reply_to(self.conn.badge, &[b'F']);
            }
            return false;
        }

        let mut reply = [0u8; READ_LIMIT + 1];
        reply[0] = b'O';
        let head = self.conn.rx_head;
        let first = count.min(RX_CAPACITY - head);
        reply[1..1 + first].copy_from_slice(&self.rx[head..head + first]);
        reply[1 + first..1 + count].copy_from_slice(&self.rx[..count - first]);
        self.conn.read_pending = false;

        if reply_to(self.conn.badge, &reply[..1 + count]) {
            self.conn.rx_head = (head + count) % RX_CAPACITY;
            self.conn.rx_len -= count;
            return true;
        }
        false
    }

    fn update_close(&mut self, now: u64) {
        // After peer EOF, finish the write side once any pending send is acknowledged.
        if self.conn.peer_closed && self.conn.tx_len == 0 {
            self.start_fin(now);
        }
        if self.conn.peer_closed && self.conn.fin_sent && !self.conn.outstanding() {
            if self.conn.closing_since.is_some() {
                self.free();
            } else if self.conn.finished_since.is_none() {
                self.conn.finished_since = Some(now);
            }
        }
    }

    fn fail_pending_io(&mut self, send_error: &str) {
        if self.conn.read_pending {
            self.conn.read_pending = false;
            error(self.conn.badge, "connection closed");
        }
        if self.conn.tx_len != 0 && self.conn.closing_since.is_none() {
            error(self.conn.badge, send_error);
        }
    }

    fn abort(&mut self, reason: &str) {
        if self.conn.state == State::SynSent {
            error(self.conn.badge, reason);
        } else {
            self.fail_pending_io(reason);
        }
        self.free();
    }

    fn free(&mut self) {
        if self.conn.state == State::Open {
            let mut line = LogLine::new();
            let _ = write!(line, "[net] tcp: connection to ");
            write_endpoint(&mut line, self.conn.remote_ip, self.conn.remote_port);
            let _ = writeln!(line, " closed");
            line.emit();
        }
        self.conn = Connection::EMPTY;
    }

    fn poll(&mut self, now: u64) {
        if self.conn.state == State::Free {
            return;
        }

        if let Some(since) = self.conn.closing_since {
            if now.wrapping_sub(since) >= CLOSE_TICKS {
                send_segment(&self.conn, self.conn.snd_nxt, RST, &[]);
                self.free();
                return;
            }
        }

        // Both sides closed but the app has not sent 'X': keep the slot so it can
        // still read the remaining data and the end-of-stream, and only reclaim
        // it from an app that abandoned it.
        if let Some(since) = self.conn.finished_since {
            if now.wrapping_sub(since) >= ORPHAN_TICKS {
                self.free();
                return;
            }
        }

        if self.conn.ack_pending {
            self.send_ack();
        }

        if !self.conn.outstanding()
            || now.wrapping_sub(self.conn.timer.since) < self.conn.timer.rto
        {
            return;
        }

        if self.conn.timer.retries == MAX_RETRIES {
            send_segment(&self.conn, self.conn.snd_nxt, RST, &[]);
            self.abort("timed out");
            return;
        }

        self.conn.timer.since = now;
        self.conn.timer.retries += 1;
        self.conn.timer.rto = (self.conn.timer.rto * 2).min(MAX_RTO);

        if self.conn.state == State::SynSent {
            send_segment(&self.conn, self.conn.snd_una, SYN, &[]);
        } else {
            if self.conn.tx_len != 0 {
                self.send_data();
            }
            if self.conn.fin_sent {
                self.send_fin();
            }
        }
    }
}

struct Tcp {
    tick: u64,
    next_port: Option<u16>,
    slots: [Slot; CONNECTIONS],
}

impl Tcp {
    fn allocate_port(&mut self) -> u16 {
        let mut port = self
            .next_port
            .unwrap_or(FIRST_PORT + (self.tick % 1000) as u16);
        loop {
            let candidate = port;
            port = if port == LAST_PORT {
                FIRST_PORT
            } else {
                port + 1
            };
            if self
                .slots
                .iter()
                .all(|slot| slot.conn.state == State::Free || slot.conn.local_port != candidate)
            {
                self.next_port = Some(port);
                return candidate;
            }
        }
    }

    fn connect(&mut self, badge: u64, ip: [u8; 4], port: u16) {
        if !allowed(badge, ip, port) {
            let mut line = LogLine::new();
            let _ = write!(
                line,
                "[net] firewall blocked connection from app {} to ",
                badge
            );
            write_endpoint(&mut line, ip, port);
            let _ = writeln!(line);
            line.emit();
            error(badge, "blocked by firewall");
            return;
        }

        let owned = self
            .slots
            .iter()
            .filter(|slot| slot.conn.state != State::Free && slot.conn.badge == badge)
            .count();
        if owned >= PER_BADGE {
            error(badge, "too many connections");
            return;
        }
        let Some(index) = self.slots.iter().position(|slot| slot.conn.state == State::Free) else {
            error(badge, "too many connections");
            return;
        };

        let local_port = self.allocate_port();
        // This ISN is predictable and is not cryptographically random.
        let isn = (self.tick as u32).wrapping_mul(2654435761) ^ (u32::from(local_port) << 16);
        let conn = &mut self.slots[index].conn;
        *conn = Connection {
            state: State::SynSent,
            badge,
            remote_ip: ip,
            remote_port: port,
            local_port,
            snd_una: isn,
            snd_nxt: isn.wrapping_add(1),
            timer: Timer::new(self.tick),
            ..Connection::EMPTY
        };
        send_segment(conn, isn, SYN, &[]);
    }
}

static mut TCP: Tcp = Tcp {
    tick: 0,
    next_port: None,
    slots: [const { Slot::EMPTY }; CONNECTIONS],
};

fn tcp() -> &'static mut Tcp {
    // SAFETY: The driver is single-threaded and never re-enters this module.
    // Each entry point calls tcp() once and keeps the reference local to that call.
    unsafe { &mut *core::ptr::addr_of_mut!(TCP) }
}

fn allowed(badge: u64, ip: [u8; 4], port: u16) -> bool {
    ip == [10, 0, 2, 2] && (badge == 1 || (badge == 2 && matches!(port, 11434 | 8080)))
}

fn seq_after(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) > 0
}

fn seq_in_window(conn: &Connection, seq: u32) -> bool {
    let offset = seq.wrapping_sub(conn.rcv_nxt);
    if conn.window() == 0 {
        offset == 0
    } else {
        offset < conn.window() as u32
    }
}

fn segment_in_window(conn: &Connection, seq: u32, span: usize) -> bool {
    if span == 0 {
        return seq_in_window(conn, seq);
    }
    let window = conn.window();
    if window == 0 {
        return false;
    }
    let offset = seq.wrapping_sub(conn.rcv_nxt) as i32;
    if offset < 0 {
        // The segment can overlap the left edge even when its first byte is old.
        offset > -(span as i32)
    } else {
        (offset as usize) < window
    }
}

fn pseudo_header(src: [u8; 4], dst: [u8; 4], len: usize) -> [u8; PSEUDO_HEADER] {
    let [hi, lo] = (len as u16).to_be_bytes();
    [
        src[0], src[1], src[2], src[3], dst[0], dst[1], dst[2], dst[3], 0, PROTOCOL, hi, lo,
    ]
}

fn checksum_valid(src: [u8; 4], segment: &[u8]) -> bool {
    let mut buffer = [0u8; PSEUDO_HEADER + MAX_SEGMENT];
    let end = PSEUDO_HEADER + segment.len();
    buffer[..PSEUDO_HEADER].copy_from_slice(&pseudo_header(src, local_ip(), segment.len()));
    buffer[PSEUDO_HEADER..end].copy_from_slice(segment);
    sum(&buffer[..end]) == 0
}

fn send_segment(conn: &Connection, seq: u32, flags: u8, data: &[u8]) -> bool {
    let mut buffer = [0u8; PSEUDO_HEADER + MIN_HEADER + 4 + TX_CAPACITY];
    let header_len = if flags & SYN != 0 {
        MIN_HEADER + 4
    } else {
        MIN_HEADER
    };
    let len = header_len + data.len();
    let end = PSEUDO_HEADER + len;
    buffer[..PSEUDO_HEADER].copy_from_slice(&pseudo_header(local_ip(), conn.remote_ip, len));

    let segment = &mut buffer[PSEUDO_HEADER..end];
    segment[0..2].copy_from_slice(&conn.local_port.to_be_bytes());
    segment[2..4].copy_from_slice(&conn.remote_port.to_be_bytes());
    segment[4..8].copy_from_slice(&seq.to_be_bytes());
    if flags & ACK != 0 {
        segment[8..12].copy_from_slice(&conn.rcv_nxt.to_be_bytes());
    }
    segment[12] = ((header_len / 4) as u8) << 4;
    segment[13] = flags;
    if flags & RST == 0 {
        segment[14..16].copy_from_slice(&(conn.window() as u16).to_be_bytes());
    }
    if flags & SYN != 0 {
        segment[MIN_HEADER..header_len].copy_from_slice(&[2, 4, 0x05, 0xb4]);
    }
    segment[header_len..].copy_from_slice(data);

    let checksum = sum(&buffer[..end]).to_be_bytes();
    buffer[PSEUDO_HEADER + 16..PSEUDO_HEADER + 18].copy_from_slice(&checksum);
    send_ipv4(conn.remote_ip, PROTOCOL, &buffer[PSEUDO_HEADER..end])
}

fn error(badge: u64, message: &str) {
    let mut reply = [0u8; 600];
    let bytes = message.as_bytes();
    let len = bytes.len().min(reply.len() - 1);
    reply[0] = b'E';
    reply[1..1 + len].copy_from_slice(&bytes[..len]);
    reply_to(badge, &reply[..1 + len]);
}

struct LogLine {
    bytes: [u8; 128],
    len: usize,
}

impl LogLine {
    fn new() -> Self {
        Self {
            bytes: [0; 128],
            len: 0,
        }
    }

    fn emit(&self) {
        if let Ok(text) = core::str::from_utf8(&self.bytes[..self.len]) {
            log(text);
        }
    }
}

impl Write for LogLine {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        if text.len() > self.bytes.len() - self.len {
            return Err(fmt::Error);
        }
        let end = self.len + text.len();
        self.bytes[self.len..end].copy_from_slice(text.as_bytes());
        self.len = end;
        Ok(())
    }
}

fn write_endpoint(line: &mut LogLine, ip: [u8; 4], port: u16) {
    let _ = write!(line, "{}.{}.{}.{}:{}", ip[0], ip[1], ip[2], ip[3], port);
}

pub fn input(src_ip: [u8; 4], segment: &[u8]) {
    if !(MIN_HEADER..=MAX_SEGMENT).contains(&segment.len()) {
        return;
    }
    let header_len = usize::from(segment[12] >> 4) * 4;
    if !(MIN_HEADER..=segment.len()).contains(&header_len) {
        return;
    }

    let src_port = u16::from_be_bytes([segment[0], segment[1]]);
    let dst_port = u16::from_be_bytes([segment[2], segment[3]]);
    let tcp = tcp();
    let now = tcp.tick;
    let Some((index, slot)) = tcp.slots.iter_mut().enumerate().find(|(_, slot)| {
        let conn = &slot.conn;
        conn.state != State::Free
            && conn.local_port == dst_port
            && conn.remote_port == src_port
            && conn.remote_ip == src_ip
    }) else {
        return;
    };

    if !checksum_valid(src_ip, segment) {
        return;
    }

    let seq = u32::from_be_bytes([segment[4], segment[5], segment[6], segment[7]]);
    let ack = u32::from_be_bytes([segment[8], segment[9], segment[10], segment[11]]);
    let flags = segment[13];
    let data = &segment[header_len..];
    let fin = flags & FIN != 0;

    if slot.conn.state == State::SynSent {
        if flags & ACK == 0 || ack != slot.conn.snd_nxt {
            return;
        }
        if flags & RST != 0 {
            slot.abort("connection refused");
            return;
        }
        if flags & SYN == 0 || fin {
            return;
        }

        slot.conn.snd_una = ack;
        slot.conn.rcv_nxt = seq.wrapping_add(1);
        slot.receive(slot.conn.rcv_nxt, data, false);
        slot.send_ack();
        slot.conn.state = State::Open;

        let mut line = LogLine::new();
        let _ = write!(line, "[net] tcp: app {} connected to ", slot.conn.badge);
        write_endpoint(&mut line, src_ip, src_port);
        let _ = writeln!(line);
        line.emit();
        reply_to(slot.conn.badge, &[b'O', (index + 1) as u8]);
        return;
    }

    if flags & RST != 0 {
        if seq_in_window(&slot.conn, seq) {
            slot.abort("connection closed");
        }
        return;
    }

    let has_data_or_fin = !data.is_empty() || fin;
    let span = data.len() + usize::from(fin);
    if flags & SYN != 0
        || !segment_in_window(&slot.conn, seq, span)
        || flags & ACK == 0
        || seq_after(ack, slot.conn.snd_nxt)
    {
        if has_data_or_fin || flags & (SYN | ACK) != 0 {
            slot.send_ack();
        }
        return;
    }

    slot.accept_ack(ack, now);
    if has_data_or_fin {
        slot.receive(seq, data, fin);
        slot.deliver_read();
        slot.send_ack();
    }
    slot.update_close(now);
}

pub fn request(badge: u64, msg: &[u8]) {
    let tcp = tcp();
    let (op, id) = match msg {
        [b'C', a, b, c, d, hi, lo] => {
            tcp.connect(badge, [*a, *b, *c, *d], u16::from_be_bytes([*hi, *lo]));
            return;
        }
        [b'S', id, data @ ..] if (1..=TX_CAPACITY).contains(&data.len()) => (b'S', *id),
        [b'R', id] => (b'R', *id),
        [b'X', id] => (b'X', *id),
        _ => {
            error(badge, "bad request");
            return;
        }
    };

    let Some(slot) = id
        .checked_sub(1)
        .and_then(|index| tcp.slots.get_mut(usize::from(index)))
        .filter(|slot| slot.conn.state != State::Free && slot.conn.badge == badge)
    else {
        error(badge, "no such connection");
        return;
    };

    let now = tcp.tick;
    match op {
        b'S' => {
            if slot.conn.state != State::Open
                || slot.conn.closing_since.is_some()
                || slot.conn.fin_sent
            {
                error(badge, "connection closed");
            } else if slot.conn.tx_len != 0 {
                error(badge, "busy");
            } else {
                let data = &msg[2..];
                slot.tx[..data.len()].copy_from_slice(data);
                slot.conn.tx_len = data.len();
                slot.conn.tx_end = slot.conn.snd_nxt.wrapping_add(data.len() as u32);
                slot.conn.snd_nxt = slot.conn.tx_end;
                slot.conn.timer = Timer::new(now);
                slot.send_data();
            }
        }
        b'R' => {
            if slot.conn.state != State::Open || slot.conn.closing_since.is_some() {
                error(badge, "connection closed");
            } else if slot.conn.read_pending {
                error(badge, "busy");
            } else {
                slot.conn.read_pending = true;
                if slot.deliver_read() {
                    slot.send_ack();
                }
            }
        }
        b'X' => {
            reply_to(badge, &[b'O']);
            if slot.conn.state == State::SynSent {
                slot.abort("connection refused");
            } else if slot.conn.closing_since.is_none() {
                slot.fail_pending_io("connection closed");
                slot.conn.closing_since = Some(now);
                let window_grew = slot.conn.rx_len != 0;
                slot.conn.rx_len = 0;

                // Keep canceled send bytes until TCP acknowledges them. FIN follows
                // those bytes in sequence space even if it reaches the peer first.
                if slot.conn.fin_sent {
                    if window_grew {
                        slot.send_ack();
                    }
                } else {
                    slot.start_fin(now);
                }
                slot.update_close(now);
            }
        }
        _ => error(badge, "bad request"),
    }
}

pub fn poll() {
    let tcp = tcp();
    tcp.tick = tcp.tick.wrapping_add(1);
    let now = tcp.tick;
    for slot in &mut tcp.slots {
        slot.poll(now);
    }
}
