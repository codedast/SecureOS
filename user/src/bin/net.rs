#![no_std]
#![no_main]

use core::{fmt::Write, ptr::{read_volatile, write_volatile}};
use user::{cap_info, dma_map, port_in32, port_out32, print, yield_now};

const IO_CAP: u64 = 0;
const DMA_CAP: u64 = 1;
const DISPLAY_CAP: u64 = 2;
/// h3: socket requests from apps (the kernel badge says which app).
const SOCKET_IN: u64 = 3;
/// h4: replies to the Terminal (client badge 1).
const SHELL_REPLY: u64 = 4;
/// h5: replies to the AI assistant (client badge 2).
const ASSISTANT_REPLY: u64 = 5;

#[path = "net/tcp.rs"]
mod tcp;
const IP: [u8; 4] = [10, 0, 2, 15];
const GW: [u8; 4] = [10, 0, 2, 2];
const RX_DESC: usize = 32;
const TX_DESC: usize = 16;
const RX_BUF: u64 = 0x4000_1800_0000;
const TX_BUF: u64 = 0x4000_1a00_0000;
const PAGE: u64 = 4096;
const BSIZE: usize = 2048;

#[repr(C)]
#[derive(Clone, Copy)]
struct RxDesc { addr: u64, len: u16, csum: u16, status: u8, errors: u8, special: u16 }
#[repr(C)]
#[derive(Clone, Copy)]
struct TxDesc { addr: u64, len: u16, cso: u8, cmd: u8, status: u8, css: u8, special: u16 }

static mut MAC: [u8; 6] = [0; 6];
/// I/O base of the NIC, learned from our own IoPort capability at start.
static mut IO_BASE: u64 = 0;
static mut ARP: [([u8; 4], [u8; 6]); 8] = [([0; 4], [0; 6]); 8];
static mut ARP_NEXT: usize = 0;
static mut RX_INDEX: usize = 0;
static mut TX_INDEX: usize = 0;
static mut RX_DESC_PHYS: u64 = 0;
static mut TX_DESC_PHYS: u64 = 0;
static mut TX_PHYS: [u64; TX_DESC] = [0; TX_DESC];
static mut DROPS: u32 = 0;
static mut PING_SEQ: u16 = 0;
static mut PING_SENT: bool = false;
static mut PING_ID: u16 = 0x534f;

fn reg_read(offset: u32) -> u32 {
    // SAFETY: single-threaded driver; IO_BASE is written once at start.
    let base = unsafe { IO_BASE };
    let _ = port_out32(IO_CAP, base, offset as u64);
    port_in32(IO_CAP, base + 4).unwrap_or(0) as u32
}
fn reg_write(offset: u32, value: u32) {
    // SAFETY: single-threaded driver; IO_BASE is written once at start.
    let base = unsafe { IO_BASE };
    let _ = port_out32(IO_CAP, base, offset as u64);
    let _ = port_out32(IO_CAP, base + 4, value as u64);
}
fn dma(address: u64) -> Option<u64> { dma_map(DMA_CAP, address).ok() }
fn vaddr(address: u64) -> *mut u8 { address as *mut u8 }

fn drop_packet() {
    // SAFETY: The driver is single-threaded and owns this counter.
    unsafe {
        DROPS = DROPS.saturating_add(1);
        if DROPS % 20 == 0 {
            let mut text = Text::new();
            let _ = write!(text, "[net] firewall dropped {} packets\n", DROPS);
            let _ = print(DISPLAY_CAP, text.as_str());
        }
    }
}

struct Text { data: [u8; 160], len: usize }
impl Text {
    const fn new() -> Self { Self { data: [0; 160], len: 0 } }
    fn as_str(&self) -> &str { core::str::from_utf8(&self.data[..self.len]).unwrap_or("") }
}
impl Write for Text {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        let n = core::cmp::min(s.len(), self.data.len() - self.len);
        self.data[self.len..self.len + n].copy_from_slice(&s.as_bytes()[..n]);
        self.len += n;
        Ok(())
    }
}

fn sum(data: &[u8]) -> u16 {
    let mut acc = 0u32;
    let mut chunks = data.chunks_exact(2);
    for pair in &mut chunks { acc += u16::from_be_bytes([pair[0], pair[1]]) as u32; }
    if let Some(&last) = chunks.remainder().first() { acc += (last as u32) << 8; }
    while acc >> 16 != 0 { acc = (acc & 0xffff) + (acc >> 16); }
    !(acc as u16)
}

fn cache(ip: [u8; 4], mac: [u8; 6]) {
    // SAFETY: The single-threaded network driver exclusively owns its cache.
    unsafe {
        let slot = ARP.iter().position(|(known, _)| *known == ip)
            .unwrap_or_else(|| { let n = ARP_NEXT; ARP_NEXT = (ARP_NEXT + 1) % 8; n });
        ARP[slot] = (ip, mac);
    }
}

fn lookup(ip: [u8; 4]) -> Option<[u8; 6]> {
    // SAFETY: The single-threaded network driver exclusively owns its cache.
    unsafe { ARP.iter().find(|(known, _)| *known == ip).map(|(_, mac)| *mac) }
}

fn send_frame(frame: &[u8]) {
    // SAFETY: The driver owns the mapped TX descriptor page and buffers.
    unsafe {
        let index = TX_INDEX;
        let desc = (TX_BUF as *mut TxDesc).add(index);
        let mut spin = 0usize;
        while read_volatile(core::ptr::addr_of!((*desc).status)) & 1 == 0 && spin < 100_000 { spin += 1; }
        if read_volatile(core::ptr::addr_of!((*desc).status)) & 1 == 0 { return; }
        let len = core::cmp::min(frame.len(), BSIZE);
        let buffer = vaddr(TX_BUF + PAGE * (1 + index as u64));
        core::ptr::copy_nonoverlapping(frame.as_ptr(), buffer, len);
        write_volatile(core::ptr::addr_of_mut!((*desc).len), len as u16);
        write_volatile(core::ptr::addr_of_mut!((*desc).cmd), 0x0b);
        write_volatile(core::ptr::addr_of_mut!((*desc).status), 0);
        TX_INDEX = (index + 1) % TX_DESC;
        reg_write(0x3818, TX_INDEX as u32);
        let mut wait = 0usize;
        while read_volatile(core::ptr::addr_of!((*desc).status)) & 1 == 0 && wait < 100_000 { wait += 1; }
    }
}

fn ethernet(dst: [u8; 6], typ: u16, payload: &[u8], out: &mut [u8; BSIZE]) -> usize {
    out[..6].copy_from_slice(&dst);
    // SAFETY: MAC is initialized before packet processing.
    unsafe { out[6..12].copy_from_slice(&MAC); }
    out[12..14].copy_from_slice(&typ.to_be_bytes());
    let n = core::cmp::min(payload.len(), BSIZE - 14);
    out[14..14 + n].copy_from_slice(&payload[..n]);
    14 + n
}

fn arp_request(target: [u8; 4]) {
    let mut p = [0u8; 28];
    p[0..2].copy_from_slice(&1u16.to_be_bytes());
    p[2..4].copy_from_slice(&0x0800u16.to_be_bytes());
    p[4] = 6; p[5] = 4;
    p[6..8].copy_from_slice(&1u16.to_be_bytes());
    // SAFETY: MAC is initialized at driver startup.
    unsafe { p[8..14].copy_from_slice(&MAC); }
    p[14..18].copy_from_slice(&IP);
    p[24..28].copy_from_slice(&target);
    let mut frame = [0u8; BSIZE];
    let len = ethernet([0xff; 6], 0x0806, &p, &mut frame);
    send_frame(&frame[..len]);
}

fn send_ping(seq: u16) {
    let Some(dst) = lookup(GW) else { return };
    let mut p = [0u8; 28];
    p[0] = 0x45;
    p[2..4].copy_from_slice(&28u16.to_be_bytes());
    p[8] = 64; p[9] = 1;
    p[12..16].copy_from_slice(&IP); p[16..20].copy_from_slice(&GW);
    let c = sum(&p[..20]); p[10..12].copy_from_slice(&c.to_be_bytes());
    p[20] = 8;
    // SAFETY: Ping state is private to this single-threaded driver.
    unsafe {
        p[24..26].copy_from_slice(&PING_ID.to_be_bytes());
        p[26..28].copy_from_slice(&seq.to_be_bytes());
        PING_SEQ = seq;
        PING_SENT = true;
    }
    let c = sum(&p[20..]); p[22..24].copy_from_slice(&c.to_be_bytes());
    let mut frame = [0u8; BSIZE];
    let len = ethernet(dst, 0x0800, &p, &mut frame);
    send_frame(&frame[..len]);
}

fn udp_reply(src_mac: [u8; 6], ip: [u8; 4], src_port: u16, payload: &[u8]) {
    let Some(dst) = lookup(ip) else { return };
    let mut p = [0u8; BSIZE - 14];
    let total = 20 + 8 + payload.len();
    if total > p.len() { return; }
    p[0] = 0x45;
    p[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    p[8] = 64; p[9] = 17;
    p[12..16].copy_from_slice(&IP); p[16..20].copy_from_slice(&ip);
    let c = sum(&p[..20]); p[10..12].copy_from_slice(&c.to_be_bytes());
    p[20..22].copy_from_slice(&7u16.to_be_bytes());
    p[22..24].copy_from_slice(&src_port.to_be_bytes());
    p[24..26].copy_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
    p[28..28 + payload.len()].copy_from_slice(payload);
    let mut frame = [0u8; BSIZE];
    let len = ethernet(dst, 0x0800, &p[..total], &mut frame);
    send_frame(&frame[..len]);
    let _ = src_mac;
}

/// Sends one IPv4 packet (no options, DF set). Every destination on this
/// NAT network is reached through the gateway's MAC address.
pub fn send_ipv4(dst: [u8; 4], proto: u8, payload: &[u8]) -> bool {
    let mac = lookup(dst).or_else(|| lookup(GW));
    let Some(mac) = mac else { arp_request(GW); return false };
    let total = 20 + payload.len();
    let mut p = [0u8; BSIZE - 14];
    if total > p.len() { return false; }
    p[0] = 0x45;
    p[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    p[6] = 0x40;
    p[8] = 64; p[9] = proto;
    p[12..16].copy_from_slice(&IP); p[16..20].copy_from_slice(&dst);
    let c = sum(&p[..20]); p[10..12].copy_from_slice(&c.to_be_bytes());
    p[20..total].copy_from_slice(payload);
    let mut frame = [0u8; BSIZE];
    let len = ethernet(mac, 0x0800, &p[..total], &mut frame);
    send_frame(&frame[..len]);
    true
}

/// Our own address (for the TCP pseudo-header).
pub const fn local_ip() -> [u8; 4] { IP }

/// Sends a reply to the app with kernel badge `badge`; false if that app has no reply channel.
pub fn reply_to(badge: u64, bytes: &[u8]) -> bool {
    let cap = match badge { 1 => SHELL_REPLY, 2 => ASSISTANT_REPLY, _ => return false };
    user::send_bytes(cap, bytes).is_ok()
}

/// Logs a line to the System Log.
pub fn log(text: &str) { let _ = print(DISPLAY_CAP, text); }

fn handle(frame: &[u8]) {
    if frame.len() < 14 { drop_packet(); return; }
    let mut src_mac = [0; 6]; src_mac.copy_from_slice(&frame[6..12]);
    let ethertype = u16::from_be_bytes([frame[12], frame[13]]);
    if ethertype == 0x0806 {
        if frame.len() < 42 { drop_packet(); return; }
        let a = &frame[14..42];
        if u16::from_be_bytes([a[0], a[1]]) != 1
            || u16::from_be_bytes([a[2], a[3]]) != 0x0800 || a[4] != 6 || a[5] != 4 {
            drop_packet(); return;
        }
        let op = u16::from_be_bytes([a[6], a[7]]);
        let mut sender_ip = [0; 4]; sender_ip.copy_from_slice(&a[14..18]);
        let mut sender_mac = [0; 6]; sender_mac.copy_from_slice(&a[8..14]);
        cache(sender_ip, sender_mac);
        if op == 1 && a[24..28] == IP {
            let mut reply = [0u8; 28];
            reply[..2].copy_from_slice(&1u16.to_be_bytes());
            reply[2..4].copy_from_slice(&0x0800u16.to_be_bytes());
            reply[4] = 6; reply[5] = 4;
            reply[6..8].copy_from_slice(&2u16.to_be_bytes());
            // SAFETY: MAC is initialized at driver startup.
            unsafe { reply[8..14].copy_from_slice(&MAC); }
            reply[14..18].copy_from_slice(&IP);
            reply[18..24].copy_from_slice(&sender_mac);
            reply[24..28].copy_from_slice(&sender_ip);
            let mut out = [0u8; BSIZE];
            let len = ethernet(sender_mac, 0x0806, &reply, &mut out);
            send_frame(&out[..len]);
        }
        return;
    }
    if ethertype != 0x0800 || frame.len() < 34 { drop_packet(); return; }

    let ip = &frame[14..];
    let ihl = ((ip[0] & 0x0f) as usize) * 4;
    let total = u16::from_be_bytes([ip[2], ip[3]]) as usize;
    let fragment = u16::from_be_bytes([ip[6], ip[7]]);
    if ip[0] >> 4 != 4 || ihl < 20 || total < ihl || total > ip.len()
        || ihl > ip.len() || sum(&ip[..ihl]) != 0
        || fragment & 0x3fff != 0
        || (ip[16..20] != IP && ip[16..20] != [255, 255, 255, 255]) {
        drop_packet(); return;
    }
    let mut src_ip = [0; 4]; src_ip.copy_from_slice(&ip[12..16]);
    cache(src_ip, src_mac);
    let payload = &ip[ihl..total];
    match ip[9] {
        1 if payload.len() >= 8 => {
            if sum(payload) != 0 { drop_packet(); return; }
            if payload[0] == 8 {
                let mut reply = [0u8; BSIZE - 14];
                reply[..total].copy_from_slice(&ip[..total]);
                reply[16..20].copy_from_slice(&src_ip);
                reply[12..16].copy_from_slice(&IP);
                reply[8] = 64;
                reply[10] = 0; reply[11] = 0;
                let c = sum(&reply[..ihl]); reply[10..12].copy_from_slice(&c.to_be_bytes());
                reply[ihl] = 0; reply[ihl + 2] = 0; reply[ihl + 3] = 0;
                let c = sum(&reply[ihl..total]); reply[ihl + 2..ihl + 4].copy_from_slice(&c.to_be_bytes());
                let mut out = [0u8; BSIZE];
                let len = ethernet(src_mac, 0x0800, &reply[..total], &mut out);
                send_frame(&out[..len]);
            } else if payload[0] == 0 {
                // SAFETY: Outstanding ping fields are private to this driver.
                unsafe {
                    if PING_SENT && u16::from_be_bytes([payload[4], payload[5]]) == PING_ID
                        && u16::from_be_bytes([payload[6], payload[7]]) == PING_SEQ {
                        let mut text = Text::new();
                        let _ = write!(text, "[net] ping 10.0.2.2: reply seq={}\n", PING_SEQ);
                        let _ = print(DISPLAY_CAP, text.as_str());
                        PING_SENT = false;
                    }
                }
            }
        }
        6 => tcp::input(src_ip, payload),
        17 if payload.len() >= 8 => {
            let src_port = u16::from_be_bytes([payload[0], payload[1]]);
            let dst_port = u16::from_be_bytes([payload[2], payload[3]]);
            let udp_len = u16::from_be_bytes([payload[4], payload[5]]) as usize;
            if udp_len < 8 || udp_len > payload.len() || dst_port != 7 {
                drop_packet(); return;
            }
            let text = &payload[8..udp_len];
            let printable = core::str::from_utf8(&text[..core::cmp::min(text.len(), 40)]).unwrap_or("");
            let mut line = Text::new();
            let _ = write!(line, "[net] udp echo from {}.{}.{}.{}:{}: {}\n",
                src_ip[0], src_ip[1], src_ip[2], src_ip[3], src_port, printable);
            let _ = print(DISPLAY_CAP, line.as_str());
            udp_reply(src_mac, src_ip, src_port, text);
        }
        _ => drop_packet(),
    }
}

fn main() {
    match cap_info(IO_CAP) {
        // SAFETY: single-threaded driver, set once before any register access.
        Ok((3, detail)) => unsafe { IO_BASE = detail & 0xffff },
        _ => { let _ = print(DISPLAY_CAP, "[net] no I/O capability
"); return; }
    }
    let Some(rx_desc_phys) = dma(RX_BUF) else { return };
    let Some(tx_desc_phys) = dma(TX_BUF) else { return };
    // SAFETY: The DMA capability maps fresh zeroed pages at these addresses.
    unsafe {
        RX_DESC_PHYS = rx_desc_phys;
        TX_DESC_PHYS = tx_desc_phys;
        for i in 0..RX_DESC {
            let address = RX_BUF + PAGE * (1 + i as u64);
            let Some(phys) = dma(address) else { return };
            let desc = (RX_BUF as *mut RxDesc).add(i);
            write_volatile(core::ptr::addr_of_mut!((*desc).addr), phys);
        }
        for i in 0..TX_DESC {
            let address = TX_BUF + PAGE * (1 + i as u64);
            let Some(phys) = dma(address) else { return };
            TX_PHYS[i] = phys;
            let desc = (TX_BUF as *mut TxDesc).add(i);
            write_volatile(core::ptr::addr_of_mut!((*desc).addr), phys);
            write_volatile(core::ptr::addr_of_mut!((*desc).status), 1);
        }
    }

    let ctrl = reg_read(0);
    reg_write(0, ctrl | (1 << 26));
    let mut spin = 0usize;
    while reg_read(0) & (1 << 26) != 0 && spin < 1_000_000 { spin += 1; }
    if reg_read(0) & (1 << 26) != 0 { return; }
    reg_write(0, reg_read(0) | (1 << 6) | (1 << 5));
    for offset in (0x5200..0x5400).step_by(4) { reg_write(offset, 0); }
    let ral = reg_read(0x5400).to_le_bytes();
    let rah = reg_read(0x5404).to_le_bytes();
    // SAFETY: MAC is owned by this driver and initialized before it is read.
    unsafe { MAC = [ral[0], ral[1], ral[2], ral[3], rah[0], rah[1]]; }

    reg_write(0x2800, rx_desc_phys as u32);
    reg_write(0x2804, (rx_desc_phys >> 32) as u32);
    reg_write(0x2808, (RX_DESC * 16) as u32);
    reg_write(0x2810, 0);
    reg_write(0x2818, (RX_DESC - 1) as u32);
    reg_write(0x0100, (1 << 1) | (1 << 15) | (1 << 26));
    reg_write(0x3800, tx_desc_phys as u32);
    reg_write(0x3804, (tx_desc_phys >> 32) as u32);
    reg_write(0x3808, (TX_DESC * 16) as u32);
    reg_write(0x3810, 0);
    reg_write(0x3818, 0);
    reg_write(0x0400, (1 << 1) | (1 << 3) | (0x10 << 4) | (0x40 << 12));
    reg_write(0x0410, 0x0060_200a);

    // SAFETY: MAC is initialized before formatting.
    unsafe {
        let mut line = Text::new();
        let _ = write!(line, "[net] e1000 up, MAC {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}, IP 10.0.2.15\n",
            MAC[0], MAC[1], MAC[2], MAC[3], MAC[4], MAC[5]);
        let _ = print(DISPLAY_CAP, line.as_str());
    }
    arp_request(GW);

    let mut polls = 0usize;
    let mut pings = 0u16;
    loop {
        // SAFETY: RX descriptors and buffers are owned by the DMA mappings.
        unsafe {
            let index = RX_INDEX;
            let desc = (RX_BUF as *mut RxDesc).add(index);
            if read_volatile(core::ptr::addr_of!((*desc).status)) & 1 != 0 {
                let len = read_volatile(core::ptr::addr_of!((*desc).len)) as usize;
                let buffer = vaddr(RX_BUF + PAGE * (1 + index as u64));
                if len <= BSIZE {
                    handle(core::slice::from_raw_parts(buffer, len));
                } else {
                    drop_packet();
                }
                write_volatile(core::ptr::addr_of_mut!((*desc).status), 0);
                RX_INDEX = (index + 1) % RX_DESC;
                reg_write(0x2818, index as u32);
            }
        }
        // Socket requests from apps, then TCP timers (retransmissions).
        let mut request = [0u8; 512];
        for _ in 0..8 {
            let Ok(m) = user::recv(SOCKET_IN, &mut request) else { break };
            if let Some(bytes) = request.get(..m.len) { tcp::request(m.badge, bytes); }
        }
        tcp::poll();
        polls = polls.wrapping_add(1);
        if pings < 3 && polls % 200 == 0 {
            send_ping(pings + 1);
            pings += 1;
        }
        if polls & 0xff == 0 { let _ = yield_now(); }
    }
}

user::entry!(main);
