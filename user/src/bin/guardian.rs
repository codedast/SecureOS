#![no_std]
#![no_main]

use core::arch::asm;

const FILE_SERVER: u64 = 1;
const COMPOSITOR: u64 = 2;
const SYSTEM_LOG: u64 = 3;
const FILE_SERVER_BADGE: u64 = 1;

const NOTICE: u8 = 1;
const WARNING: u8 = 2;
const CRITICAL: u8 = 3;
const ALERT_TEXT_LIMIT: usize = 100;
const DRAIN_LIMIT: usize = 32;
const TAMPER_INTERVAL: u64 = 2_000;

const CAP_DENIED: u8 = 1;
const KILLED_FAULT: u8 = 2;
const KILLED_WRONG_SYSCALL: u8 = 3;
const SIGNATURE_REFUSED: u8 = 4;

struct Line {
    buf: [u8; 128],
    len: usize,
}

impl Line {
    const fn new() -> Self {
        Self {
            buf: [0; 128],
            len: 0,
        }
    }

    fn push(&mut self, bytes: &[u8]) {
        let len = bytes.len().min(self.buf.len() - self.len);
        let end = self.len + len;
        self.buf[self.len..end].copy_from_slice(&bytes[..len]);
        self.len = end;
    }

    fn push_num(&mut self, mut value: u64) {
        let mut digits = [0; 20];
        let mut start = digits.len();
        for digit in digits.iter_mut().rev() {
            *digit = b'0' + (value % 10) as u8;
            start -= 1;
            value /= 10;
            if value == 0 {
                break;
            }
        }
        self.push(&digits[start..]);
    }

    fn as_bytes(&self) -> &[u8] {
        &self.buf[..self.len]
    }
}

fn read_security_event(from_seq: u64, record: &mut [u8; 32]) -> bool {
    let mut result = 27u64;
    // SAFETY: Syscall 27 reads from handle 0 and may write one 32-byte record
    // through the exclusively borrowed buffer. The buffer stays valid for the call.
    // The syscall ABI preserves the input registers and returns its status in rax.
    unsafe {
        asm!(
            "int 0x80",
            inout("rax") result,
            in("rdi") 0u64,
            in("rsi") from_seq,
            in("rdx") record.as_mut_ptr(),
            options(nostack),
        );
    }
    result == 1
}

fn log(bytes: &[u8]) {
    let _ = user::send_bytes(SYSTEM_LOG, bytes);
}

fn alert(level: u8, text: &[u8]) {
    let mut packet = [0; 3 + ALERT_TEXT_LIMIT];
    let text_len = text.len().min(ALERT_TEXT_LIMIT);
    let packet_len = 3 + text_len;
    packet[0] = b'!';
    packet[1] = level;
    packet[2] = text_len as u8;
    for (dst, &byte) in packet[3..packet_len].iter_mut().zip(text) {
        *dst = printable(byte);
    }
    let _ = user::send_bytes(COMPOSITOR, &packet[..packet_len]);

    let mut line = Line::new();
    line.push(b"[guardian] ");
    line.push(match level {
        CRITICAL => b"CRITICAL: ",
        WARNING => b"WARNING: ",
        _ => b"NOTICE: ",
    });
    line.push(&packet[3..packet_len]);
    line.push(b"\n");
    log(line.as_bytes());
}

fn printable(byte: u8) -> u8 {
    if (b' '..=b'~').contains(&byte) {
        byte
    } else {
        b'?'
    }
}

#[derive(Clone, Copy)]
struct Counter {
    count: u64,
    next_alert: u64,
}

impl Counter {
    const fn new(first_alert: u64) -> Self {
        Self {
            count: 0,
            next_alert: first_alert,
        }
    }

    fn increment(&mut self) -> bool {
        self.count = self.count.saturating_add(1);
        if self.count != self.next_alert {
            return false;
        }
        self.next_alert = match self.next_alert.checked_mul(10) {
            Some(next) => next,
            None => 0,
        };
        true
    }
}

#[derive(Clone, Copy)]
struct PidEntry {
    pid: u32,
    counter: Counter,
}

impl PidEntry {
    const fn new(pid: u32) -> Self {
        Self {
            pid,
            counter: Counter::new(5),
        }
    }
}

fn count_cap_denial(entries: &mut [PidEntry; 16], pid: u32) -> Option<u64> {
    let mut least = u64::MAX;
    for (index, entry) in entries.iter_mut().enumerate() {
        if entry.counter.count != 0 && entry.pid == pid {
            return entry.counter.increment().then_some(entry.counter.count);
        }
        if entry.counter.count < least {
            least = entry.counter.count;
        }
    }

    let entry = entries.iter_mut().find(|entry| entry.counter.count == least)?;
    *entry = PidEntry::new(pid);
    entry.counter.increment().then_some(entry.counter.count)
}

fn push_name(line: &mut Line, name: &[u8], pid: u32) {
    if name.is_empty() {
        line.push(b"pid ");
        line.push_num(u64::from(pid));
    } else {
        for &byte in name {
            line.push(&[printable(byte)]);
        }
    }
}

fn push_process(line: &mut Line, name: &[u8], pid: u32) {
    push_name(line, name, pid);
    line.push(b" (pid ");
    line.push_num(u64::from(pid));
    line.push(b")");
}

fn handle_event(record: &[u8; 32], denials: &mut [PidEntry; 16]) {
    let kind = record[4];
    let detail = record[5];
    let name_len = usize::from(record[6]).min(16);
    let pid = u32::from_le_bytes([record[8], record[9], record[10], record[11]]);
    let name = &record[12..12 + name_len];
    let mut line = Line::new();

    match kind {
        SIGNATURE_REFUSED => {
            line.push(b"Blocked program with invalid signature: ");
            push_name(&mut line, name, pid);
            alert(WARNING, line.as_bytes());
        }
        KILLED_FAULT | KILLED_WRONG_SYSCALL => {
            line.push(b"Stopped ");
            push_process(&mut line, name, pid);
            line.push(match (kind, detail) {
                (KILLED_WRONG_SYSCALL, _) => b": forbidden system call",
                (KILLED_FAULT, 14) => b": memory access violation",
                _ => b": protection fault",
            });
            alert(WARNING, line.as_bytes());
        }
        CAP_DENIED => {
            if let Some(count) = count_cap_denial(denials, pid) {
                push_process(&mut line, name, pid);
                line.push(b" tried to use permissions it does not have (");
                line.push_num(count);
                line.push(b" times)");
                alert(NOTICE, line.as_bytes());
            }
        }
        _ => {}
    }
}

fn handle_file_report(
    report: &[u8],
    denials: &mut [Counter; 8],
    iteration: u64,
    last_tamper_alert: &mut Option<u64>,
) {
    match report {
        [b'T'] => {
            if let Some(last) = *last_tamper_alert {
                if iteration.wrapping_sub(last) < TAMPER_INTERVAL {
                    return;
                }
            }
            *last_tamper_alert = Some(iteration);
            alert(
                CRITICAL,
                b"Disk tampering detected: encrypted data was changed outside SecureOS",
            );
        }
        [b'D', badge, _] => {
            let name: &[u8] = match *badge {
                1 => b"Terminal",
                2 => b"Demo app",
                3 => b"Text Editor",
                4 => b"Linux apps",
                5 => b"Files",
                6 => b"Settings",
                7 => b"Login screen",
                _ => b"Unknown app",
            };
            let index = if *badge <= 7 { usize::from(*badge) } else { 0 };
            let counter = &mut denials[index];
            if counter.increment() {
                let mut line = Line::new();
                line.push(name);
                line.push(b" was denied access to files (");
                line.push_num(counter.count);
                line.push(b" times)");
                alert(NOTICE, line.as_bytes());
            }
        }
        _ => {}
    }
}

fn main() {
    let mut from_seq = 1u64;
    let mut record = [0; 32];
    let mut pid_denials = [PidEntry::new(0); 16];
    let mut file_denials = [Counter::new(3); 8];
    // An extra byte lets us reject oversized reports even if recv truncates them.
    let mut report = [0; 4];
    let mut iteration = 0u64;
    let mut last_tamper_alert = None;

    log(b"[guardian] watching kernel security events\n");
    loop {
        for _ in 0..DRAIN_LIMIT {
            if !read_security_event(from_seq, &mut record) {
                break;
            }

            let seq = u64::from(u32::from_le_bytes([
                record[0], record[1], record[2], record[3],
            ]));
            if seq < from_seq {
                break;
            }
            if seq > from_seq {
                let mut line = Line::new();
                line.push(b"[guardian] ");
                line.push_num(seq - from_seq);
                line.push(b" older security events were lost\n");
                log(line.as_bytes());
                alert(NOTICE, b"Some security events were lost (too many at once)");
            }

            handle_event(&record, &mut pid_denials);
            from_seq = seq + 1;
        }

        for _ in 0..DRAIN_LIMIT {
            let message = match user::recv(FILE_SERVER, &mut report) {
                Ok(message) => message,
                Err(_) => break,
            };
            if message.badge == FILE_SERVER_BADGE {
                if let Some(bytes) = report.get(..message.len) {
                    handle_file_report(
                        bytes,
                        &mut file_denials,
                        iteration,
                        &mut last_tamper_alert,
                    );
                }
            }
        }

        iteration = iteration.wrapping_add(1);
        let _ = user::yield_now();
    }
}

user::entry!(main);
