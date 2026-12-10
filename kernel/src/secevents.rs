//! Kernel security event log for the security guardian.
//!
//! The kernel itself records every security-relevant decision here (capability
//! denials, processes killed for violations, programs refused by secure boot).
//! User programs cannot write to this log: they can only READ it, and only
//! with an `Object::SecurityEvents` capability (syscall 27). So the guardian
//! sees what really happened, not what a compromised program claims.

use spin::Mutex;

/// Event kinds (stable ABI, also used by the guardian).
pub const CAP_DENIED: u8 = 1;
pub const KILLED_FAULT: u8 = 2;
pub const KILLED_WRONG_SYSCALL: u8 = 3;
pub const SIGNATURE_REFUSED: u8 = 4;

const SLOTS: usize = 64;
pub const RECORD: usize = 32;

#[derive(Clone, Copy)]
struct Event { seq: u32, kind: u8, detail: u8, pid: u32, name_len: u8, name: [u8; 16] }

struct Log { events: [Event; SLOTS], next: u32 }

static LOG: Mutex<Log> = Mutex::new(Log {
    events: [Event { seq: 0, kind: 0, detail: 0, pid: 0, name_len: 0, name: [0; 16] }; SLOTS],
    next: 1,
});

/// Records an event for process `pid` (its name is looked up here).
/// Must not be called while the scheduler lock is held.
pub fn record(kind: u8, detail: u8, pid: usize) {
    let mut name = [0u8; 16];
    let len = crate::scheduler::with_pid(pid, |p| {
        name = p.name;
        p.name_len
    }).unwrap_or(0);
    push(kind, detail, pid as u32, &name[..(len as usize).min(16)]);
}

/// Records an event about a program that has no process (e.g. refused at boot).
pub fn record_named(kind: u8, detail: u8, name: &str) {
    let bytes = name.as_bytes();
    push(kind, detail, 0, &bytes[..bytes.len().min(16)]);
}

fn push(kind: u8, detail: u8, pid: u32, name: &[u8]) {
    let mut log = LOG.lock();
    let seq = log.next;
    log.next = log.next.wrapping_add(1).max(1);
    let mut e = Event { seq, kind, detail, pid, name_len: name.len() as u8, name: [0; 16] };
    e.name[..name.len()].copy_from_slice(name);
    log.events[seq as usize % SLOTS] = e;
}

/// Fills `out` with the oldest still-stored event whose sequence number is
/// >= `from`. Returns false when there is none. Record layout (32 bytes):
/// seq u32 | kind u8 | detail u8 | name_len u8 | 0 | pid u32 | name[16] | 0 x4.
/// A gap between `from` and the returned seq means older events were overwritten.
pub fn read(from: u32, out: &mut [u8; RECORD]) -> bool {
    let log = LOG.lock();
    let newest = log.next.wrapping_sub(1);
    if from == 0 || from > newest { return false; }
    let oldest = newest.saturating_sub(SLOTS as u32 - 1).max(1);
    let e = log.events[from.max(oldest) as usize % SLOTS];
    if e.seq == 0 { return false; }
    out.fill(0);
    out[..4].copy_from_slice(&e.seq.to_le_bytes());
    out[4] = e.kind;
    out[5] = e.detail;
    out[6] = e.name_len;
    out[8..12].copy_from_slice(&e.pid.to_le_bytes());
    out[12..28].copy_from_slice(&e.name);
    true
}
