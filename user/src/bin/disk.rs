#![no_std]
#![no_main]

//! User-mode ATA PIO driver for the data disk (primary channel, slave drive).
//!
//! Capabilities: h0 IoPort{0x1F0,8} IN|OUT, h1 IoPort{0x3F6,1} IN|OUT,
//! h2 DISK RECV, h3 DISK_REPLY SEND, h4 log (compositor).
//!
//! Protocol (one request -> one reply on h3):
//!   [b'B'] + granted SharedMem cap  bind a transfer buffer (once; >= 32 KiB)
//!   [b'I']                          -> [b'O', sectors u32 LE]
//!   [b'R', lba u32, count u16]      read  count sectors into the buffer
//!   [b'W', lba u32, count u16]      write count sectors from the buffer
//!   [b'F']                          flush the drive's write cache
//!   replies: [b'O'] or [b'E']
//! Legacy single-sector requests ([b'R', lba] / [b'W', lba, 512 bytes] with
//! the data inside the message) still work, for the migration path.

use user::{cap_drop, cap_info, entry, port_in, port_in16, port_out, port_out16, print, recv_blocking, send_bytes, shm_map};

const TIMEOUT: usize = 1_000_000;
const DATA: u64 = 0x1f0;
const STATUS: u64 = 0x1f7;
const CONTROL: u64 = 0x3f6;
const REPLY: u64 = 3;
const LOG: u64 = 4;
/// Where the shared transfer buffer is mapped in this process.
const BUFFER: u64 = 0x4000_1c00_0000;
const MAX_SECTORS: usize = 64; // 32 KiB per request

/// Picks the capability that covers the port: h1 for the control block (0x3F6), h0 for 0x1F0-0x1F7.
fn cap_for(port: u64) -> u64 { if port == CONTROL { 1 } else { 0 } }
fn read8(port: u64) -> Option<u8> { port_in(cap_for(port), port).ok().map(|v| v as u8) }
fn write8(port: u64, value: u8) -> bool { port_out(cap_for(port), port, value as u64).is_ok() }

fn wait_ready(require_drq: bool) -> bool {
    for _ in 0..TIMEOUT {
        let Some(status) = read8(STATUS) else { return false };
        if status == 0xff || status == 0 { return false; }
        if status & 0x21 != 0 { return false; } // ERR or DF
        if status & 0x80 == 0 && (!require_drq || status & 8 != 0) { return true; }
        let _ = user::yield_now();
    }
    false
}

/// Issues an LBA28 command for `count` (1..=256, 256 encoded as 0) sectors.
fn command(lba: u32, count: usize, cmd: u8) -> bool {
    wait_ready(false)
        && { let _ = read8(CONTROL); true }
        && write8(0x1f6, 0xf0 | ((lba >> 24) as u8 & 0x0f)) // LBA mode, slave drive
        && write8(0x1f2, (count & 0xff) as u8)
        && write8(0x1f3, lba as u8)
        && write8(0x1f4, (lba >> 8) as u8)
        && write8(0x1f5, (lba >> 16) as u8)
        && write8(STATUS, cmd)
}

fn read_words(out: &mut [u8]) -> bool {
    for pair in out.chunks_exact_mut(2) {
        let Ok(word) = port_in16(0, DATA) else { return false };
        pair.copy_from_slice(&(word as u16).to_le_bytes());
    }
    true
}

fn write_words(data: &[u8]) -> bool {
    data.chunks_exact(2).all(|p| port_out16(0, DATA, u16::from_le_bytes([p[0], p[1]]) as u64).is_ok())
}

/// IDENTIFY DEVICE: returns the LBA28 sector count (words 60-61).
fn identify() -> Option<u32> {
    if !wait_ready(false) || !write8(0x1f6, 0xb0) || !write8(STATUS, 0xec) || !wait_ready(true) {
        return None;
    }
    let mut id = [0u8; 512];
    if !read_words(&mut id) { return None; }
    let sectors = u32::from_le_bytes([id[120], id[121], id[122], id[123]]);
    (sectors != 0).then_some(sectors)
}

struct Driver {
    sectors: u32,
    buffer: Option<&'static mut [u8]>,
}

impl Driver {
    fn in_range(&self, lba: u32, count: usize) -> bool {
        count >= 1 && count <= MAX_SECTORS
            && (lba as u64).checked_add(count as u64).is_some_and(|end| end <= self.sectors as u64)
    }

    fn read(&mut self, lba: u32, count: usize) -> bool {
        if !self.in_range(lba, count) { return false; }
        let Some(buf) = self.buffer.as_deref_mut() else { return false };
        if !command(lba, count, 0x20) { return false; }
        for s in 0..count {
            if !wait_ready(true) || !read_words(&mut buf[s * 512..(s + 1) * 512]) { return false; }
        }
        wait_ready(false)
    }

    fn write(&mut self, lba: u32, count: usize) -> bool {
        if !self.in_range(lba, count) { return false; }
        let Some(buf) = self.buffer.as_deref() else { return false };
        if !command(lba, count, 0x30) { return false; }
        for s in 0..count {
            if !wait_ready(true) || !write_words(&buf[s * 512..(s + 1) * 512]) { return false; }
        }
        wait_ready(false)
    }

    fn flush(&self) -> bool { wait_ready(false) && write8(STATUS, 0xe7) && wait_ready(false) }

    /// Legacy single sector with the data inside the message.
    fn legacy(&mut self, lba: u32, write: bool, data: &mut [u8; 512]) -> bool {
        if !self.in_range(lba, 1) || !command(lba, 1, if write { 0x30 } else { 0x20 }) || !wait_ready(true) {
            return false;
        }
        if write {
            write_words(data) && wait_ready(false) && self.flush()
        } else {
            read_words(data) && wait_ready(false)
        }
    }

    fn bind(&mut self, cap: u64) -> bool {
        // Only a shared-memory region of at least MAX_SECTORS * 512 bytes.
        let ok = matches!(cap_info(cap), Ok((8, pages)) if pages as usize * 4096 >= MAX_SECTORS * 512);
        if !ok || self.buffer.is_some() || shm_map(cap, BUFFER).is_err() {
            let _ = cap_drop(cap);
            return false;
        }
        // SAFETY: the region is mapped at BUFFER for at least MAX_SECTORS*512
        // bytes and is only ever accessed through this one slice.
        self.buffer = Some(unsafe { core::slice::from_raw_parts_mut(BUFFER as *mut u8, MAX_SECTORS * 512) });
        true
    }
}

fn main() {
    let present = !matches!(read8(STATUS), Some(0xff | 0) | None);
    let sectors = if present { identify().unwrap_or(0) } else { 0 };
    let mut driver = Driver { sectors, buffer: None };
    if sectors == 0 {
        let _ = print(LOG, "[disk] no disk\n");
    } else {
        let _ = print(LOG, "[disk] ATA driver ready\n");
    }

    let mut req = [0u8; 600];
    loop {
        let m = recv_blocking(2, &mut req);
        let len = m.len.min(req.len());
        let mut reply = [0u8; 513];
        let mut n = 1;
        reply[0] = b'E';
        let lba = |r: &[u8]| u32::from_le_bytes([r[1], r[2], r[3], r[4]]);
        let ok = match (req[0], len) {
            (b'B', 1) => match m.cap { Some(cap) => driver.bind(cap), None => false },
            (b'I', 1) => {
                reply[1..5].copy_from_slice(&driver.sectors.to_le_bytes());
                n = 5;
                driver.sectors != 0
            }
            (b'R', 7) => driver.read(lba(&req), u16::from_le_bytes([req[5], req[6]]) as usize),
            (b'W', 7) => driver.write(lba(&req), u16::from_le_bytes([req[5], req[6]]) as usize),
            (b'F', 1) => driver.flush(),
            (b'R', 5) => {
                let mut data = [0u8; 512];
                let ok = driver.legacy(lba(&req), false, &mut data);
                if ok { reply[1..].copy_from_slice(&data); n = 513; }
                ok
            }
            (b'W', 517) => {
                let mut data = [0u8; 512];
                data.copy_from_slice(&req[5..517]);
                driver.legacy(lba(&req), true, &mut data)
            }
            _ => false,
        };
        // A capability granted with any other request is not kept.
        if req[0] != b'B' { if let Some(cap) = m.cap { let _ = cap_drop(cap); } }
        if ok { reply[0] = b'O'; } else { n = 1; }
        let _ = send_bytes(REPLY, &reply[..n]);
    }
}

entry!(main);
