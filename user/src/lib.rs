#![no_std]

use core::arch::asm;

pub mod font;

const SYS_WRITE: u64 = 0;
const SYS_YIELD: u64 = 1;
const SYS_EXIT: u64 = 2;
const SYS_GETPID: u64 = 3;
const SYS_SEND: u64 = 4;
const SYS_RECV: u64 = 5;
const SYS_CAP_DROP: u64 = 6;
const SYS_CAP_DERIVE: u64 = 7;
const SYS_PORT_IN: u64 = 8;
const SYS_PORT_OUT: u64 = 9;
const SYS_IRQ_WAIT: u64 = 10;
const SYS_FB_INFO: u64 = 11;
const SYS_FB_MAP: u64 = 12;
const SYS_PORT_IN16: u64 = 13;
const SYS_PORT_OUT16: u64 = 14;
const SYS_PORT_IN32: u64 = 15;
const SYS_PORT_OUT32: u64 = 16;
const SYS_DMA_MAP: u64 = 17;
const SYS_CAP_INFO: u64 = 18;
const SYS_MEM_MAP: u64 = 19;

#[inline(always)]
fn syscall0(number: u64) -> (u64, u64) {
    let rax: u64;
    let rdx: u64;
    // SAFETY: Calls using this helper return in rax/rdx and preserve other registers.
    unsafe {
        asm!("int 0x80", in("rax") number, lateout("rax") rax, lateout("rdx") rdx, options(nostack));
    }
    (rax, rdx)
}

#[inline(always)]
fn syscall3(number: u64, a: u64, b: u64, c: u64) -> (u64, u64) {
    let rax: u64;
    let rdx: u64;
    // SAFETY: The ABI uses rax/rdi/rsi/rdx as inputs and may return in rax/rdx/r10.
    unsafe {
        asm!("int 0x80", in("rax") number, in("rdi") a, in("rsi") b, in("rdx") c,
            lateout("rax") rax, lateout("rdx") rdx, lateout("r10") _, options(nostack));
    }
    (rax, rdx)
}

#[inline(always)]
fn syscall4(number: u64, a: u64, b: u64, c: u64, d: u64) -> (u64, u64) {
    let rax: u64;
    let rdx: u64;
    // SAFETY: The ABI specifies rax/rdi/rsi/rdx/r10 as inputs and rax/rdx as outputs for these calls.
    unsafe {
        asm!("int 0x80", in("rax") number, in("rdi") a, in("rsi") b, in("rdx") c,
            in("r10") d, lateout("rax") rax, lateout("rdx") rdx, options(nostack));
    }
    (rax, rdx)
}

#[inline(always)]
fn syscall_recv(number: u64, cap: u64, ptr: u64, len: u64) -> (u64, u64, u64) {
    let rax: u64;
    let rdx: u64;
    let r10: u64;
    // SAFETY: The recv ABI uses rdi/rsi/rdx as inputs and returns rax/rdx/r10.
    unsafe {
        asm!("int 0x80", in("rax") number, in("rdi") cap, in("rsi") ptr, in("rdx") len,
            inout("r10") 0u64 => r10, lateout("rax") rax, lateout("rdx") rdx, options(nostack));
    }
    (rax, rdx, r10)
}

fn result(value: u64) -> Result<u64, i64> {
    if (value as i64) < 0 { Err(value as i64) } else { Ok(value) }
}

pub fn print(cap: u64, text: &str) -> Result<u64, i64> {
    let mut sent = 0;
    for chunk in text.as_bytes().chunks(64) { sent += send_bytes(cap, chunk)?; }
    Ok(sent)
}

pub fn yield_now() -> Result<u64, i64> { result(syscall0(SYS_YIELD).0) }

pub fn exit(code: u64) -> ! {
    let _ = syscall3(SYS_EXIT, code, 0, 0);
    loop { core::hint::spin_loop(); }
}

pub fn send_bytes(cap: u64, data: &[u8]) -> Result<u64, i64> {
    result(syscall4(SYS_SEND, cap, data.as_ptr() as u64, data.len() as u64, u64::MAX).0)
}

pub fn send(cap: u64, data: &[u8], grant: Option<u64>) -> Result<u64, i64> {
    result(syscall4(SYS_SEND, cap, data.as_ptr() as u64, data.len() as u64, grant.unwrap_or(u64::MAX)).0)
}

pub struct Recv { pub len: usize, pub cap: Option<u64>, pub badge: u64 }

pub fn recv(cap: u64, buffer: &mut [u8]) -> Result<Recv, i64> {
    let (count, received_cap, badge) = syscall_recv(SYS_RECV, cap, buffer.as_mut_ptr() as u64, buffer.len() as u64);
    if (count as i64) < 0 { Err(count as i64) } else {
        Ok(Recv { len: count as usize, cap: if received_cap == u64::MAX { None } else { Some(received_cap) }, badge })
    }
}

pub fn recv_blocking(cap: u64, buffer: &mut [u8]) -> Recv {
    loop {
        match recv(cap, buffer) {
            Ok(message) => return message,
            Err(_) => { let _ = yield_now(); }
        }
    }
}

pub fn cap_drop(cap: u64) -> Result<u64, i64> { result(syscall3(SYS_CAP_DROP, cap, 0, 0).0) }
pub fn cap_derive(cap: u64, rights: u64) -> Result<u64, i64> { result(syscall3(SYS_CAP_DERIVE, cap, rights, 0).0) }
pub fn port_in(cap: u64, port: u64) -> Result<u64, i64> { result(syscall3(SYS_PORT_IN, cap, port, 0).0) }
pub fn port_out(cap: u64, port: u64, value: u64) -> Result<u64, i64> { result(syscall4(SYS_PORT_OUT, cap, port, value, 0).0) }
pub fn port_in16(cap: u64, port: u64) -> Result<u64, i64> { result(syscall3(SYS_PORT_IN16, cap, port, 0).0) }
pub fn port_out16(cap: u64, port: u64, value: u64) -> Result<u64, i64> { result(syscall4(SYS_PORT_OUT16, cap, port, value, 0).0) }
pub fn port_in32(cap: u64, port: u64) -> Result<u64, i64> { result(syscall3(SYS_PORT_IN32, cap, port, 0).0) }
pub fn port_out32(cap: u64, port: u64, value: u64) -> Result<u64, i64> { result(syscall4(SYS_PORT_OUT32, cap, port, value, 0).0) }
pub fn dma_map(cap: u64, address: u64) -> Result<u64, i64> { result(syscall3(SYS_DMA_MAP, cap, address, 0).0) }

/// Returns `(kind, detail)` for a caller-owned capability. Memory is kind 7;
/// its detail is the page quota.
pub fn cap_info(cap: u64) -> Result<(u64, u64), i64> {
    let (kind, detail) = syscall3(SYS_CAP_INFO, cap, 0, 0);
    result(kind).map(|k| (k, detail))
}

/// On success returns 0. If physical memory runs out, a mapped prefix may remain.
pub fn mem_map(cap: u64, vaddr: u64, pages: u64) -> Result<u64, i64> {
    result(syscall3(SYS_MEM_MAP, cap, vaddr, pages).0)
}

pub fn irq_wait(cap: u64) -> Result<u64, i64> { result(syscall3(SYS_IRQ_WAIT, cap, 0, 0).0) }

pub fn rdrand64() -> Option<u64> {
    // SAFETY: CPUID is available on x86-64 and the queried leaf is defined.
    let features = unsafe { core::arch::x86_64::__cpuid(1) };
    if features.ecx & (1 << 30) == 0 { return None; }
    for _ in 0..10 {
        let value: u64;
        let success: u8;
        // SAFETY: RDRAND is supported and reports a valid result via CF.
        unsafe {
            asm!("rdrand {}", "setc {}", out(reg) value, out(reg_byte) success, options(nomem, nostack));
        }
        if success != 0 { return Some(value); }
    }
    None
}

#[repr(C)]
pub struct FbInfo { pub width: u64, pub height: u64, pub stride: u64, pub bpp: u64, pub format: u64, pub byte_len: u64 }

pub fn fb_info(cap: u64, info: &mut FbInfo) -> Result<u64, i64> {
    result(syscall3(SYS_FB_INFO, cap, info as *mut FbInfo as u64, 0).0)
}
pub fn fb_map(cap: u64, address: u64) -> Result<u64, i64> { result(syscall3(SYS_FB_MAP, cap, address, 0).0) }

#[macro_export]
macro_rules! entry {
    ($main:path) => {
        #[no_mangle]
        pub extern "C" fn _start() -> ! { $main(); $crate::exit(0) }
        #[panic_handler]
        fn panic(_info: &core::panic::PanicInfo<'_>) -> ! { $crate::exit(101) }
    };
}

// Shared memory for client windows (syscalls 20, 21).
const SYS_SHM_CREATE: u64 = 20;
const SYS_SHM_MAP: u64 = 21;

pub fn shm_create(mem_cap: u64, pages: u64) -> Result<u64, i64> {
    result(syscall3(SYS_SHM_CREATE, mem_cap, pages, 0).0)
}

pub fn shm_map(cap: u64, vaddr: u64) -> Result<u64, i64> {
    result(syscall3(SYS_SHM_MAP, cap, vaddr, 0).0)
}

pub fn send_with_grant(cap: u64, bytes: &[u8], grant_handle: u64) -> Result<u64, i64> {
    result(syscall4(
        SYS_SEND,
        cap,
        bytes.as_ptr() as u64,
        bytes.len() as u64,
        grant_handle,
    ).0)
}
