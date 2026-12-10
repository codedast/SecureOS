//! Linux syscall entry and the bounded subset of the Linux x86_64 ABI.

use core::arch::global_asm;
use crate::trap::TrapFrame;

#[no_mangle]
pub static mut LINUX_USER_RSP: u64 = 0;
#[no_mangle]
pub static mut LINUX_KERNEL_RSP: u64 = 0;
#[no_mangle]
pub static LINUX_USER_CS: u64 = 0x23;
#[no_mangle]
pub static LINUX_USER_SS: u64 = 0x1b;

global_asm!(
    r#"
    .pushsection .text.linux_syscall,"ax"
    .global linux_syscall_entry
linux_syscall_entry:
    mov [rip + LINUX_USER_RSP], rsp
    mov rsp, [rip + LINUX_KERNEL_RSP]
    push qword ptr [rip + LINUX_USER_SS]
    push qword ptr [rip + LINUX_USER_RSP]
    push r11
    push qword ptr [rip + LINUX_USER_CS]
    push rcx
    push 0
    push 0x81
    jmp secureos_trap_common
    .popsection
"#
);

extern "C" {
    pub fn linux_syscall_entry();
}

pub fn init_syscall_msrs() {
    use x86_64::registers::model_specific::{Efer, EferFlags, LStar};
    // SAFETY: Boot-time initialization runs with interrupts disabled; entry address and selectors match the GDT.
    unsafe {
        Efer::update(|flags| flags.insert(EferFlags::SYSTEM_CALL_EXTENSIONS));
        LStar::write(x86_64::VirtAddr::new(linux_syscall_entry as usize as u64));
        core::arch::asm!("wrmsr", in("ecx") 0xc000_0081u32, in("eax") 0x0008_0010u32, in("edx") 0u32, options(nostack, preserves_flags));
        core::arch::asm!("wrmsr", in("ecx") 0xc000_0084u32, in("eax") 0x0004_0700u32, in("edx") 0u32, options(nostack, preserves_flags));
    }
}

pub fn set_kernel_rsp(rsp: u64) {
    // SAFETY: Single-CPU context switches update this static with interrupts disabled.
    unsafe { core::ptr::write_volatile(core::ptr::addr_of_mut!(LINUX_KERNEL_RSP), rsp); }
}

pub fn handle(frame: &mut TrapFrame) -> bool {
    let pid = crate::scheduler::current_pid();
    let nr = frame.rax;
    match nr {
        9 => mmap(frame, pid),
        10 => { frame.rax = (-38i64) as u64; false }
        11 => { frame.rax = 0; false }
        12 => brk(frame),
        39 | 186 => { frame.rax = pid as u64; false }
        60 | 231 => {
            crate::println!("[linux] pid {} exited with code {}", pid, frame.rdi as i64);
            crate::scheduler::kill_current();
            true
        }
        63 => uname(frame),
        158 => arch_prctl(frame),
        218 => { frame.rax = pid as u64; false }
        _ => {
            let supervisor = crate::scheduler::with_current(|p| p.supervisor).flatten();
            let Some(endpoint) = supervisor else {
                return match nr {
                    0 => { frame.rax = 0; false }
                    1 => write(frame, pid),
                    2 | 257 => {
                        crate::println!("[linux] pid {}: open denied: no filesystem capability", pid);
                        frame.rax = (-13i64) as u64;
                        false
                    }
                    102 | 104 | 107 | 108 => { frame.rax = 1000; false }
                    57 | 56 | 58 | 59 | 41 | 101 | 165 | 169 => {
                        let name = match nr {
                            57 => "fork", 56 => "clone", 58 => "vfork", 59 => "execve",
                            41 => "socket", 101 => "ptrace", 165 => "mount", _ => "reboot",
                        };
                        crate::println!("[linux] pid {}: blocked syscall {}", pid, name);
                        frame.rax = (-1i64) as u64;
                        false
                    }
                    _ => {
                        crate::println!("[linux] pid {}: unsupported syscall {}", pid, nr);
                        frame.rax = (-38i64) as u64;
                        false
                    }
                };
            };

            // The supervisor endpoint must have no other senders: this 61-byte
            // record is reserved for kernel-originated Linux syscall requests.
            let mut message = [0u8; 61];
            message[0] = b'S';
            message[1..5].copy_from_slice(&(pid as u32).to_le_bytes());
            message[5..13].copy_from_slice(&nr.to_le_bytes());
            for (index, arg) in [frame.rdi, frame.rsi, frame.rdx, frame.r10, frame.r8, frame.r9].iter().enumerate() {
                let start = 13 + index * 8;
                message[start..start + 8].copy_from_slice(&arg.to_le_bytes());
            }
            match crate::ipc::send(endpoint, &message, None, 0) {
                Ok(()) => {
                    crate::scheduler::with_current_mut(|p| p.state = crate::process::State::Blocked);
                    true
                }
                Err(crate::cap::CapError::Full) => {
                    frame.rip = frame.rip.wrapping_sub(2);
                    frame.rax = nr;
                    true
                }
                Err(_) => {
                    crate::println!("[linux] pid {}: supervisor endpoint unavailable", pid);
                    frame.rax = (-38i64) as u64;
                    false
                }
            }
        }
    }
}

fn validate(ptr: u64, len: usize, writable: bool) -> bool {
    let Some(end) = ptr.checked_add(len as u64) else { return false };
    if len == 0 { return true; }
    if !crate::process::in_user_range(true, ptr, end) { return false; }
    crate::scheduler::with_current(|p| {
        let required = if writable {
            x86_64::structures::paging::PageTableFlags::WRITABLE
        } else {
            x86_64::structures::paging::PageTableFlags::empty()
        };
        let mut page = ptr & !4095;
        while page < end {
            if !p.user_page_has_flags(page, required) { return false; }
            page = match page.checked_add(4096) { Some(v) => v, None => return false };
        }
        true
    }).unwrap_or(false)
}

fn write(frame: &mut TrapFrame, pid: usize) -> bool {
    if frame.rdi != 1 && frame.rdi != 2 { frame.rax = (-9i64) as u64; return false; }
    let len = core::cmp::min(frame.rdx as usize, 4096);
    if !validate(frame.rsi, len, false) { frame.rax = (-14i64) as u64; return false; }
    let mut data = [0u8; 4096];
    // SAFETY: The bounded source range was checked present and user-accessible.
    unsafe { core::ptr::copy_nonoverlapping(frame.rsi as *const u8, data.as_mut_ptr(), len); }
    let endpoint = crate::scheduler::with_current(|p| {
        let cap = p.caps.get(0).ok()?;
        if !cap.rights.contains(crate::cap::Rights::SEND) { return None; }
        match cap.object { crate::cap::Object::Endpoint(id) => Some((id, cap.badge)), _ => None }
    }).flatten();
    let Some((id, badge)) = endpoint else { frame.rax = (-9i64) as u64; return false };
    let count = core::cmp::min(512, len);
    match crate::ipc::send(id, &data[..count], None, badge) {
        Ok(()) => frame.rax = count as u64,
        Err(crate::cap::CapError::Full) => {
            frame.rip = frame.rip.wrapping_sub(2);
            frame.rax = 1;
            return true;
        }
        Err(_) => { frame.rax = (-9i64) as u64; return false; }
    }
    let _ = pid;
    false
}

fn uname(frame: &mut TrapFrame) -> bool {
    let mut bytes = [0u8; 390];
    for (i, field) in [
        b"Linux".as_slice(), b"secureos", b"6.1.0-secureos-compat",
        b"#1 SecureOS", b"x86_64", b"(none)",
    ].iter().enumerate() {
        let start = i * 65;
        bytes[start..start + field.len()].copy_from_slice(field);
    }
    if !validate(frame.rdi, bytes.len(), true) {
        frame.rax = (-14i64) as u64;
    } else {
        let ok = crate::scheduler::with_current_mut(|p| p.copy_user_bytes_writable(frame.rdi, &bytes)).unwrap_or(false);
        frame.rax = if ok { 0 } else { (-14i64) as u64 };
    }
    false
}

fn brk(frame: &mut TrapFrame) -> bool {
    const START: u64 = 0x4000_0800_0000;
    const END: u64 = 0x4000_0c00_0000;
    let requested = frame.rdi;
    let current = crate::scheduler::with_current(|p| p.brk_cur).unwrap_or(START);
    if requested == 0 || requested < START || requested >= END { frame.rax = current; return false; }
    let old_page = (current + 4095) & !4095;
    let new_page = (requested + 4095) & !4095;
    let ok = crate::scheduler::with_current_mut(|p| {
        let mut page = old_page;
        while page < new_page {
            if !p.map_user_page(page, x86_64::structures::paging::PageTableFlags::PRESENT |
                x86_64::structures::paging::PageTableFlags::USER_ACCESSIBLE |
                x86_64::structures::paging::PageTableFlags::WRITABLE |
                x86_64::structures::paging::PageTableFlags::NO_EXECUTE) { return false; }
            if !p.zero_user_bytes(page, 4096) { return false; }
            page += 4096;
        }
        p.brk_cur = requested;
        true
    }).unwrap_or(false);
    frame.rax = if ok { requested } else { current };
    false
}

fn mmap(frame: &mut TrapFrame, pid: usize) -> bool {
    const START: u64 = 0x4000_0c00_0000;
    const END: u64 = 0x4000_1000_0000;
    let len = frame.rsi;
    let prot = frame.rdx;
    if frame.r10 != 0x22 || frame.r8 != u64::MAX || len == 0 || prot & !7 != 0 {
        frame.rax = (-22i64) as u64;
        return false;
    }
    if prot & 6 == 6 {
        crate::println!("[linux] pid {}: W+X mmap refused", pid);
        frame.rax = (-13i64) as u64;
        return false;
    }
    let Some(rounded) = len.checked_add(4095).map(|v| v & !4095) else { frame.rax = (-22i64) as u64; return false; };
    if rounded > 16 * 1024 * 1024 { frame.rax = (-22i64) as u64; return false; }
    let result = crate::scheduler::with_current_mut(|p| {
        let base = p.mmap_next.max(START);
        let end = base.checked_add(rounded)?;
        if end > END { return None; }
        let mut flags = x86_64::structures::paging::PageTableFlags::PRESENT |
            x86_64::structures::paging::PageTableFlags::USER_ACCESSIBLE;
        if prot & 2 != 0 { flags |= x86_64::structures::paging::PageTableFlags::WRITABLE; }
        if prot & 4 == 0 { flags |= x86_64::structures::paging::PageTableFlags::NO_EXECUTE; }
        let mut page = base;
        while page < end {
            if !p.map_user_page(page, flags) || !p.zero_user_bytes(page, 4096) { return None; }
            page += 4096;
        }
        p.mmap_next = end;
        Some(base)
    }).flatten();
    frame.rax = result.unwrap_or((-12i64) as u64);
    false
}

fn arch_prctl(frame: &mut TrapFrame) -> bool {
    match frame.rdi {
        0x1002 if frame.rsi == 0 || crate::process::in_user_range(true, frame.rsi, frame.rsi) => {
            crate::scheduler::with_current_mut(|p| p.fs_base = frame.rsi);
            // SAFETY: FS base is restricted to zero or the canonical user region.
            unsafe { core::arch::asm!("wrmsr", in("ecx") 0xc000_0100u32, in("eax") frame.rsi as u32, in("edx") (frame.rsi >> 32) as u32, options(nostack, preserves_flags)); }
            frame.rax = 0;
        }
        0x1003 => {
            let base = crate::scheduler::with_current(|p| p.fs_base).unwrap_or(0);
            if !validate(frame.rsi, 8, true) { frame.rax = (-14i64) as u64; }
            else {
                let bytes = base.to_ne_bytes();
                let ok = crate::scheduler::with_current_mut(|p| p.copy_user_bytes_writable(frame.rsi, &bytes)).unwrap_or(false);
                frame.rax = if ok { 0 } else { (-14i64) as u64 };
            }
        }
        _ => frame.rax = (-22i64) as u64,
    }
    false
}
