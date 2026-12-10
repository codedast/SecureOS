use core::arch::global_asm;

#[repr(C)]
pub struct TrapFrame {
    pub r15: u64,
    pub r14: u64,
    pub r13: u64,
    pub r12: u64,
    pub r11: u64,
    pub r10: u64,
    pub r9: u64,
    pub r8: u64,
    pub rbp: u64,
    pub rdi: u64,
    pub rsi: u64,
    pub rdx: u64,
    pub rcx: u64,
    pub rbx: u64,
    pub rax: u64,
    pub vector: u64,
    pub error: u64,
    pub rip: u64,
    pub cs: u64,
    pub rflags: u64,
    pub rsp: u64,
    pub ss: u64,
}

global_asm!(
    r#"
    .pushsection .text.trap,"ax"
    .global gp_entry
gp_entry:
    push 13
    jmp secureos_trap_common
    .global pf_entry
pf_entry:
    push 14
    jmp secureos_trap_common
    .global timer_entry
timer_entry:
    push 0
    push 32
    jmp secureos_trap_common
    .global syscall_entry
syscall_entry:
    push 0
    push 128
    .global secureos_trap_common
secureos_trap_common:
    push rax
    push rbx
    push rcx
    push rdx
    push rsi
    push rdi
    push rbp
    push r8
    push r9
    push r10
    push r11
    push r12
    push r13
    push r14
    push r15
    mov rdi, rsp
    and rsp, -16
    cld
    call trap_dispatch
    mov rsp, rax
    pop r15
    pop r14
    pop r13
    pop r12
    pop r11
    pop r10
    pop r9
    pop r8
    pop rbp
    pop rdi
    pop rsi
    pop rdx
    pop rcx
    pop rbx
    pop rax
    add rsp, 16
    iretq
    .popsection
"#
);

extern "C" {
    pub fn gp_entry();
    pub fn pf_entry();
    pub fn timer_entry();
    pub fn syscall_entry();
}

/// # Safety
/// `frame` must point to a complete, uniquely accessible trap frame on the
/// active kernel stack. Interrupts must be disabled on entry.
#[no_mangle]
pub unsafe extern "C" fn trap_dispatch(frame: *mut TrapFrame) -> *mut TrapFrame {
    // SAFETY: The assembly caller constructs the frame and grants exclusive
    // access while dispatch runs.
    let frame = unsafe { &mut *frame };
    match frame.vector {
        32 => {
            crate::pic::eoi(0);
            crate::interrupts::tick();
            crate::scheduler::schedule(frame)
        }
        128 => {
            if frame.cs & 3 == 3 && crate::scheduler::current_is_linux() {
                let pid = crate::scheduler::current_pid();
                crate::println!("[SEC] pid {} killed: Linux process used int 0x80", pid);
                crate::secevents::record(crate::secevents::KILLED_WRONG_SYSCALL, 0x80, pid);
                crate::scheduler::kill_current();
                crate::scheduler::schedule(frame)
            } else if frame.cs & 3 == 3 && crate::syscall::handle(frame) {
                crate::scheduler::schedule(frame)
            } else {
                frame
            }
        }
        129 => {
            if !crate::scheduler::current_is_linux() {
                let pid = crate::scheduler::current_pid();
                crate::println!("[SEC] pid {} killed: native process used SYSCALL", pid);
                crate::secevents::record(crate::secevents::KILLED_WRONG_SYSCALL, 0x81, pid);
                crate::scheduler::kill_current();
                crate::scheduler::schedule(frame)
            } else if crate::linux::handle(frame) {
                crate::scheduler::schedule(frame)
            } else {
                frame
            }
        }
        13 | 14 => {
            if frame.cs & 3 == 3 {
                let pid = crate::scheduler::current_pid();
                crate::secevents::record(crate::secevents::KILLED_FAULT, frame.vector as u8, pid);
                if frame.vector == 14 {
                    let address = x86_64::registers::control::Cr2::read_raw();
                    crate::println!(
                        "[SEC] pid {} killed: page fault at CR2 {:#x}, rip={:#x}",
                        pid, address, frame.rip
                    );
                } else {
                    crate::println!(
                        "[SEC] pid {} killed: general protection fault, rip={:#x}",
                        pid, frame.rip
                    );
                }
                crate::scheduler::kill_current();
                crate::scheduler::schedule(frame)
            } else {
                crate::println!(
                    "FATAL: kernel exception vector={} error={:#x} rip={:#x}",
                    frame.vector, frame.error, frame.rip
                );
                x86_64::instructions::interrupts::disable();
                loop {
                    x86_64::instructions::hlt();
                }
            }
        }
        _ => frame,
    }
}
