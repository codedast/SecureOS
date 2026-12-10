use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};
use spin::Mutex;
use x86_64::{
    instructions::interrupts,
    registers::control::{Cr3, Cr3Flags},
    structures::paging::{PhysFrame, Size4KiB},
};

use crate::{cap::Capability, process::{Personality, Process, State}, trap::TrapFrame};

struct Scheduler { table: Vec<Process>, current: usize }

static SCHEDULER: Mutex<Option<Scheduler>> = Mutex::new(None);
static IDLE_RSP: AtomicU64 = AtomicU64::new(0);
static KERNEL_CR3: Mutex<Option<(PhysFrame<Size4KiB>, Cr3Flags)>> = Mutex::new(None);

pub fn init() {
    interrupts::without_interrupts(|| {
        *KERNEL_CR3.lock() = Some(Cr3::read());
        *SCHEDULER.lock() = Some(Scheduler { table: Vec::new(), current: 0 });
    });
}

pub fn spawn(elf: &[u8], caps: &[Capability], personality: Personality, supervisor: Option<usize>) -> Option<usize> {
    spawn_inner(elf, caps, personality, false, supervisor, &[b"linuxapp"])
}

/// Spawns a Linux-personality program with an explicit argv (argv[0] selects
/// the busybox applet, for example).
pub fn spawn_linux(elf: &[u8], caps: &[Capability], supervisor: Option<usize>, argv: &[&[u8]]) -> Option<usize> {
    spawn_inner(elf, caps, Personality::Linux, false, supervisor, argv)
}

pub fn spawn_quiet(elf: &[u8], caps: &[Capability]) -> Option<usize> {
    spawn_inner(elf, caps, Personality::Native, true, None, &[b"native"])
}

fn spawn_inner(
    elf: &[u8],
    caps: &[Capability],
    personality: Personality,
    quiet: bool,
    supervisor: Option<usize>,
    argv: &[&[u8]],
) -> Option<usize> {
    interrupts::without_interrupts(|| {
        let mut guard = SCHEDULER.lock();
        let scheduler = guard.as_mut()?;
        let pid = scheduler.table.len() + 1;
        let process = Process::new(pid, elf, caps, personality, quiet, supervisor, argv)?;
        scheduler.table.push(process);
        Some(pid)
    })
}

pub fn with_current<R>(f: impl FnOnce(&Process) -> R) -> Option<R> {
    interrupts::without_interrupts(|| {
        let guard = SCHEDULER.lock();
        let scheduler = guard.as_ref()?;
        let index = scheduler.current.checked_sub(1)?;
        let process = scheduler.table.get(index)?;
        if process.state == State::Running { Some(f(process)) } else { None }
    })
}

pub fn with_current_mut<R>(f: impl FnOnce(&mut Process) -> R) -> Option<R> {
    interrupts::without_interrupts(|| {
        let mut guard = SCHEDULER.lock();
        let scheduler = guard.as_mut()?;
        let index = scheduler.current.checked_sub(1)?;
        let process = scheduler.table.get_mut(index)?;
        if process.state == State::Running { Some(f(process)) } else { None }
    })
}

pub fn with_pid<R>(pid: usize, f: impl FnOnce(&Process) -> R) -> Option<R> {
    interrupts::without_interrupts(|| {
        let guard = SCHEDULER.lock();
        let process = guard.as_ref()?.table.get(pid.checked_sub(1)?)?;
        Some(f(process))
    })
}

pub fn with_pid_mut<R>(pid: usize, f: impl FnOnce(&mut Process) -> R) -> Option<R> {
    interrupts::without_interrupts(|| {
        let mut guard = SCHEDULER.lock();
        let process = guard.as_mut()?.table.get_mut(pid.checked_sub(1)?)?;
        Some(f(process))
    })
}

pub fn current_pid() -> usize { with_current(|p| p.pid).unwrap_or(0) }
pub fn current_is_quiet() -> bool { with_current(|p| p.quiet).unwrap_or(false) }
pub fn current_is_linux() -> bool { with_current(|p| p.personality == Personality::Linux).unwrap_or(false) }

pub fn kill_current() {
    interrupts::without_interrupts(|| {
        if let Some(s) = SCHEDULER.lock().as_mut() {
            if s.current != 0 {
                if let Some(p) = s.table.get_mut(s.current - 1) { p.state = State::Dead; }
            }
        }
    });
}

pub fn schedule(frame: &mut TrapFrame) -> *mut TrapFrame {
    let mut guard = SCHEDULER.lock();
    let scheduler = match guard.as_mut() { Some(v) => v, None => return frame };
    let current = scheduler.current;
    if current == 0 {
        IDLE_RSP.store(frame as *mut TrapFrame as u64, Ordering::Relaxed);
    } else if let Some(process) = scheduler.table.get_mut(current - 1) {
        if process.state == State::Running {
            process.rsp = frame as *mut TrapFrame as u64;
            process.state = State::Ready;
        }
    }
    let count = scheduler.table.len();
    let next = if count == 0 { None } else {
        (0..count).map(|step| (current + step) % count)
            .find(|&i| scheduler.table[i].state == State::Ready)
    };
    let kernel = match *KERNEL_CR3.lock() { Some(v) => v, None => return frame };
    let (rsp, cr3, stack, fs_base) = match next {
        Some(index) => {
            let p = &mut scheduler.table[index];
            p.state = State::Running;
            scheduler.current = p.pid;
            (p.rsp, p.cr3, Some(p.kernel_stack_top()), p.fs_base)
        }
        None => {
            let rsp = IDLE_RSP.load(Ordering::Relaxed);
            if rsp == 0 { return frame; }
            scheduler.current = 0;
            (rsp, kernel.0, None, 0)
        }
    };
    drop(guard);
    if Cr3::read() != (cr3, kernel.1) {
        // SAFETY: The selected address space shares the kernel mappings and is live during the context switch.
        unsafe { Cr3::write(cr3, kernel.1) };
    }
    if let Some(top) = stack { crate::gdt::set_kernel_stack(top); }
    write_fs_base(fs_base);
    crate::linux::set_kernel_rsp(stack.map(|v| v.as_u64()).unwrap_or(0));
    rsp as *mut TrapFrame
}

fn write_fs_base(base: u64) {
    // SAFETY: The scheduler restores a process-owned FS base (or zero for idle) on the single CPU.
    unsafe {
        core::arch::asm!(
            "wrmsr",
            in("ecx") 0xc000_0100u32,
            in("eax") base as u32,
            in("edx") (base >> 32) as u32,
            options(nostack, preserves_flags)
        );
    }
}

/// Records a program's name (shown by the Settings app).
pub fn set_name(pid: usize, name: &str) {
    let _ = with_pid_mut(pid, |p| {
        let n = name.len().min(16);
        p.name[..n].copy_from_slice(&name.as_bytes()[..n]);
        p.name_len = n as u8;
    });
}

/// Number of process slots (pids 1..=count).
pub fn process_count() -> usize {
    interrupts::without_interrupts(|| SCHEDULER.lock().as_ref().map_or(0, |s| s.table.len()))
}
