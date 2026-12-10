use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use spin::Lazy;
use x86_64::structures::idt::{InterruptDescriptorTable, InterruptStackFrame};

static IRQ_PENDING: [AtomicBool; 16] = [const { AtomicBool::new(false) }; 16];
static IDT: Lazy<InterruptDescriptorTable> = Lazy::new(|| {
    let mut idt = InterruptDescriptorTable::new();
    idt.breakpoint.set_handler_fn(breakpoint_handler);
    idt[33].set_handler_fn(keyboard_handler);
    idt[44].set_handler_fn(mouse_handler);
    // SAFETY: All installed handlers have valid static entry points and the
    // configured IST stack is permanently allocated.
    unsafe {
        idt.double_fault.set_handler_fn(double_fault_handler)
            .set_stack_index(crate::gdt::double_fault_ist_index());
        idt.general_protection_fault.set_handler_addr(x86_64::VirtAddr::new(crate::trap::gp_entry as usize as u64));
        idt.page_fault.set_handler_addr(x86_64::VirtAddr::new(crate::trap::pf_entry as usize as u64));
        idt[32].set_handler_addr(x86_64::VirtAddr::new(crate::trap::timer_entry as usize as u64));
        idt[0x80].set_handler_addr(x86_64::VirtAddr::new(crate::trap::syscall_entry as usize as u64))
            .set_privilege_level(x86_64::PrivilegeLevel::Ring3);
    }
    idt
});

static TICKS: AtomicU64 = AtomicU64::new(0);

pub fn init() { IDT.load(); }
pub fn tick() { TICKS.fetch_add(1, Ordering::Relaxed); }

pub fn supports_irq(number: u8) -> bool {
    matches!(number, 1 | 12) && usize::from(number) < IRQ_PENDING.len()
}

pub fn take_irq(number: u8) -> bool {
    IRQ_PENDING.get(usize::from(number)).is_some_and(|v| v.swap(false, Ordering::AcqRel))
}

extern "x86-interrupt" fn breakpoint_handler(_frame: InterruptStackFrame) {
    crate::println!("[ OK ] Breakpoint exception handled");
}

extern "x86-interrupt" fn double_fault_handler(_frame: InterruptStackFrame, _error: u64) -> ! {
    crate::serial_println!("FATAL: double fault");
    loop { x86_64::instructions::hlt(); }
}

extern "x86-interrupt" fn keyboard_handler(_frame: InterruptStackFrame) {
    IRQ_PENDING[1].store(true, Ordering::Release);
    crate::pic::eoi(1);
}

extern "x86-interrupt" fn mouse_handler(_frame: InterruptStackFrame) {
    IRQ_PENDING[12].store(true, Ordering::Release);
    crate::pic::eoi(12);
}
