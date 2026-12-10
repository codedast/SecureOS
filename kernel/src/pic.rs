use core::arch::asm;

const PIC1_COMMAND: u16 = 0x20;
const PIC1_DATA: u16 = 0x21;
const PIC2_COMMAND: u16 = 0xa0;
const PIC2_DATA: u16 = 0xa1;
const PIT_COMMAND: u16 = 0x43;
const PIT_CHANNEL0: u16 = 0x40;

pub fn init() {
    // SAFETY: The kernel initializes and owns the legacy PIC and PIT ports.
    unsafe {
        outb(PIC1_COMMAND, 0x11);
        io_wait();
        outb(PIC2_COMMAND, 0x11);
        io_wait();
        outb(PIC1_DATA, 32);
        io_wait();
        outb(PIC2_DATA, 40);
        io_wait();
        outb(PIC1_DATA, 4);
        io_wait();
        outb(PIC2_DATA, 2);
        io_wait();
        outb(PIC1_DATA, 0x01);
        io_wait();
        outb(PIC2_DATA, 0x01);
        io_wait();
        outb(PIC1_DATA, 0xf8); // IRQ0, IRQ1 and IRQ2 (cascade).
        outb(PIC2_DATA, 0xef); // IRQ12 (slave input 4).

        let divisor: u16 = 11932; // 1,193,182 Hz / 100 Hz.
        outb(PIT_COMMAND, 0x36);
        outb(PIT_CHANNEL0, divisor as u8);
        outb(PIT_CHANNEL0, (divisor >> 8) as u8);
    }
}

pub fn eoi(irq: u8) {
    // SAFETY: PIC EOI commands are valid for acknowledged hardware IRQs.
    unsafe {
        if irq >= 8 {
            outb(PIC2_COMMAND, 0x20);
        }
        outb(PIC1_COMMAND, 0x20);
    }
}

/// The caller must have I/O permission and own the addressed device register.
unsafe fn outb(port: u16, value: u8) {
    // SAFETY: The caller guarantees valid port I/O permission and ownership.
    unsafe {
        asm!("out dx, al", in("dx") port, in("al") value,
            options(nomem, nostack, preserves_flags));
    }
}

unsafe fn io_wait() {
    // SAFETY: Port 0x80 is the conventional legacy I/O delay port.
    unsafe { outb(0x80, 0) };
}
