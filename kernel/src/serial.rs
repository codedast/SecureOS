use core::{arch::asm, fmt};
use spin::Mutex;

const COM1: u16 = 0x3f8;
static SERIAL: Mutex<Serial> = Mutex::new(Serial);

struct Serial;

pub fn init() {
    let _guard = SERIAL.lock();
    // SAFETY: The kernel owns the legacy COM1 UART during early boot.
    unsafe {
        outb(COM1 + 3, 0x03);
        outb(COM1 + 1, 0x00);
        outb(COM1 + 3, 0x83);
        outb(COM1, 0x01);
        outb(COM1 + 1, 0x00);
        outb(COM1 + 3, 0x03);
        outb(COM1 + 2, 0x07);
        outb(COM1 + 4, 0x03);
    }
}

pub fn _print(args: fmt::Arguments<'_>) {
    let _guard = SERIAL.lock();
    let _ = fmt::write(&mut Serial, args);
}

impl fmt::Write for Serial {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        for byte in text.bytes() {
            if byte == b'\n' {
                self.write_byte(b'\r');
            }
            self.write_byte(byte);
        }
        Ok(())
    }
}

impl Serial {
    fn write_byte(&mut self, byte: u8) {
        for _ in 0..100_000 {
            // SAFETY: COM1 is owned by this driver; reading its line-status register
            // is valid at ring 0.
            let ready = unsafe { inb(COM1 + 5) } & 0x20 != 0;
            if ready {
                // SAFETY: DLAB is clear and the status register reports the
                // transmitter holding register is ready.
                unsafe { outb(COM1, byte) };
                return;
            }
        }
    }
}

/// The caller must have I/O permission and own the addressed device register.
unsafe fn outb(port: u16, value: u8) {
    // SAFETY: The caller guarantees valid I/O permission and register ownership.
    unsafe {
        asm!("out dx, al", in("dx") port, in("al") value,
            options(nomem, nostack, preserves_flags));
    }
}

/// The caller must have I/O permission and own the addressed device register.
unsafe fn inb(port: u16) -> u8 {
    let value: u8;
    // SAFETY: The caller guarantees valid I/O permission and register ownership.
    unsafe {
        asm!("in al, dx", in("dx") port, out("al") value,
            options(nomem, nostack, preserves_flags));
    }
    value
}

#[macro_export]
macro_rules! serial_print {
    ($($arg:tt)*) => ($crate::serial::_print(core::format_args!($($arg)*)));
}

#[macro_export]
macro_rules! serial_println {
    () => ($crate::serial_print!("\n"));
    ($fmt:expr) => ($crate::serial_print!(concat!($fmt, "\n")));
    ($fmt:expr, $($arg:tt)*) => ($crate::serial_print!(concat!($fmt, "\n"), $($arg)*));
}
