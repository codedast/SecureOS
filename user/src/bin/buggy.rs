#![no_std]
#![no_main]

use core::arch::asm;
use user::{entry, port_in, port_out, send};

fn main() {
    let _ = send(1, b"buggy driver: trying forbidden things\n", None);
    let _ = port_in(0, 0x64);
    let _ = port_out(0, 0x60, 0xff);

    // SAFETY: This intentionally performs forbidden I/O to verify that ring-3
    // execution without IOPL is terminated by a general-protection fault.
    unsafe {
        asm!("in al, dx", in("dx") 0x64u16, out("al") _);
    }

    let _ = send(1, b"ESCAPED - SECURITY BUG\n", None);
}

entry!(main);
