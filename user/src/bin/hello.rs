#![no_std]
#![no_main]

use user::{entry, send};

fn main() {
    let _ = send(0, b"hello from a Rust user program\n", None);
    let _ = send(0, b"type on the keyboard:\n", None);
}

entry!(main);
