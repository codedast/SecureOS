#![no_std]
#![no_main]

use user::{entry, irq_wait, port_in, send, yield_now};

fn letter(code: u8, base: u8, keys: &[u8], shift: bool) -> Option<u8> {
    let index = code.checked_sub(base)? as usize;
    let byte = *keys.get(index)?;
    Some(if shift { byte.to_ascii_uppercase() } else { byte })
}

fn main() {
    let mut shift = false;
    loop {
        match irq_wait(1) {
            Ok(_) => {}
            Err(-11) => { let _ = yield_now(); continue; }
            Err(_) => return,
        }
        let Ok(code) = port_in(0, 0x60) else { return };
        let code = code as u8;
        match code {
            0x2a | 0x36 => shift = true,
            0xaa | 0xb6 => shift = false,
            c if c & 0x80 != 0 => {}
            0x02..=0x0b => {
                let normal = b"1234567890";
                let shifted = b"!@#$%^&*()";
                let value = if shift { shifted[(code - 2) as usize] } else { normal[(code - 2) as usize] };
                let _ = send(2, &[value], None);
            }
            0x10..=0x19 => if let Some(value) = letter(code, 0x10, b"qwertyuiop", shift) { let _ = send(2, &[value], None); },
            0x1e..=0x26 => if let Some(value) = letter(code, 0x1e, b"asdfghjkl", shift) { let _ = send(2, &[value], None); },
            0x2c..=0x32 => if let Some(value) = letter(code, 0x2c, b"zxcvbnm", shift) { let _ = send(2, &[value], None); },
            0x39 => { let _ = send(2, b" ", None); }
            0x1c => { let _ = send(2, b"\n", None); }
            0x0e => { let _ = send(2, &[8], None); }
            _ => {
                // Punctuation: (scancode, normal, shifted).
                const PUNCT: [(u8, u8, u8); 11] = [
                    (0x0c, b'-', b'_'), (0x0d, b'=', b'+'), (0x1a, b'[', b'{'),
                    (0x1b, b']', b'}'), (0x27, b';', b':'), (0x28, b'\'', b'"'),
                    (0x29, b'`', b'~'), (0x2b, b'\\', b'|'), (0x33, b',', b'<'),
                    (0x34, b'.', b'>'), (0x35, b'/', b'?'),
                ];
                if let Some(&(_, normal, shifted)) = PUNCT.iter().find(|p| p.0 == code) {
                    let _ = send(2, &[if shift { shifted } else { normal }], None);
                }
            }
        }
    }
}

entry!(main);
