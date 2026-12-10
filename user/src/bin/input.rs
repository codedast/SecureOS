#![no_std]
#![no_main]

use user::{exit, irq_wait, port_in, port_out, send_bytes, yield_now};

user::entry!(main);

const DATA_CAP: u64 = 0;
const CTL_CAP: u64 = 1;
const KEY_IRQ: u64 = 2;
const AUX_IRQ: u64 = 3;
const COMPOSITOR: u64 = 4;
const DATA: u64 = 0x60;
const CTL: u64 = 0x64;
const OUTPUT_FULL: u8 = 1;
const INPUT_FULL: u8 = 2;
const AUX: u8 = 1 << 5;
const BAD_DATA: u8 = (1 << 6) | (1 << 7);
const POLLS: usize = 10_000;
const EMPTY: i64 = -11;

type Io<T> = Result<T, ()>;

fn status() -> Io<u8> { port_in(CTL_CAP, CTL).map(|v| v as u8).map_err(|_| ()) }

fn read_ready() -> Io<Option<(u8, u8)>> {
    let s = status()?;
    if s & OUTPUT_FULL == 0 { return Ok(None); }
    let byte = port_in(DATA_CAP, DATA).map_err(|_| ())? as u8;
    Ok(Some((s, byte)))
}

fn write(cap: u64, port: u64, byte: u8) -> Io<()> {
    for _ in 0..POLLS {
        if status()? & INPUT_FULL == 0 {
            return port_out(cap, port, u64::from(byte)).map(|_| ()).map_err(|_| ());
        }
    }
    Err(())
}

fn command(byte: u8) -> Io<()> { write(CTL_CAP, CTL, byte) }
fn data(byte: u8) -> Io<()> { write(DATA_CAP, DATA, byte) }

fn emit(bytes: &[u8]) {
    // Bound IPC backpressure so a stalled compositor cannot stop the controller drain.
    for _ in 0..4 {
        match send_bytes(COMPOSITOR, bytes) {
            Ok(_) => return,
            Err(-24) => { let _ = yield_now(); }
            Err(_) => exit(1),
        }
    }
}

fn configure_controller() -> Io<()> {
    // Inhibit keyboard traffic so no scancode can be mistaken for the config reply.
    command(0xad)?;
    let configured = (|| {
        command(0xa8)?;
        for _ in 0..POLLS {
            match read_ready()? {
                Some((s, byte)) if s & (AUX | BAD_DATA) == 0 => emit(&[b'K', byte]),
                Some(_) => {}
                None => {
                    command(0x20)?;
                    for _ in 0..POLLS {
                        if let Some((s, config)) = read_ready()? {
                            if s & (AUX | BAD_DATA) == 0 {
                                command(0x60)?;
                                return data((config | 0x03) & !0x20);
                            }
                        }
                    }
                    return Err(());
                }
            }
        }
        Err(())
    })();
    let keyboard_enabled = command(0xae);
    configured.and(keyboard_enabled)
}

fn mouse_command(byte: u8) -> Io<()> {
    command(0xd4)?;
    data(byte)?;
    for _ in 0..POLLS {
        if let Some((s, value)) = read_ready()? {
            if s & BAD_DATA != 0 { continue; }
            if s & AUX == 0 {
                emit(&[b'K', value]);
            } else if value == 0xfa {
                return Ok(());
            } else if matches!(value, 0xfe | 0xfc | 0xfd) {
                return Err(());
            }
        }
    }
    Err(())
}

struct Mouse {
    packet: [u8; 3],
    len: usize,
}

impl Mouse {
    fn push(&mut self, byte: u8) {
        if self.len == 0 && byte & 0x08 == 0 { return; }
        self.packet[self.len] = byte;
        self.len += 1;
        if self.len != 3 { return; }
        self.len = 0;

        let [flags, x, y] = self.packet;
        if flags & 0xc0 != 0 { return; }
        // The header supplies the ninth bit of each signed displacement.
        let signed = |low, sign| i16::from(low) - if flags & sign != 0 { 256 } else { 0 };
        let dx = signed(x, 0x10).to_le_bytes();
        let dy = (-signed(y, 0x20)).to_le_bytes();
        emit(&[b'M', dx[0], dx[1], dy[0], dy[1], flags & 0x07]);
    }
}

fn main() {
    if configure_controller().is_err() { exit(1); }
    // Keep the keyboard operational if no mouse acknowledges initialization.
    let mouse_enabled = mouse_command(0xf6).and_then(|()| mouse_command(0xf4)).is_ok();
    let mut mouse = Mouse { packet: [0; 3], len: 0 };
    loop {
        // Drain even on the first pass: a byte may already be buffered.
        loop {
            match read_ready() {
                Ok(Some((s, byte))) if s & AUX == 0 => {
                    if s & BAD_DATA == 0 { emit(&[b'K', byte]); }
                }
                Ok(Some((s, byte))) if mouse_enabled => {
                    if s & BAD_DATA == 0 { mouse.push(byte); } else { mouse.len = 0; }
                }
                Ok(Some(_)) => {}
                Ok(None) => break,
                Err(()) => exit(1),
            }
        }
        let key = irq_wait(KEY_IRQ);
        let aux = irq_wait(AUX_IRQ);
        match (key, aux) {
            (Err(EMPTY), Err(EMPTY)) => { let _ = yield_now(); }
            (Ok(_), Ok(_) | Err(EMPTY)) | (Err(EMPTY), Ok(_)) => {}
            _ => exit(1),
        }
    }
}
