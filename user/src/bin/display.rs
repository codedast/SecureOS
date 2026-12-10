#![no_std]
#![no_main]

use user::{entry, fb_info, fb_map, recv, yield_now, FbInfo};

const FB: u64 = 0x4000_1000_0000;
const SCALE: usize = 2;

struct Screen {
    ptr: *mut u8,
    len: usize,
    info: FbInfo,
    column: usize,
    row: usize,
}

impl Screen {
    fn pixel(&mut self, x: usize, y: usize, color: [u8; 3]) {
        let Some(offset) = y
            .checked_mul(self.info.stride as usize)
            .and_then(|v| v.checked_add(x))
            .and_then(|v| v.checked_mul(self.info.bpp as usize))
        else { return };
        let Some(end) = offset.checked_add(self.info.bpp as usize) else { return };
        if x >= self.info.width as usize || y >= self.info.height as usize || end > self.len { return; }
        // SAFETY: The mapped framebuffer address and checked offset are within
        // the framebuffer's mapped byte length.
        unsafe {
            match self.info.format {
                0 if self.info.bpp >= 3 => core::ptr::copy_nonoverlapping(color.as_ptr(), self.ptr.add(offset), 3),
                1 if self.info.bpp >= 3 => {
                    *self.ptr.add(offset) = color[2];
                    *self.ptr.add(offset + 1) = color[1];
                    *self.ptr.add(offset + 2) = color[0];
                }
                2 => *self.ptr.add(offset) = color[1],
                _ => {}
            }
        }
    }

    fn clear(&mut self) {
        for y in 0..self.info.height as usize {
            for x in 0..self.info.width as usize { self.pixel(x, y, [8, 45, 28]); }
        }
    }

    fn newline(&mut self) {
        self.column = 0;
        self.row += 1;
        let rows = self.info.height as usize / (8 * SCALE);
        if self.row >= rows { self.row = rows.saturating_sub(1); }
    }

    fn draw(&mut self, byte: u8) {
        if byte == 12 {
            self.clear();
            self.column = 0;
            self.row = 0;
            return;
        }
        if byte == b'\n' { self.newline(); return; }
        if byte == 8 { self.column = self.column.saturating_sub(1); return; }
        if !(0x20..=0x7e).contains(&byte) { return; }
        let glyph = user::font::FONT[(byte - 0x20) as usize];
        let x0 = self.column * 8 * SCALE;
        let y0 = self.row * 8 * SCALE;
        for gy in 0..8 {
            for gx in 0..8 {
                let color = if glyph[gy] & (0x80 >> gx) != 0 { [235, 240, 245] } else { [8, 45, 28] };
                for sy in 0..SCALE {
                    for sx in 0..SCALE { self.pixel(x0 + gx * SCALE + sx, y0 + gy * SCALE + sy, color); }
                }
            }
        }
        self.column += 1;
        if self.column >= self.info.width as usize / (8 * SCALE) { self.newline(); }
    }

    fn text(&mut self, text: &[u8]) {
        for &byte in text { self.draw(byte); }
    }
}

fn main() {
    let mut info = FbInfo { width: 0, height: 0, stride: 0, bpp: 0, format: 0, byte_len: 0 };
    if fb_info(0, &mut info).is_err() { return; }
    let Ok(length) = fb_map(0, FB) else { return };
    let mut screen = Screen {
        ptr: FB as *mut u8,
        len: core::cmp::min(length as usize, info.byte_len as usize),
        info,
        column: 0,
        row: 0,
    };
    screen.clear();
    screen.text(b"SecureOS display driver (user mode)\n");
    let mut buffer = [0u8; 64];
    loop {
        match recv(1, &mut buffer) {
            Ok(message) => screen.text(&buffer[..message.len]),
            Err(-11) => { let _ = yield_now(); }
            Err(_) => return,
        }
    }
}

entry!(main);
