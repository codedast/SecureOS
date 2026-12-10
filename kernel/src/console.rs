use bootloader_api::info::{FrameBuffer, PixelFormat};
use core::fmt::{self, Write};
use spin::Mutex;

use crate::cap::FramebufferInfo;

const SCALE: usize = 2;
const CELL_W: usize = 8 * SCALE;
const CELL_H: usize = 8 * SCALE;
const FG: [u8; 3] = [230, 235, 240];
const BG: [u8; 3] = [8, 16, 32];

static CONSOLE: Mutex<Option<Console>> = Mutex::new(None);

struct Console {
    buffer: &'static mut [u8],
    width: usize,
    height: usize,
    stride: usize,
    bpp: usize,
    format: PixelFormat,
    column: usize,
    row: usize,
}

pub fn init(framebuffer: Option<FrameBuffer>) {
    let Some(framebuffer) = framebuffer else { return };
    let info = framebuffer.info();
    let mut console = Console {
        buffer: framebuffer.into_buffer(),
        width: info.width,
        height: info.height,
        stride: info.stride,
        bpp: info.bytes_per_pixel,
        format: info.pixel_format,
        column: 0,
        row: 0,
    };
    console.clear();
    *CONSOLE.lock() = Some(console);
}

pub fn release_screen() -> Option<(u64, FramebufferInfo)> {
    let mut guard = CONSOLE.lock();
    let console = guard.take()?;
    let virtual_start = console.buffer.as_ptr() as u64;
    let physical = crate::memory::MAPPER
        .lock()
        .as_ref()
        .and_then(|mapper| {
            crate::memory::translate_addr(
                x86_64::VirtAddr::new(virtual_start),
                mapper,
            )
        })?
        .as_u64();
    let format = match console.format {
        PixelFormat::Rgb => 0,
        PixelFormat::Bgr => 1,
        PixelFormat::U8 => 2,
        _ => return None,
    };
    Some((physical, FramebufferInfo {
        width: console.width as u64,
        height: console.height as u64,
        stride: console.stride as u64,
        bpp: console.bpp as u64,
        format,
        byte_len: console.buffer.len() as u64,
    }))
}

pub fn _print(args: fmt::Arguments<'_>) {
    x86_64::instructions::interrupts::without_interrupts(|| {
        if let Some(console) = CONSOLE.lock().as_mut() {
            let _ = console.write_fmt(args);
        }
    });
}

pub fn try_write_uptime(_seconds: u64) {}

impl Console {
    fn valid(&self) -> bool {
        self.bpp != 0
            && self.width <= self.stride
            && self.buffer.len() >= self.stride * self.bpp * self.height
    }

    fn clear(&mut self) {
        for y in 0..self.height {
            for x in 0..self.width {
                self.pixel(x, y, BG);
            }
        }
    }

    fn pixel(&mut self, x: usize, y: usize, color: [u8; 3]) {
        if !self.valid() || x >= self.width || y >= self.height {
            return;
        }
        let Some(offset) = y.checked_mul(self.stride)
            .and_then(|v| v.checked_add(x))
            .and_then(|v| v.checked_mul(self.bpp))
        else { return };
        let Some(end) = offset.checked_add(self.bpp) else { return };
        if end > self.buffer.len() { return; }
        match self.format {
            PixelFormat::Rgb if self.bpp >= 3 => self.buffer[offset..offset + 3].copy_from_slice(&color),
            PixelFormat::Bgr if self.bpp >= 3 => {
                self.buffer[offset] = color[2];
                self.buffer[offset + 1] = color[1];
                self.buffer[offset + 2] = color[0];
            }
            PixelFormat::U8 => self.buffer[offset] =
                ((color[0] as u16 + color[1] as u16 + color[2] as u16) / 3) as u8,
            _ => {}
        }
    }

    fn newline(&mut self) {
        self.column = 0;
        self.row += 1;
        if self.row >= self.height / CELL_H {
            self.row = self.height / CELL_H - 1;
        }
    }
}

impl Write for Console {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        for byte in text.bytes() {
            match byte {
                b'\n' => self.newline(),
                b'\r' => self.column = 0,
                _ => {
                    self.column += 1;
                    if self.column >= self.width / CELL_W {
                        self.newline();
                    }
                }
            }
        }
        Ok(())
    }
}

#[macro_export]
macro_rules! print {
    ($($arg:tt)*) => {{
        x86_64::instructions::interrupts::without_interrupts(|| {
            $crate::console::_print(core::format_args!($($arg)*));
            $crate::serial::_print(core::format_args!($($arg)*));
        });
    }};
}

#[macro_export]
macro_rules! println {
    () => ($crate::print!("\n"));
    ($fmt:expr) => ($crate::print!(concat!($fmt, "\n")));
    ($fmt:expr, $($arg:tt)*) => ($crate::print!(concat!($fmt, "\n"), $($arg)*));
}
