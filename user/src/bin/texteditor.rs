#![no_std]
#![no_main]

use core::fmt::{self, Write};
use core::ptr::write_volatile;
use noto_sans_mono_bitmap::{get_raster, get_raster_width, FontWeight, RasterHeight};
use user::{recv, send_bytes, send_with_grant, shm_create, shm_map, yield_now};

user::entry!(main);

const W: usize = 640;
const H: usize = 420;
const PAGES: u64 = ((W * H * 4 + 4095) / 4096) as u64;
const FB_ADDR: u64 = 0x4000_1C00_0000;
const COMPOSITOR: u64 = 0;
const EDITOR_IN: u64 = 1;
const MEMORY: u64 = 2;
const FS_SEND: u64 = 3;
const EDITOR_REPLY: u64 = 4;
const EMPTY: i64 = -11;
const CAPACITY: usize = 16_384;
const MAX_FILE: usize = CAPACITY; // whole editor buffer (16 KiB)
const PATH_MAX: usize = 120;
const CHUNK: usize = 500;
const MAX_POLLS: usize = 200_000;

const WEIGHT: FontWeight = FontWeight::Regular;
const SIZE: RasterHeight = RasterHeight::Size16;
const BG: u32 = 0x1e1e1e;
const GUTTER: u32 = 0x252526;
const NUMBERS: u32 = 0x858585;
const TEXT: u32 = 0xd4d4d4;
const CURRENT: u32 = 0x2a2d2e;
const CARET: u32 = 0xaeafad;
const DIM_CARET: u32 = 0x686968;
const STATUS: u32 = 0x2d2d30;
const ERROR: u32 = 0xf48771;
const HEADER: u32 = 0x2d2d30;

static mut EDITOR: Editor = Editor {
    text: [0; CAPACITY],
    len: 0,
    cursor: 0,
    top: 0,
    left: 0,
    focused: false,
    name: [0; PATH_MAX],
    name_len: 0,
    modified: false,
    prompt: Prompt::None,
    prompt_name: [0; PATH_MAX],
    prompt_len: 0,
    message: [0; 64],
    message_len: 0,
    message_error: false,
};
/// Event buffer: one IPC message (at most 600 bytes).
static mut MESSAGE: [u8; 600] = [0; 600];

struct Layout {
    cell: usize,
    glyph_h: usize,
    line_h: usize,
    gutter: usize,
    text_x: usize,
    header_h: usize,
    status_y: usize,
    rows: usize,
    cols: usize,
}

impl Layout {
    fn new() -> Self {
        let cell = get_raster_width(WEIGHT, SIZE);
        let glyph_h = get_raster('M', WEIGHT, SIZE).map_or(16, |g| g.raster().len());
        let line_h = glyph_h + 4;
        let header_h = line_h + 12;
        let status_y = H - (line_h + 8);
        let gutter = 3 * cell + (2 * cell + 4) + 6;
        let text_x = gutter + 6;
        Self {
            cell,
            glyph_h,
            line_h,
            gutter,
            text_x,
            header_h,
            status_y,
            rows: (status_y - header_h) / line_h,
            cols: (W - text_x) / cell,
        }
    }
}

struct Framebuffer(*mut u32);

impl Framebuffer {
    fn pixel(&self, x: usize, y: usize, color: u32) {
        if x >= W || y >= H {
            return;
        }
        let index = y * W + x;
        if index >= W * H {
            return;
        }
        // SAFETY: Startup mapped a page-rounded W*H*u32 buffer at this aligned
        // address. The checked index is inside it. This process is its sole
        // writer; use raw volatile stores rather than borrowing shared pixels.
        unsafe { write_volatile(self.0.add(index), color) };
    }

    fn rect(&self, x: usize, y: usize, w: usize, h: usize, color: u32) {
        for py in y..y.saturating_add(h).min(H) {
            for px in x..x.saturating_add(w).min(W) {
                self.pixel(px, py, color);
            }
        }
    }

    fn glyph(&self, x: usize, y: usize, b: u8, fg: u32, bg: u32) {
        if b == b' ' {
            return;
        }
        if let Some(glyph) = get_raster(char::from(b), WEIGHT, SIZE) {
            for (dy, row) in glyph.raster().iter().enumerate() {
                for (dx, &alpha) in row.iter().enumerate() {
                    if alpha != 0 {
                        self.pixel(x + dx, y + dy, blend(fg, bg, alpha));
                    }
                }
            }
        }
    }

    fn label(&self, x: usize, y: usize, label: &[u8], cell: usize, fg: u32, bg: u32) {
        for (i, &b) in label.iter().enumerate() {
            self.glyph(x + i * cell, y, b, fg, bg);
        }
    }
}

fn blend(fg: u32, bg: u32, alpha: u8) -> u32 {
    let a = u32::from(alpha);
    let channel = |shift: u32| {
        ((((fg >> shift) & 0xff) * a + ((bg >> shift) & 0xff) * (255 - a) + 127) / 255)
            << shift
    };
    channel(16) | channel(8) | channel(0)
}

struct Label {
    bytes: [u8; 64],
    len: usize,
}

impl Label {
    fn new() -> Self {
        Self { bytes: [0; 64], len: 0 }
    }

    fn bytes(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}

impl Write for Label {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        if s.len() > self.bytes.len() - self.len {
            return Err(fmt::Error);
        }
        let end = self.len + s.len();
        self.bytes[self.len..end].copy_from_slice(s.as_bytes());
        self.len = end;
        Ok(())
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Prompt {
    None,
    Open,
    Save,
}

struct Editor {
    text: [u8; CAPACITY],
    len: usize,
    cursor: usize,
    top: usize,
    left: usize,
    focused: bool,
    name: [u8; PATH_MAX],
    name_len: usize,
    modified: bool,
    prompt: Prompt,
    prompt_name: [u8; PATH_MAX],
    prompt_len: usize,
    message: [u8; 64],
    message_len: usize,
    message_error: bool,
}

impl Editor {
    fn set_message(&mut self, bytes: &[u8], error: bool) {
        self.message_len = bytes.len().min(self.message.len());
        self.message[..self.message_len].copy_from_slice(&bytes[..self.message_len]);
        self.message_error = error;
    }

    fn clear_message(&mut self) {
        self.message_len = 0;
        self.message_error = false;
    }

    fn set_name(&mut self, name: &[u8]) {
        self.name_len = name.len().min(self.name.len());
        self.name[..self.name_len].copy_from_slice(&name[..self.name_len]);
    }

    fn line_start(&self, at: usize) -> usize {
        self.text[..at]
            .iter()
            .rposition(|&b| b == b'\n')
            .map_or(0, |i| i + 1)
    }

    fn line_end(&self, at: usize) -> usize {
        self.text[at..self.len]
            .iter()
            .position(|&b| b == b'\n')
            .map_or(self.len, |i| at + i)
    }

    fn line_at(&self, line: usize) -> usize {
        let mut start = 0;
        for _ in 0..line {
            let end = self.line_end(start);
            if end == self.len {
                break;
            }
            start = end + 1;
        }
        start
    }

    fn insert(&mut self, bytes: &[u8]) -> bool {
        let available = CAPACITY - self.len;
        if available == 0 {
            return false;
        }
        let input = bytes.iter().copied()
            .filter(|&b| matches!(b, b'\n' | b' '..=b'~'))
            .take(available);
        let count = input.clone().count();
        if count == 0 {
            return false;
        }
        self.text.copy_within(self.cursor..self.len, self.cursor + count);
        for (dst, b) in self.text[self.cursor..self.cursor + count].iter_mut().zip(input) {
            *dst = b;
        }
        self.cursor += count;
        self.len += count;
        self.modified = true;
        self.clear_message();
        true
    }

    fn remove_at(&mut self, at: usize) {
        self.text.copy_within(at + 1..self.len, at);
        self.len -= 1;
        self.modified = true;
        self.clear_message();
    }

    fn key(&mut self, code: u8) -> bool {
        let old = self.cursor;
        match code {
            1 => self.cursor = old.saturating_sub(1),
            2 => self.cursor = (old + 1).min(self.len),
            3 => {
                let start = self.line_start(old);
                if start != 0 {
                    let prev_end = start - 1;
                    let prev_start = self.line_start(prev_end);
                    self.cursor = (prev_start + old - start).min(prev_end);
                }
            }
            4 => {
                let end = self.line_end(old);
                if end < self.len {
                    let next = end + 1;
                    self.cursor = (next + old - self.line_start(old)).min(self.line_end(next));
                }
            }
            5 => self.cursor = self.line_start(old),
            6 => self.cursor = self.line_end(old),
            7 if old < self.len => {
                self.remove_at(old);
                return true;
            }
            8 if old != 0 => {
                self.cursor = old - 1;
                self.remove_at(self.cursor);
                return true;
            }
            9 => return self.insert(b"\n"),
            10 if CAPACITY - self.len >= 4 => return self.insert(b"    "),
            _ => {}
        }
        old != self.cursor
    }

    fn click(&mut self, x: usize, y: usize, l: &Layout) -> bool {
        if y < l.header_h || x >= W || y >= l.status_y {
            return false;
        }
        let line = self.top + ((y - l.header_h) / l.line_h).min(l.rows - 1);
        let start = self.line_at(line);
        let col = if x < l.gutter {
            0
        } else {
            self.left + x.saturating_sub(l.text_x) / l.cell
        };
        let next = (start + col).min(self.line_end(start));
        let changed = self.cursor != next;
        self.cursor = next;
        changed
    }

    fn prompt_key(&mut self, code: u8) -> bool {
        match code {
            14 => self.prompt = Prompt::None,
            9 => return true,
            8 if self.prompt_len != 0 => self.prompt_len -= 1,
            _ => {}
        }
        true
    }

    fn event(&mut self, msg: &[u8], l: &Layout) -> bool {
        match msg {
            [b'T', bytes @ ..] if self.prompt != Prompt::None => {
                let mut changed = false;
                for &b in bytes.iter() {
                    if self.prompt_len < self.prompt_name.len()
                        && valid_name_byte(b)
                    {
                        self.prompt_name[self.prompt_len] = b;
                        self.prompt_len += 1;
                        changed = true;
                    }
                }
                changed
            }
            [b'T', bytes @ ..] => self.insert(bytes),
            [b'k', code] if self.prompt != Prompt::None => self.prompt_key(*code),
            [b'k', _] => self.key(msg[1]),
            [b'P', xl, xh, yl, yh, buttons] if *buttons != 0 => {
                let x = u16::from_le_bytes([*xl, *xh]) as usize;
                let y = u16::from_le_bytes([*yl, *yh]) as usize;
                if y < l.header_h {
                    if x < 72 {
                        self.begin_prompt(Prompt::Open);
                        true
                    } else if x < 144 {
                        if self.name_len == 0 {
                            self.begin_prompt(Prompt::Save);
                        } else {
                            return true;
                        }
                        true
                    } else {
                        false
                    }
                } else {
                    self.click(x, y, l)
                }
            }
            [b'F', f] => {
                let focused = *f != 0;
                let changed = self.focused != focused;
                self.focused = focused;
                changed
            }
            [b'X'] => false,
            _ => false,
        }
    }

    fn begin_prompt(&mut self, prompt: Prompt) {
        self.prompt = prompt;
        // Paths are relative to /home/user; start in Documents like GNOME.
        let default = b"Documents/";
        self.prompt_name[..default.len()].copy_from_slice(default);
        self.prompt_len = default.len();
        self.clear_message();
    }

    fn redraw(&mut self, fb: &Framebuffer, l: &Layout) {
        let cursor_start = self.line_start(self.cursor);
        let line = self.text[..cursor_start].iter().filter(|&&b| b == b'\n').count();
        let col = self.cursor - cursor_start;
        self.top = self.top.min(line).max((line + 1).saturating_sub(l.rows));
        self.left = self.left.min(col).max((col + 1).saturating_sub(l.cols));

        fb.rect(0, 0, W, H, BG);
        fb.rect(0, 0, W, l.header_h, HEADER);
        fb.label(12, 6, b"Open", l.cell, TEXT, HEADER);
        fb.label(84, 6, b"Save", l.cell, TEXT, HEADER);
        let title = if self.name_len == 0 { b"Untitled" } else { &self.name[..self.name_len] };
        let mut title_label = Label::new();
        let _ = title_label.write_str(core::str::from_utf8(title).unwrap_or("Untitled"));
        if self.modified {
            let _ = title_label.write_str("*");
        }
        let title_x = (W.saturating_sub(title_label.len * l.cell)) / 2;
        fb.label(title_x, 6, title_label.bytes(), l.cell, TEXT, HEADER);

        fb.rect(0, l.header_h, l.gutter, l.status_y - l.header_h, GUTTER);
        let mut start = self.line_at(self.top);
        for row in 0..l.rows {
            let line_index = self.top + row;
            let end = self.line_end(start);
            let y = l.header_h + row * l.line_h;
            let current = line_index == line;
            let bg = if current { CURRENT } else { BG };
            if current {
                fb.rect(l.gutter, y, W - l.gutter, l.line_h, bg);
            }
            let mut number = Label::new();
            let _ = write!(&mut number, "{}", line_index + 1);
            let x = l.gutter - 6 - number.len * l.cell;
            fb.label(x, y + 2, number.bytes(), l.cell, NUMBERS, GUTTER);
            let first = (start + self.left).min(end);
            let last = (first + l.cols).min(end);
            fb.label(l.text_x, y + 2, &self.text[first..last], l.cell, TEXT, bg);
            if current {
                let caret_x = l.text_x + (col - self.left) * l.cell;
                let color = if self.focused { CARET } else { DIM_CARET };
                fb.rect(caret_x, y + 2, 2, l.glyph_h, color);
            }
            if end == self.len {
                break;
            }
            start = end + 1;
        }

        fb.rect(0, l.status_y, W, H - l.status_y, STATUS);
        if self.prompt != Prompt::None {
            let prefix: &[u8] = if self.prompt == Prompt::Open { b"Open file: " } else { b"Save as: " };
            fb.label(8, l.status_y + 6, prefix, l.cell, TEXT, STATUS);
            let x = 8 + prefix.len() * l.cell;
            fb.label(x, l.status_y + 6, &self.prompt_name[..self.prompt_len], l.cell, TEXT, STATUS);
            fb.rect(x + self.prompt_len * l.cell, l.status_y + 5, 2, l.glyph_h, CARET);
        } else if self.message_len != 0 {
            fb.label(8, l.status_y + 6, &self.message[..self.message_len], l.cell,
                if self.message_error { ERROR } else { TEXT }, STATUS);
        } else {
            let mut left = Label::new();
            let mut right = Label::new();
            let _ = write!(&mut left, "Ln {}, Col {}", line + 1, col + 1);
            let _ = write!(&mut right, "{} characters    English (US)    UTF-8", self.len);
            fb.label(8, l.status_y + 6, left.bytes(), l.cell, TEXT, STATUS);
            fb.label(W - 8 - right.len * l.cell, l.status_y + 6, right.bytes(), l.cell, TEXT, STATUS);
        }
    }
}

fn valid_name_byte(b: u8) -> bool {
    matches!(b, b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b' ' | b'.' | b'_' | b'-' | b'/')
}

/// A path relative to /home/user: components of 1..=58 allowed bytes,
/// no "." / ".." and no empty components (the file server checks again).
fn valid_name(path: &[u8]) -> bool {
    !path.is_empty() && path.len() <= PATH_MAX && path.iter().copied().all(valid_name_byte)
        && path.split(|&b| b == b'/').all(|c| !c.is_empty() && c.len() <= 58 && c != b"." && c != b"..")
}

/// Sends [op, path_len, path, extra]; returns the reply length.
fn path_request(op: u8, path: &[u8], extra: &[u8], reply: &mut [u8; 600]) -> Result<usize, &'static [u8]> {
    let mut msg = [0u8; 600];
    let n = 2 + path.len() + extra.len();
    if n > msg.len() { return Err(b"bad request"); }
    msg[0] = op;
    msg[1] = path.len() as u8;
    msg[2..2 + path.len()].copy_from_slice(path);
    msg[2 + path.len()..n].copy_from_slice(extra);
    let size = fs_request(&msg[..n], reply)?;
    match reply.get(..size) {
        Some([b'O', ..]) => Ok(size),
        Some([b'E', rest @ ..]) => Err(fs_error(rest)),
        _ => Err(b"bad request"),
    }
}

fn fs_request(request: &[u8], reply: &mut [u8; 600]) -> Result<usize, &'static [u8]> {
    match send_bytes(FS_SEND, request) {
        Ok(_) => {}
        Err(_) => return Err(b"file server not responding"),
    }
    for _ in 0..MAX_POLLS {
        match recv(EDITOR_REPLY, reply) {
            Ok(r) => return Ok(r.len),
            Err(EMPTY) => {
                let _ = yield_now();
            }
            Err(_) => return Err(b"file server not responding"),
        }
    }
    Err(b"file server not responding")
}

fn fs_error(reply: &[u8]) -> &'static [u8] {
    if reply.starts_with(b"locked") {
        b"Disk is locked - unlock it on the login screen"
    } else if reply.starts_with(b"denied") {
        b"Access denied - open files from the Files app"
    } else if reply.starts_with(b"not found") {
        b"not found"
    } else if reply.starts_with(b"too large") {
        b"too large"
    } else if reply.starts_with(b"full") {
        b"full"
    } else if reply.starts_with(b"not a directory") {
        b"folder not found"
    } else if reply.starts_with(b"is a directory") {
        b"that is a folder"
    } else if reply.starts_with(b"io error") {
        b"io error"
    } else {
        b"bad request"
    }
}

fn send_title(path: &[u8]) {
    let start = path.iter().rposition(|&b| b == b'/').map_or(0, |i| i + 1);
    let name = &path[start..];
    let name = &name[..name.len().min(40)];
    let mut message = [0u8; 42];
    message[0] = b'N';
    message[1] = name.len() as u8;
    message[2..2 + name.len()].copy_from_slice(name);
    let _ = send_bytes(COMPOSITOR, &message[..2 + name.len()]);
}

fn open_file(editor: &mut Editor, name: &[u8], reply: &mut [u8; 600]) {
    if !valid_name(name) {
        editor.set_message(b"Invalid path (e.g. Documents/notes.txt)", true);
        return;
    }
    let size = match path_request(b'S', name, &[], reply) {
        Ok(n) if n >= 11 && reply[1] == 1 => u64::from_le_bytes(reply[3..11].try_into().unwrap_or([0; 8])) as usize,
        Ok(_) => { editor.set_message(b"that is a folder", true); return; }
        Err(e) => { editor.set_message(e, true); return; }
    };
    if size > MAX_FILE {
        editor.set_message(b"File too large to open (max 16 KB)", true);
        return;
    }
    let mut data = [0u8; MAX_FILE];
    let mut offset = 0usize;
    while offset < size {
        let mut extra = [0u8; 10];
        extra[..8].copy_from_slice(&(offset as u64).to_le_bytes());
        extra[8..].copy_from_slice(&((size - offset).min(512) as u16).to_le_bytes());
        let n = match path_request(b'Q', name, &extra, reply) {
            Ok(n) => n - 1,
            Err(e) => { editor.set_message(e, true); return; }
        };
        if n == 0 { break; }
        let chunk = &reply[1..1 + n.min(size - offset)];
        if chunk.iter().any(|&b| b != 10 && !b.is_ascii()) {
            editor.set_message(b"Unsupported characters in file", true);
            return;
        }
        data[offset..offset + chunk.len()].copy_from_slice(chunk);
        offset += chunk.len();
    }
    let total = Some(offset);
    let len = total.unwrap_or(0);
    editor.text[..len].copy_from_slice(&data[..len]);
    editor.len = len;
    editor.cursor = 0;
    editor.top = 0;
    editor.left = 0;
    editor.set_name(name);
    editor.modified = false;
    editor.prompt = Prompt::None;
    editor.set_message(b"Opened ", false);
    let base = editor.message_len;
    let n = name.len().min(editor.message.len() - base);
    editor.message[base..base + n].copy_from_slice(&name[..n]);
    editor.message_len += n;
    send_title(name);
}

fn save_file(editor: &mut Editor, name: &[u8], reply: &mut [u8; 600]) {
    if !valid_name(name) {
        editor.set_message(b"Invalid path (e.g. Documents/notes.txt)", true);
        return;
    }
    if editor.len > MAX_FILE {
        editor.set_message(b"File too large to save (max 16 KB)", true);
        return;
    }
    // P: flags (bit0 create, bit1 truncate), offset u64, data.
    let mut offset = 0usize;
    loop {
        let end = (offset + 480).min(editor.len);
        let mut extra = [0u8; 9 + 480];
        extra[0] = if offset == 0 { 0b11 } else { 0 };
        extra[1..9].copy_from_slice(&(offset as u64).to_le_bytes());
        extra[9..9 + end - offset].copy_from_slice(&editor.text[offset..end]);
        if let Err(e) = path_request(b'P', name, &extra[..9 + end - offset], reply) {
            editor.set_message(e, true);
            return;
        }
        offset = end;
        if offset >= editor.len { break; }
    }
    editor.set_name(name);
    editor.modified = false;
    editor.prompt = Prompt::None;
    editor.set_message(b"Saved ", false);
    let base = editor.message_len;
    let n = name.len().min(editor.message.len() - base);
    editor.message[base..base + n].copy_from_slice(&name[..n]);
    editor.message_len += n;
    send_title(name);
}

fn park() -> ! {
    loop {
        yield_now();
    }
}

fn main() -> ! {
    let shm = match shm_create(MEMORY, PAGES) {
        Ok(handle) => handle,
        Err(_) => park(),
    };
    if shm_map(shm, FB_ADDR).is_err() {
        park();
    }

    // SAFETY: This app has one entry thread. These disjoint private statics
    // are borrowed only here; neither borrow is shared with the compositor.
    let (editor, msg) = unsafe {
        (
            &mut *core::ptr::addr_of_mut!(EDITOR),
            &mut *core::ptr::addr_of_mut!(MESSAGE),
        )
    };
    let fb = Framebuffer(FB_ADDR as *mut u32);
    let layout = Layout::new();
    editor.redraw(&fb, &layout);

    let mut create = *b"C\0\0\0\0\x08Untitled";
    create[1..3].copy_from_slice(&(W as u16).to_le_bytes());
    create[3..5].copy_from_slice(&(H as u16).to_le_bytes());
    loop {
        match send_with_grant(COMPOSITOR, &create, shm) {
            Ok(_) => break,
            Err(EMPTY) => { let _ = yield_now(); }
            Err(_) => park(),
        }
    }

    loop {
        match recv(EDITOR_IN, msg) {
            Ok(r) if msg.get(..r.len) == Some(&b"O"[..]) => break,
            Ok(_) => {}
            Err(EMPTY) => { let _ = yield_now(); }
            Err(_) => park(),
        }
    }

    let mut reply = [0u8; 600];
    let mut notify = false;
    loop {
        let mut dirty = false;
        loop {
            match recv(EDITOR_IN, msg) {
                Ok(r) => {
                    if let Some(event) = msg.get(..r.len) {
                        // The compositor sends Enter/Backspace as text bytes;
                        // normalize them to the special-key codes used below.
                        let event: &[u8] = match event {
                            [b'T', 10] => &[b'k', 9],
                            [b'T', 8] => &[b'k', 8],
                            other => other,
                        };
                        match event {
                            [b'k', 11] => {
                                if editor.name_len == 0 {
                                    editor.begin_prompt(Prompt::Save);
                                } else {
                                    let (name, n) = (editor.name, editor.name_len); // [u8; 16] is Copy
                                    save_file(editor, &name[..n], &mut reply);
                                }
                                dirty = true;
                            }
                            [b'o', len, path @ ..] if path.len() == *len as usize => {
                                let n = path.len();
                                if n > PATH_MAX {
                                    editor.set_message(b"Path too long", true);
                                } else {
                                    let mut buf = [0u8; PATH_MAX];
                                    buf[..n].copy_from_slice(path);
                                    open_file(editor, &buf[..n], &mut reply);
                                }
                                dirty = true;
                            },
                            [b'k', 12] => {
                                editor.begin_prompt(Prompt::Open);
                                dirty = true;
                            }
                            [b'k', 13] => {
                                editor.len = 0;
                                editor.cursor = 0;
                                editor.top = 0;
                                editor.left = 0;
                                editor.modified = false;
                                editor.name_len = 0; // untitled: next save asks for a name
                                editor.prompt = Prompt::None;
                                editor.clear_message();
                                send_title(b"Untitled");
                                dirty = true;
                            }
                            [b'k', 9] if editor.prompt == Prompt::Open => {
                                let (name, n) = (editor.prompt_name, editor.prompt_len);
                                open_file(editor, &name[..n], &mut reply);
                                dirty = true;
                            }
                            [b'k', 9] if editor.prompt == Prompt::Save => {
                                let (name, n) = (editor.prompt_name, editor.prompt_len);
                                save_file(editor, &name[..n], &mut reply);
                                dirty = true;
                            }
                            _ => dirty |= editor.event(event, &layout),
                        }
                    }
                }
                Err(EMPTY) => break,
                Err(_) => park(),
            }
        }
        if dirty {
            editor.redraw(&fb, &layout);
            notify = true;
        }
        if notify {
            match send_bytes(COMPOSITOR, b"D") {
                Ok(_) => notify = false,
                Err(EMPTY) => {}
                Err(_) => park(),
            }
        }
        yield_now();
    }
}
