#![no_std]
#![no_main]

use core::{cmp::Ordering, ptr};
use noto_sans_mono_bitmap::{get_raster, get_raster_width, FontWeight, RasterHeight};

const W: usize = 800;
const H: usize = 500;
const STRIDE: usize = W;
const PIXELS: usize = W * H;
const MAX_ENTRIES: usize = 256;
const NAME_CAP: usize = 59;
const REPLY_CAP: usize = 8192;
const PATH_CAP: usize = 240;
const HEADER_H: i32 = 40;
const SIDEBAR_W: i32 = 170;
const STATUS_H: i32 = 26;
const PREVIEW_W: i32 = 220;
const GRID_X: i32 = SIDEBAR_W;
const GRID_Y: i32 = HEADER_H;
const CELL_W: i32 = 120;
const CELL_H: i32 = 96;

const BG: u32 = 0x00242424;
const PANEL: u32 = 0x002d2d2d;
const TEXT: u32 = 0x00e6e6e6;
const MUTED: u32 = 0x009a9a9a;
const ACCENT: u32 = 0x003584e4;
const ERROR: u32 = 0x00f66151;
const FOLDER: u32 = 0x00e5a50a;
const WHITE: u32 = 0x00f5f5f5;
const LINE: u32 = 0x00525252;

#[derive(Clone, Copy)]
struct Entry {
    kind: u8,
    size: u64,
    name: [u8; NAME_CAP],
    len: usize,
}

impl Entry {
    const EMPTY: Self = Self {
        kind: 0,
        size: 0,
        name: [0; NAME_CAP],
        len: 0,
    };
}

#[derive(Clone, Copy)]
struct FixedPath {
    bytes: [u8; PATH_CAP],
    len: usize,
}

impl FixedPath {
    const EMPTY: Self = Self {
        bytes: [0; PATH_CAP],
        len: 0,
    };

    fn push(&mut self, byte: u8) -> bool {
        if self.len >= self.bytes.len() {
            return false;
        }
        self.bytes[self.len] = byte;
        self.len += 1;
        true
    }

    fn append(&mut self, bytes: &[u8]) -> bool {
        if bytes.len() > self.bytes.len().saturating_sub(self.len) {
            return false;
        }
        self.bytes[self.len..self.len + bytes.len()].copy_from_slice(bytes);
        self.len += bytes.len();
        true
    }

    fn as_slice(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}

struct Model {
    path: FixedPath,
    entries: [Entry; MAX_ENTRIES],
    count: usize,
    selected: usize,
    scroll: usize,
    history: [FixedPath; 16],
    history_len: usize,
    message: [u8; 128],
    message_len: usize,
    is_error: bool,
    locked: bool,
    input_mode: u8,
    input: [u8; NAME_CAP],
    input_len: usize,
    focused: bool,
    preview: [u8; 512],
    preview_len: usize,
    preview_valid: bool,
    shown_total: usize,
    pending_more: usize,
}

impl Model {
    const fn new() -> Self {
        Self {
            path: FixedPath::EMPTY,
            entries: [Entry::EMPTY; MAX_ENTRIES],
            count: 0,
            selected: 0,
            scroll: 0,
            history: [FixedPath::EMPTY; 16],
            history_len: 0,
            message: [0; 128],
            message_len: 0,
            is_error: false,
            locked: false,
            input_mode: 0,
            input: [0; NAME_CAP],
            input_len: 0,
            focused: true,
            preview: [0; 512],
            preview_len: 0,
            preview_valid: false,
            shown_total: 0,
            pending_more: 0,
        }
    }

    fn set_message(&mut self, text: &[u8], error: bool) {
        self.message_len = core::cmp::min(text.len(), self.message.len());
        self.message[..self.message_len].copy_from_slice(&text[..self.message_len]);
        self.is_error = error;
    }
}

struct Framebuffer {
    pixels: *mut u32,
}

impl Framebuffer {
    fn put(&mut self, x: i32, y: i32, color: u32) {
        if x >= 0 && y >= 0 && (x as usize) < W && (y as usize) < H {
            let index = (y as usize) * STRIDE + x as usize;
            if index < PIXELS {
                // SAFETY: The framebuffer is mapped for PIXELS u32 values, and the
                // bounds checks above ensure this pointer offset is within that mapping.
                unsafe { ptr::write_volatile(self.pixels.add(index), color) };
            }
        }
    }

    fn rect(&mut self, x: i32, y: i32, w: i32, h: i32, color: u32) {
        if w <= 0 || h <= 0 {
            return;
        }
        let x0 = core::cmp::max(x, 0);
        let y0 = core::cmp::max(y, 0);
        let x1 = core::cmp::min(x.saturating_add(w), W as i32);
        let y1 = core::cmp::min(y.saturating_add(h), H as i32);
        for py in y0..y1 {
            for px in x0..x1 {
                self.put(px, py, color);
            }
        }
    }

    fn blend_pixel(&mut self, x: i32, y: i32, color: u32, alpha: u8) {
        if alpha == 0 || x < 0 || y < 0 || x as usize >= W || y as usize >= H {
            return;
        }
        let index = y as usize * STRIDE + x as usize;
        if index >= PIXELS {
            return;
        }
        // SAFETY: index is bounded by PIXELS and the framebuffer mapping contains
        // exactly the shared pixel buffer.
        let old = unsafe { ptr::read_volatile(self.pixels.add(index)) };
        let a = alpha as u32;
        let inv = 255 - a;
        let r = (((color >> 16) & 255) * a + ((old >> 16) & 255) * inv) / 255;
        let g = (((color >> 8) & 255) * a + ((old >> 8) & 255) * inv) / 255;
        let b = ((color & 255) * a + (old & 255) * inv) / 255;
        // SAFETY: index was checked against the mapped pixel count above.
        unsafe { ptr::write_volatile(self.pixels.add(index), (r << 16) | (g << 8) | b) };
    }

    fn text(&mut self, x: i32, y: i32, bytes: &[u8], color: u32, bold: bool, max_width: i32) {
        let weight = if bold {
            FontWeight::Bold
        } else {
            FontWeight::Regular
        };
        let glyph_w = get_raster_width(weight, RasterHeight::Size16) as i32;
        if glyph_w <= 0 {
            return;
        }
        let mut px = x;
        for &byte in bytes {
            if byte == 0 {
                break;
            }
            if px.saturating_add(glyph_w) > x.saturating_add(max_width) {
                break;
            }
            let ch = if byte.is_ascii_graphic() || byte == b' ' {
                byte as char
            } else {
                '?'
            };
            if let Some(raster) = get_raster(ch, weight, RasterHeight::Size16) {
                let rows = raster.raster();
                for (ry, row) in rows.iter().enumerate() {
                    for (rx, &intensity) in row.iter().enumerate() {
                        self.blend_pixel(px + rx as i32, y + ry as i32, color, intensity);
                    }
                }
            }
            px += glyph_w;
        }
    }
}

struct FsClient {
    request: [u8; 512],
    reply: [u8; REPLY_CAP],
}

impl FsClient {
    const fn new() -> Self {
        Self {
            request: [0; 512],
            reply: [0; REPLY_CAP],
        }
    }

    fn exchange(&mut self, request_len: usize) -> Result<usize, &'static [u8]> {
        if request_len > self.request.len() {
            return Err(b"Request too large");
        }
        if user::send_bytes(3, &self.request[..request_len]).is_err() {
            return Err(b"File server unavailable");
        }
        let mut polls = 0usize;
        while polls < 2_000_000 {
            match user::recv(4, &mut self.reply) {
                Ok(received) => {
                    if received.len > self.reply.len() {
                        return Err(b"Invalid file server reply");
                    }
                    if received.len > 0 && self.reply[0] == b'E' {
                        if received.len >= 7 && &self.reply[1..7] == b"locked" {
                            return Err(b"Disk is locked - sign in first");
                        }
                        return Err(fs_reason(&self.reply[1..received.len]));
                    }
                    if received.len == 0 || self.reply[0] != b'O' {
                        return Err(b"Invalid file server reply");
                    }
                    return Ok(received.len);
                }
                Err(-11) => {
                    user::yield_now();
                    polls += 1;
                }
                Err(_) => return Err(b"File server unavailable"),
            }
        }
        Err(b"file server not responding")
    }

    fn request_start(&mut self, op: u8, path: &[u8]) -> Result<usize, &'static [u8]> {
        if path.len() > 240 {
            return Err(b"Path too long");
        }
        self.request[0] = op;
        self.request[1] = path.len() as u8;
        self.request[2..2 + path.len()].copy_from_slice(path);
        Ok(2 + path.len())
    }

    fn status(&mut self, path: &[u8]) -> Result<(u8, u64), &'static [u8]> {
        let n = self.request_start(b'S', path)?;
        let len = self.exchange(n)?;
        if len < 19 {
            return Err(b"Invalid file server reply");
        }
        let size = read_u64(&self.reply[3..11]).ok_or(&b"Invalid file server reply"[..])?;
        Ok((self.reply[1], size))
    }

    fn mkdir(&mut self, path: &[u8]) -> Result<(), &'static [u8]> {
        let n = self.request_start(b'M', path)?;
        self.exchange(n).map(|_| ())
    }

    fn remove(&mut self, path: &[u8]) -> Result<(), &'static [u8]> {
        let n = self.request_start(b'X', path)?;
        self.exchange(n).map(|_| ())
    }

    fn rename(&mut self, from: &[u8], to: &[u8]) -> Result<(), &'static [u8]> {
        let n = self.request_start(b'N', from)?;
        if to.len() > 240 || n + 1 + to.len() > self.request.len() {
            return Err(b"Path too long");
        }
        self.request[n] = to.len() as u8;
        self.request[n + 1..n + 1 + to.len()].copy_from_slice(to);
        self.exchange(n + 1 + to.len()).map(|_| ())
    }

    fn read(&mut self, path: &[u8], offset: u64, len: u16) -> Result<usize, &'static [u8]> {
        let n = self.request_start(b'Q', path)?;
        if n + 10 > self.request.len() {
            return Err(b"Path too long");
        }
        self.request[n..n + 8].copy_from_slice(&offset.to_le_bytes());
        self.request[n + 8..n + 10].copy_from_slice(&len.to_le_bytes());
        self.exchange(n + 10)
    }
}

fn read_u32(s: &[u8]) -> Option<u32> {
    if s.len() < 4 {
        None
    } else {
        Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
    }
}

fn read_u64(s: &[u8]) -> Option<u64> {
    if s.len() < 8 {
        None
    } else {
        Some(u64::from_le_bytes([
            s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
        ]))
    }
}

fn path_with_name(path: &FixedPath, name: &[u8]) -> Option<FixedPath> {
    let mut out = *path;
    if out.len != 0 && !out.push(b'/') {
        return None;
    }
    if !out.append(name) {
        return None;
    }
    Some(out)
}

fn parent_path(path: &FixedPath) -> FixedPath {
    let mut out = *path;
    while out.len > 0 && out.bytes[out.len - 1] != b'/' {
        out.len -= 1;
    }
    if out.len > 0 {
        out.len -= 1;
    }
    out
}

fn sort_entries(entries: &mut [Entry], count: usize) {
    for i in 1..count {
        let mut j = i;
        while j > 0 {
            let a = entries[j - 1];
            let b = entries[j];
            let order = if a.kind != b.kind {
                if a.kind == 2 { Ordering::Less } else { Ordering::Greater }
            } else {
                let mut cmp = Ordering::Equal;
                let n = core::cmp::min(a.len, b.len);
                for k in 0..n {
                    let ac = a.name[k].to_ascii_lowercase();
                    let bc = b.name[k].to_ascii_lowercase();
                    if ac != bc {
                        cmp = ac.cmp(&bc);
                        break;
                    }
                }
                if cmp == Ordering::Equal {
                    a.len.cmp(&b.len)
                } else {
                    cmp
                }
            };
            if order != Ordering::Greater {
                break;
            }
            entries.swap(j - 1, j);
            j -= 1;
        }
    }
}

fn list_folder(fs: &mut FsClient, model: &mut Model) -> Result<(), &'static [u8]> {
    model.count = 0;
    model.shown_total = 0;
    model.pending_more = 0;
    let mut start = 0u32;
    loop {
        let mut n = fs.request_start(b'G', model.path.as_slice())?;
        if n + 4 > fs.request.len() {
            return Err(b"Path too long");
        }
        fs.request[n..n + 4].copy_from_slice(&start.to_le_bytes());
        n += 4;
        let len = fs.exchange(n)?;
        if len < 5 {
            return Err(b"Invalid file server reply");
        }
        let next = read_u32(&fs.reply[1..5]).ok_or(&b"Invalid file server reply"[..])?;
        let mut pos = 5usize;
        while pos < len {
            if len - pos < 10 {
                return Err(b"Invalid file server reply");
            }
            let kind = fs.reply[pos];
            let size = read_u64(&fs.reply[pos + 1..pos + 9]).ok_or(&b"Invalid file server reply"[..])?;
            let name_len = fs.reply[pos + 9] as usize;
            pos += 10;
            if name_len == 0 || name_len > NAME_CAP || name_len > len.saturating_sub(pos) {
                return Err(b"Invalid file server reply");
            }
            if kind != 1 && kind != 2 {
                return Err(b"Invalid file server reply");
            }
            model.shown_total = model.shown_total.saturating_add(1);
            if model.count < MAX_ENTRIES {
                let entry = &mut model.entries[model.count];
                entry.kind = kind;
                entry.size = size;
                entry.len = name_len;
                entry.name[..name_len].copy_from_slice(&fs.reply[pos..pos + name_len]);
                model.count += 1;
            } else {
                model.pending_more = model.pending_more.saturating_add(1);
            }
            pos += name_len;
        }
        if next == u32::MAX {
            break;
        }
        if next <= start {
            return Err(b"Invalid file server reply");
        }
        start = next;
    }
    sort_entries(&mut model.entries, model.count);
    model.selected = if model.count == 0 { 0 } else { core::cmp::min(model.selected, model.count - 1) };
    model.scroll = 0;
    model.locked = false;
    model.preview_valid = false;
    Ok(())
}

fn entry_path(model: &Model, index: usize) -> Option<FixedPath> {
    if index >= model.count {
        return None;
    }
    path_with_name(&model.path, &model.entries[index].name[..model.entries[index].len])
}

fn name_valid(bytes: &[u8]) -> bool {
    !bytes.is_empty()
        && bytes.len() <= 58
        && bytes.iter().all(|b| {
            b.is_ascii_alphanumeric() || *b == b' ' || *b == b'.' || *b == b'_' || *b == b'-'
        })
        && bytes != b"."
        && bytes != b".."
}

fn open_selected(fs: &mut FsClient, model: &mut Model) {
    if model.selected >= model.count {
        return;
    }
    let entry = model.entries[model.selected];
    if entry.kind == 2 {
        if let Some(path) = entry_path(model, model.selected) {
            if model.history_len == model.history.len() {
                let n = model.history.len();
                model.history.copy_within(1..n, 0);
                model.history_len -= 1;
            }
            model.history[model.history_len] = model.path;
            model.history_len += 1;
            model.path = path;
            model.selected = 0;
            match list_folder(fs, model) {
                Ok(()) => model.set_message(b"Folder opened", false),
                Err(e) => {
                    model.locked = e == b"Disk is locked - sign in first";
                    model.set_message(e, true);
                }
            }
        }
    } else {
        'open: {
            let Some(path) = entry_path(model, model.selected) else {
                model.set_message(b"Path too long", true);
                break 'open;
            };
            let path = path.as_slice();
            if path.len() > 240 {
                model.set_message(b"Path too long", true);
                break 'open;
            }
            if path.is_empty() {
                model.set_message(b"Invalid path", true);
                break 'open;
            }

            let request_len = match fs.request_start(b'g', path) {
                Ok(n) => n,
                Err(e) => {
                    model.set_message(e, true);
                    break 'open;
                }
            };
            if let Err(e) = fs.exchange(request_len) {
                model.set_message(e, true);
                break 'open;
            }

            let mut message = [0u8; 242];
            let message_len = 2 + path.len();
            message[0] = b'o';
            message[1] = path.len() as u8;
            message[2..message_len].copy_from_slice(path);
            match user::send_bytes(0, &message[..message_len]) {
                Ok(_) => model.set_message(b"Opened in Text Editor", false),
                Err(_) => model.set_message(b"Text Editor is not running", true),
            }
        }
        load_preview(fs, model);
    }
}

fn draw_folder_icon(fb: &mut Framebuffer, x: i32, y: i32) {
    fb.rect(x + 22, y + 4, 34, 10, FOLDER);
    fb.rect(x + 16, y + 12, 50, 36, FOLDER);
    fb.rect(x + 18, y + 14, 46, 32, 0x00efb52a);
}

fn draw_file_icon(fb: &mut Framebuffer, x: i32, y: i32) {
    fb.rect(x + 25, y + 3, 34, 45, WHITE);
    fb.rect(x + 51, y + 3, 8, 8, 0x00c8c8c8);
    fb.rect(x + 31, y + 19, 21, 2, MUTED);
    fb.rect(x + 31, y + 25, 21, 2, MUTED);
    fb.rect(x + 31, y + 31, 16, 2, MUTED);
}

fn draw_name(fb: &mut Framebuffer, x: i32, y: i32, bytes: &[u8], max_chars: usize) {
    if bytes.len() <= max_chars {
        fb.text(x, y, bytes, TEXT, false, CELL_W - 8);
    } else {
        let keep = max_chars.saturating_sub(3);
        fb.text(x, y, &bytes[..keep], TEXT, false, CELL_W - 8);
        fb.text(x + (keep as i32) * 10, y, b"...", TEXT, false, CELL_W - 8);
    }
}

fn title_name(path: &FixedPath) -> (&[u8], usize) {
    if path.len == 0 {
        return (b"Home", 4);
    }
    let mut start = path.len;
    while start > 0 && path.bytes[start - 1] != b'/' {
        start -= 1;
    }
    (&path.bytes[start..path.len], path.len - start)
}

fn draw(fb: &mut Framebuffer, model: &mut Model) {
    fb.rect(0, 0, W as i32, H as i32, BG);
    fb.rect(0, 0, W as i32, HEADER_H, PANEL);
    fb.rect(0, H as i32 - STATUS_H, W as i32, STATUS_H, PANEL);
    fb.rect(0, HEADER_H, SIDEBAR_W, H as i32 - HEADER_H - STATUS_H, PANEL);
    fb.rect(W as i32 - PREVIEW_W, HEADER_H, PREVIEW_W, H as i32 - HEADER_H - STATUS_H, PANEL);
    fb.rect(0, HEADER_H - 1, W as i32, 1, LINE);
    fb.rect(0, H as i32 - STATUS_H, W as i32, 1, LINE);

    fb.text(12, 12, b"<", TEXT, true, 18);
    fb.text(43, 12, b"^", TEXT, true, 18);
    let mut tx = 76;
    if model.path.len == 0 {
        fb.text(tx, 12, b"Home", TEXT, true, 100);
    } else {
        fb.text(tx, 12, b"Home", MUTED, false, 50);
        tx += 50;
        let mut i = 0;
        while i < model.path.len && tx < 390 {
            fb.text(tx, 12, b">", MUTED, false, 12);
            tx += 16;
            let begin = i;
            while i < model.path.len && model.path.bytes[i] != b'/' {
                i += 1;
            }
            fb.text(tx, 12, &model.path.bytes[begin..i], TEXT, false, 110);
            tx += core::cmp::min((i - begin) as i32 * 9, 110) + 12;
            i += 1;
        }
    }
    fb.rect(400, 7, 85, 26, ACCENT);
    fb.text(406, 12, b"New Folder", WHITE, false, 75);
    fb.rect(490, 7, 70, 26, PANEL);
    fb.text(497, 12, b"Rename", TEXT, false, 60);
    fb.rect(565, 7, 65, 26, PANEL);
    fb.text(572, 12, b"Delete", TEXT, false, 55);

    let places: [&[u8]; 5] = [b"Home", b"Documents", b"Downloads", b"Pictures", b"Music"];
    for (i, place) in places.iter().enumerate() {
        let y = 54 + i as i32 * 36;
        let active = if i == 0 {
            model.path.len == 0
        } else {
            model.path.as_slice() == *place
        };
        if active {
            fb.rect(8, y - 5, SIDEBAR_W - 16, 30, 0x003b3b3b);
        }
        fb.text(20, y, place, if active { TEXT } else { MUTED }, false, 140);
    }

    if model.locked {
        fb.text(195, 225, b"Disk is locked - sign in first", ERROR, false, 390);
    } else {
        let columns = core::cmp::max(1, ((W as i32 - SIDEBAR_W - PREVIEW_W) / CELL_W) as usize);
        let rows_visible = ((H as i32 - HEADER_H - STATUS_H) / CELL_H) as usize;
        let visible = rows_visible.saturating_mul(columns);
        if model.count > 0 {
            let selected_row = model.selected / columns;
            if selected_row < model.scroll {
                model.scroll = selected_row;
            } else if selected_row >= model.scroll.saturating_add(rows_visible) {
                model.scroll = selected_row + 1 - rows_visible;
            }
        }
        let start = model.scroll.saturating_mul(columns);
        let end = core::cmp::min(model.count, start.saturating_add(visible));
        for index in start..end {
            let local = index - start;
            let col = local % columns;
            let row = local / columns;
            let x = GRID_X + col as i32 * CELL_W;
            let y = GRID_Y + row as i32 * CELL_H;
            if index == model.selected {
                fb.rect(x + 5, y + 3, CELL_W - 10, CELL_H - 8, 0x003b4d62);
                fb.rect(x + 5, y + 3, CELL_W - 10, 2, ACCENT);
            }
            if model.entries[index].kind == 2 {
                draw_folder_icon(fb, x + 27, y + 6);
            } else {
                draw_file_icon(fb, x + 27, y + 6);
            }
            let name = &model.entries[index].name[..model.entries[index].len];
            draw_name(fb, x + 9, y + 60, name, 17);
        }
        if model.pending_more > 0 {
            let y = GRID_Y + rows_visible as i32 * CELL_H - 22;
            fb.text(GRID_X + 8, y, b"+ more items", MUTED, false, 140);
        }
    }

    fb.text(W as i32 - PREVIEW_W + 14, 56, b"Preview", TEXT, true, 180);
    if model.selected < model.count {
        let entry = model.entries[model.selected];
        fb.text(
            W as i32 - PREVIEW_W + 14,
            88,
            &entry.name[..entry.len],
            TEXT,
            true,
            PREVIEW_W - 28,
        );
        if entry.kind == 2 {
            fb.text(W as i32 - PREVIEW_W + 14, 112, b"Folder", MUTED, false, PREVIEW_W - 28);
        } else {
            fb.text(W as i32 - PREVIEW_W + 14, 112, b"File,", MUTED, false, 45);
            let mut digits = [0u8; 20];
            let mut n = 0usize;
            let mut value = entry.size;
            if value == 0 {
                digits[0] = b'0';
                n = 1;
            } else {
                while value > 0 && n < digits.len() {
                    digits[n] = b'0' + (value % 10) as u8;
                    value /= 10;
                    n += 1;
                }
                digits[..n].reverse();
            }
            fb.text(W as i32 - PREVIEW_W + 59, 112, &digits[..n], MUTED, false, 120);
            fb.text(W as i32 - PREVIEW_W + 14, 136, b"bytes", MUTED, false, 80);
            if model.preview_valid {
                fb.text(W as i32 - PREVIEW_W + 14, 164, &model.preview[..model.preview_len], TEXT, false, PREVIEW_W - 28);
            } else {
                fb.text(W as i32 - PREVIEW_W + 14, 164, b"No preview", MUTED, false, PREVIEW_W - 28);
            }
        }
    } else {
        fb.text(W as i32 - PREVIEW_W + 14, 88, b"No selection", MUTED, false, 180);
    }

    if model.input_mode != 0 {
        fb.rect(0, H as i32 - STATUS_H - 34, W as i32, 34, 0x00333333);
        let prompt: &[u8] = if model.input_mode == 1 { b"Folder name: " } else { b"Rename to: " };
        fb.text(12, H as i32 - STATUS_H - 24, prompt, TEXT, false, 120);
        let x = 12 + prompt.len() as i32 * 9;
        fb.text(x, H as i32 - STATUS_H - 24, &model.input[..model.input_len], TEXT, false, W as i32 - x - 16);
    } else if model.input_mode == 3 {
        fb.rect(0, H as i32 - STATUS_H - 34, W as i32, 34, 0x00333333);
        fb.text(12, H as i32 - STATUS_H - 24, b"Delete selected item? Enter = Delete, Esc = Cancel", TEXT, false, W as i32 - 24);
    }
    if model.message_len > 0 {
        fb.text(12, H as i32 - 19, &model.message[..model.message_len], if model.is_error { ERROR } else { TEXT }, false, W as i32 - 24);
    } else {
        let mut count_buf = [0u8; 24];
        let mut n = 0usize;
        let mut value = model.shown_total;
        if value == 0 {
            count_buf[0] = b'0';
            n = 1;
        } else {
            while value > 0 && n < count_buf.len() {
                count_buf[n] = b'0' + (value % 10) as u8;
                value /= 10;
                n += 1;
            }
            count_buf[..n].reverse();
        }
        fb.text(12, H as i32 - 19, &count_buf[..n], MUTED, false, 40);
        fb.text(12 + n as i32 * 9, H as i32 - 19, b" items", MUTED, false, 100);
    }
}

fn redraw(fb: &mut Framebuffer, model: &mut Model) {
    draw(fb, model);
    let _ = user::send_bytes(0, b"D");
}

fn notify_title(model: &Model) {
    let (name, len) = title_name(&model.path);
    let len = core::cmp::min(len, 40);
    let mut message = [0u8; 42];
    message[0] = b'N';
    message[1] = len as u8;
    message[2..2 + len].copy_from_slice(&name[..len]);
    let _ = user::send_bytes(0, &message[..2 + len]);
}

fn reload(fs: &mut FsClient, model: &mut Model) {
    match list_folder(fs, model) {
        Ok(()) => model.set_message(b"", false),
        Err(e) => {
            model.locked = e == b"Disk is locked - sign in first";
            model.set_message(e, true);
        }
    }
}

fn selected_path(model: &Model) -> Option<FixedPath> {
    entry_path(model, model.selected)
}

fn begin_input(model: &mut Model, mode: u8) {
    model.input_mode = mode;
    model.input_len = 0;
}

fn finish_input(fs: &mut FsClient, model: &mut Model) {
    if !name_valid(&model.input[..model.input_len]) {
        model.set_message(b"Invalid name", true);
        model.input_mode = 0;
        return;
    }
    let path = match path_with_name(&model.path, &model.input[..model.input_len]) {
        Some(path) => path,
        None => {
            model.set_message(b"Path too long", true);
            model.input_mode = 0;
            return;
        }
    };
    let result = if model.input_mode == 1 {
        fs.mkdir(path.as_slice())
    } else if let Some(old) = selected_path(model) {
        fs.rename(old.as_slice(), path.as_slice())
    } else {
        Err(b"No selection" as &'static [u8])
    };
    model.input_mode = 0;
    match result {
        Ok(()) => {
            model.set_message(b"Done", false);
            reload(fs, model);
        }
        Err(e) => model.set_message(e, true),
    }
}

fn delete_selected(fs: &mut FsClient, model: &mut Model) {
    if let Some(path) = selected_path(model) {
        match fs.remove(path.as_slice()) {
            Ok(()) => {
                model.input_mode = 0;
                model.set_message(b"Deleted", false);
                reload(fs, model);
            }
            Err(e) => {
                model.input_mode = 0;
                model.set_message(e, true);
            }
        }
    } else {
        model.input_mode = 0;
    }
}

fn navigate_to(fs: &mut FsClient, model: &mut Model, path: FixedPath) {
    model.path = path;
    model.selected = 0;
    reload(fs, model);
    notify_title(model);
}

fn click(fs: &mut FsClient, model: &mut Model, x: i32, y: i32, buttons: u8) {
    if buttons == 0 {
        return;
    }
    if model.locked {
        reload(fs, model);
        return;
    }
    if y < HEADER_H {
        if x < 38 {
            if model.history_len > 0 {
                model.history_len -= 1;
                model.path = model.history[model.history_len];
                model.selected = 0;
                reload(fs, model);
                notify_title(model);
            }
        } else if x < 72 {
            navigate_to(fs, model, parent_path(&model.path));
        } else if (400..485).contains(&x) {
            begin_input(model, 1);
        } else if (490..560).contains(&x) {
            if model.selected < model.count {
                begin_input(model, 2);
            } else {
                model.set_message(b"Select an item to rename", true);
            }
        } else if (565..635).contains(&x) {
            if model.selected < model.count {
                model.input_mode = 3;
            } else {
                model.set_message(b"Select an item to delete", true);
            }
        }
        return;
    }
    if x < SIDEBAR_W {
        let places: [&[u8]; 5] = [b"", b"Documents", b"Downloads", b"Pictures", b"Music"];
        let row = ((y - 49) / 36) as usize;
        if row < places.len() {
            let mut path = FixedPath::EMPTY;
            let _ = path.append(places[row]);
            navigate_to(fs, model, path);
        }
        return;
    }
    if x >= W as i32 - PREVIEW_W {
        return;
    }
    if y >= HEADER_H && y < H as i32 - STATUS_H {
        let columns = core::cmp::max(1, ((W as i32 - SIDEBAR_W - PREVIEW_W) / CELL_W) as usize);
        let col = ((x - GRID_X) / CELL_W) as usize;
        let row = ((y - GRID_Y) / CELL_H) as usize + model.scroll;
        let index = row.saturating_mul(columns).saturating_add(col);
        if index < model.count {
            if model.selected == index {
                open_selected(fs, model);
            } else {
                model.selected = index;
                model.preview_valid = false;
                model.preview_len = 0;
            }
        }
    }
}

fn key_event(fs: &mut FsClient, model: &mut Model, code: u8) {
    if model.input_mode == 3 {
        if code == 9 || code == 10 {
            delete_selected(fs, model);
        } else if code == 14 || code == 8 {
            model.input_mode = 0;
        }
        return;
    }
    if model.input_mode != 0 {
        match code {
            9 | 10 => finish_input(fs, model),
            14 => model.input_mode = 0,
            8 => {
                if model.input_len > 0 {
                    model.input_len -= 1;
                }
            }
            _ => {}
        }
        return;
    }
    match code {
        1 if model.selected > 0 => model.selected -= 1,
        2 if model.selected + 1 < model.count => model.selected += 1,
        3 => {
            let columns = core::cmp::max(1, ((W as i32 - SIDEBAR_W - PREVIEW_W) / CELL_W) as usize);
            model.selected = model.selected.saturating_sub(columns);
        }
        4 => {
            let columns = core::cmp::max(1, ((W as i32 - SIDEBAR_W - PREVIEW_W) / CELL_W) as usize);
            model.selected = core::cmp::min(model.count.saturating_sub(1), model.selected.saturating_add(columns));
        }
        5 => model.selected = 0,
        6 => model.selected = model.count.saturating_sub(1),
        7 | 9 => open_selected(fs, model),
        8 => navigate_to(fs, model, parent_path(&model.path)),
        10 => begin_input(model, 1),
        13 => begin_input(model, 1),
        _ => {}
    }
}

fn text_event(fs: &mut FsClient, model: &mut Model, byte: u8) {
    // The compositor delivers Enter / Backspace as text bytes 10 / 8.
    if byte == 10 && model.input_mode != 0 {
        key_event(fs, model, 9);
        return;
    }
    if byte == 8 && model.input_mode != 0 {
        if model.input_len > 0 { model.input_len -= 1; }
        return;
    }
    if model.input_mode != 0 && model.input_mode != 3 {
        if name_valid_byte(byte) && model.input_len < 58 {
            model.input[model.input_len] = byte;
            model.input_len += 1;
        }
    } else if byte == 10 {
        open_selected(fs, model);
    } else if byte == 8 && model.input_mode != 0 && model.input_len > 0 {
        model.input_len -= 1;
    }
}

fn name_valid_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b' ' || byte == b'.' || byte == b'_' || byte == b'-'
}

fn main() {
    let mut model = Model::new();
    let mut fs = FsClient::new();

    // One u32 pixel per point: W*H*4 bytes, rounded up to whole pages.
    let pages = ((W * H * 4 + 4095) / 4096) as u64;
    let shm = match user::shm_create(2, pages) {
        Ok(handle) => handle,
        Err(_) => loop {
            user::yield_now();
        },
    };
    // shm_map returns the number of mapped pages, not an address.
    const SURFACE: u64 = 0x4000_1C00_0000;
    let mapped = match user::shm_map(shm, SURFACE) {
        Ok(_) => SURFACE,
        Err(_) => loop {
            user::yield_now();
        },
    };
    let mut fb = Framebuffer {
        pixels: mapped as *mut u32,
    };
    reload(&mut fs, &mut model);
    draw(&mut fb, &mut model);

    let mut create = [0u8; 10];
    create[0] = b'C';
    create[1..3].copy_from_slice(&(W as u16).to_le_bytes());
    create[3..5].copy_from_slice(&(H as u16).to_le_bytes());
    create[5] = 4;
    create[6..10].copy_from_slice(b"Home");
    let _ = user::send_with_grant(0, &create, shm);

    let mut opened = false;
    let mut event = [0u8; 256];
    let mut last_view = (usize::MAX, usize::MAX);
    loop {
        match user::recv(1, &mut event) {
            Ok(received) => {
                if received.len > event.len() {
                    user::yield_now();
                    continue;
                }
                let data = &event[..received.len];
                if data.is_empty() {
                    user::yield_now();
                    continue;
                }
                match data[0] {
                    b'O' => opened = true,
                    b'F' if data.len() >= 2 => {
                        model.focused = data[1] != 0;
                        // Opened before the login screen unlocked the disk: retry now.
                        if model.focused && model.locked { reload(&mut fs, &mut model); }
                    }
                    b'X' => {}
                    b'T' if data.len() >= 2 => text_event(&mut fs, &mut model, data[1]),
                    b'k' if data.len() >= 2 => key_event(&mut fs, &mut model, data[1]),
                    b'P' if data.len() >= 6 => {
                        let x = u16::from_le_bytes([data[1], data[2]]) as i32;
                        let y = u16::from_le_bytes([data[3], data[4]]) as i32;
                        click(&mut fs, &mut model, x, y, data[5]);
                    }
                    _ => {}
                }
                let key = (model.selected, model.path.len);
                if key != last_view {
                    load_preview(&mut fs, &mut model);
                    if key.1 != last_view.1 { send_title(&model); }
                    last_view = key;
                }
                if opened {
                    redraw(&mut fb, &mut model);
                }
            }
            Err(_) => { let _ = user::yield_now(); }
        }
    }
}

user::entry!(main);

/// Maps a file server error text to a static message for the status bar.
fn fs_reason(r: &[u8]) -> &'static [u8] {
    match r {
        b"locked" => b"Disk is locked - sign in first",
        b"not found" => b"Not found",
        b"exists" => b"A file or folder with that name already exists",
        b"not empty" => b"Folder is not empty",
        b"denied" | b"no read" => b"Permission denied",
        b"not a directory" => b"Not a folder",
        b"is a directory" => b"That is a folder",
        b"no space" => b"Disk is full",
        b"bad request" => b"Invalid name",
        _ => b"File server error",
    }
}

/// Reads up to 512 bytes of the selected file for the preview pane.
fn load_preview(fs: &mut FsClient, model: &mut Model) {
    model.preview_valid = false;
    model.preview_len = 0;
    if model.selected >= model.count || model.entries[model.selected].kind != 1 { return; }
    if let Some(path) = entry_path(model, model.selected) {
        match fs.read(path.as_slice(), 0, 512) {
            Ok(len) if len >= 1 => {
                model.preview_len = 0;
                model.preview_valid = true;
                let data = &fs.reply[1..len];
                for &b in data.iter().take(512) {
                    if b == b'\n' || b == b'\r' || (b >= 0x20 && b <= 0x7e) {
                        model.preview[model.preview_len] = b;
                        model.preview_len += 1;
                    } else {
                        model.preview_valid = false;
                        model.preview_len = 0;
                        break;
                    }
                }
            }
            _ => {
                model.preview_valid = false;
                model.preview_len = 0;
            }
        }
    }
}

/// Window title = current folder name ("Home" at the root).
fn send_title(model: &Model) {
    let path = model.path.as_slice();
    let name = match path.iter().rposition(|&b| b == b'/') {
        Some(i) => &path[i + 1..],
        None if path.is_empty() => &b"Home"[..],
        None => path,
    };
    let name = &name[..name.len().min(40)];
    let mut msg = [0u8; 42];
    msg[0] = b'N';
    msg[1] = name.len() as u8;
    msg[2..2 + name.len()].copy_from_slice(name);
    let _ = user::send_bytes(0, &msg[..2 + name.len()]);
}
