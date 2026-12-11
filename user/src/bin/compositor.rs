#![no_std]
#![no_main]

use core::{fmt, fmt::Write, ptr, slice};
use noto_sans_mono_bitmap::{get_raster, get_raster_width, FontWeight, RasterHeight};
use user::{
    cap_drop, cap_info, exit, fb_info, fb_map, mem_map, port_in, port_out, recv, send,
    shm_map, yield_now, FbInfo,
};

user::entry!(main);

/// Graphical disk-unlock screen; while it is shown every key goes to it only.
#[path = "compositor/login.rs"]
mod login;
/// Security banners from the guardian (kernel badge 24 only).
#[path = "compositor/alerts.rs"]
mod alerts;
/// Permission dialog for the AI assistant's sensitive tool requests.
#[path = "compositor/confirm.rs"]
mod confirm;

const FB: u64 = 0x4000_1000_0000;
const BACK: u64 = 0x4000_0800_0000;
const CLIENT_BASE: u64 = 0x4000_1c00_0000;
/// 8 MiB per client: enough for a 1920x1080 window; 6 slots fit the kernel's 48 MiB shared window.
const CLIENT_SLOT_SIZE: u64 = 0x0080_0000;
const PAGE: u64 = 4096;
const INBOX: u64 = 1;
const SHELL: u64 = 2;
const RTC: u64 = 3;
const MEMORY: u64 = 4;
const LIGHT: u32 = 0xf1f1f4;
const MUTED: u32 = 0xbfc0cc;
const SHADOW: i32 = 5;

#[derive(Clone, Copy)]
enum KeyMode { Editor, Terminal }

struct ClientApp {
    badge: u64,
    name: &'static [u8],
    event_cap: u64,
    dock_icon: &'static [u8],
    dock_label: &'static [u8],
    key_mode: KeyMode,
}

const CLIENTS: [ClientApp; 5] = [
    ClientApp {
        badge: 20, name: b"Text Editor", event_cap: 5,
        dock_icon: b"Aa", dock_label: b"Text Editor", key_mode: KeyMode::Editor,
    },
    ClientApp {
        badge: 21, name: b"Linux Terminal", event_cap: 6,
        dock_icon: b">$", dock_label: b"Linux Terminal", key_mode: KeyMode::Terminal,
    },
    ClientApp {
        badge: 22, name: b"Files", event_cap: 7,
        dock_icon: b"[]", dock_label: b"Files", key_mode: KeyMode::Editor,
    },
    ClientApp {
        badge: 23, name: b"Settings", event_cap: 8,
        dock_icon: b"*", dock_label: b"Settings", key_mode: KeyMode::Editor,
    },
    ClientApp {
        badge: 25, name: b"Assistant", event_cap: 11,
        dock_icon: b"AI", dock_label: b"Assistant", key_mode: KeyMode::Editor,
    },
];
/// Only this client may change desktop settings (kernel-assigned badge).
const SETTINGS_BADGE: u64 = 23;
const FILES_BADGE: u64 = 22;
const EDITOR_BADGE: u64 = 20;
/// The security guardian: the only sender whose alerts are shown.
const GUARDIAN_BADGE: u64 = 24;
/// The AI assistant: may only REQUEST the typed tools in `assistant_tool`.
const ASSISTANT_BADGE: u64 = 25;
/// The guardian's System Log channel (the shared log channel is badge 0).
const GUARDIAN_LOG_BADGE: u64 = 26;
/// Log tags only trusted writers may use: the compositor writes audit lines
/// itself, and only GUARDIAN_LOG_BADGE may write guardian lines.
const RESERVED_TAGS: [&[u8]; 2] = [b"[assistant-audit]", b"[guardian]"];

const BUILTIN_COUNT: usize = 3;
const WINDOW_COUNT: usize = BUILTIN_COUNT + CLIENTS.len();
const CLIENT_TITLE_MAX: usize = 40;

#[derive(Clone, Copy)]
struct ClientState {
    pixels: *const u32,
    w: usize,
    h: usize,
    title: [u8; CLIENT_TITLE_MAX],
    title_len: usize,
}

impl ClientState {
    const EMPTY: Self = Self {
        pixels: ptr::null(), w: 0, h: 0, title: [0; CLIENT_TITLE_MAX], title_len: 0,
    };

    fn created(&self) -> bool { !self.pixels.is_null() }
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
struct Rect { x: i32, y: i32, w: i32, h: i32 }

impl Rect {
    const fn new(x: i32, y: i32, w: i32, h: i32) -> Self { Self { x, y, w, h } }
    fn right(self) -> i32 { self.x + self.w }
    fn bottom(self) -> i32 { self.y + self.h }
    fn empty(self) -> bool { self.w <= 0 || self.h <= 0 }
    fn contains(self, x: i32, y: i32) -> bool {
        x >= self.x && x < self.right() && y >= self.y && y < self.bottom()
    }
    fn intersect(self, b: Self) -> Self {
        let x = self.x.max(b.x);
        let y = self.y.max(b.y);
        Self::new(x, y, (self.right().min(b.right()) - x).max(0),
            (self.bottom().min(b.bottom()) - y).max(0))
    }
    fn union(self, b: Self) -> Self {
        if self.empty() { return b; }
        if b.empty() { return self; }
        let x = self.x.min(b.x);
        let y = self.y.min(b.y);
        Self::new(x, y, self.right().max(b.right()) - x, self.bottom().max(b.bottom()) - y)
    }
}

struct Video {
    screen: Rect,
    stride: usize,
    bpp: usize,
    format: u64,
    front: *mut u8,
    back: &'static mut [u32],
}

impl Video {
    fn init() -> Option<Self> {
        let mut f = FbInfo { width: 0, height: 0, stride: 0, bpp: 0, format: 0, byte_len: 0 };
        fb_info(0, &mut f).ok()?;
        if f.width == 0 || f.height == 0 || f.width > i32::MAX as u64 / 4
            || f.height > i32::MAX as u64 / 4 || f.stride < f.width
            || !matches!((f.format, f.bpp), (0..=1, 3..=4) | (2, 1 | 3 | 4))
        { return None; }
        let pitch = f.stride.checked_mul(f.bpp)?;
        if pitch.checked_mul(f.height)? > f.byte_len
            || FB.checked_add(f.byte_len)? > CLIENT_BASE + CLIENT_SLOT_SIZE
        { return None; }
        let pixels = f.width.checked_mul(f.height)?;
        let pages = pixels.checked_mul(4)?.checked_add(PAGE - 1)? / PAGE;
        let (kind, quota) = cap_info(MEMORY).ok()?;
        if kind != 7 || pages > quota || pages > (FB - BACK) / PAGE { return None; }
        mem_map(MEMORY, BACK, pages).ok()?;
        fb_map(0, FB).ok()?;
        // SAFETY: Successful mappings cover the validated ranges; BACK is page-aligned
        // and exclusively owned by this compositor.
        let back = unsafe {
            let p = BACK as *mut u32;
            ptr::write_bytes(p, 0, pixels as usize);
            slice::from_raw_parts_mut(p, pixels as usize)
        };
        Some(Self {
            screen: Rect::new(0, 0, f.width as i32, f.height as i32),
            stride: pitch as usize, bpp: f.bpp as usize, format: f.format,
            front: FB as *mut u8, back,
        })
    }

    fn blit(&self, damage: Rect) {
        let r = self.screen.intersect(damage);
        for y in r.y..r.bottom() {
            for x in r.x..r.right() {
                let p = self.back[y as usize * self.screen.w as usize + x as usize];
                let (red, green, blue) = ((p >> 16) as u8, (p >> 8) as u8, p as u8);
                let offset = y as usize * self.stride + x as usize * self.bpp;
                let gray = ((77 * red as u32 + 150 * green as u32 + 29 * blue as u32 + 128) >> 8) as u8;
                let channels = match self.format {
                    0 => [red, green, blue, 0], 1 => [blue, green, red, 0], _ => [gray, 0, 0, 0],
                };
                for (i, &c) in channels[..self.bpp].iter().enumerate() {
                    // SAFETY: Clipping and validated pitch/bpp keep this volatile device store
                    // within the mapped framebuffer.
                    unsafe { self.front.add(offset + i).write_volatile(c); }
                }
            }
        }
    }

    fn present(&mut self, damage: Rect, cursor: Rect) {
        let shown = self.screen.intersect(cursor);
        let mut saved = [0u32; 11 * 16];
        let width = self.screen.w as usize;
        for y in shown.y..shown.bottom() {
            for x in shown.x..shown.right() {
                let i = y as usize * width + x as usize;
                let k = ((y - cursor.y) * 11 + x - cursor.x) as usize;
                saved[k] = self.back[i];
                self.back[i] = match ARROW[(y - cursor.y) as usize][(x - cursor.x) as usize] {
                    b'X' => 0x101014, b'o' => 0xffffff, _ => saved[k],
                };
            }
        }
        self.blit(damage);
        for y in shown.y..shown.bottom() {
            for x in shown.x..shown.right() {
                self.back[y as usize * width + x as usize] =
                    saved[((y - cursor.y) * 11 + x - cursor.x) as usize];
            }
        }
    }
}

const ARROW: [&[u8; 11]; 16] = [
    b"X..........", b"XX.........", b"XoX........", b"XooX.......",
    b"XoooX......", b"XooooX.....", b"XoooooX....", b"XooooooX...",
    b"XoooooooX..", b"XooooooooX.", b"XooooXXXXXX", b"XooXoX.....",
    b"XoX.XoX....", b"XX..XoX....", b"X....XoX...", b".....XXX...",
];

#[derive(Clone, Copy)]
struct View { dst: Rect, w: i32, h: i32 }

fn edge(x: i32, src: i32, dst: i32) -> i32 {
    ((i64::from(x) * i64::from(dst) + i64::from(src) - 1) / i64::from(src)) as i32
}

struct Canvas<'a> { pixels: &'a mut [u32], pitch: usize, clip: Rect, view: View }

impl Canvas<'_> {
    fn map(&self, r: Rect) -> Rect {
        let v = self.view;
        let r = r.intersect(Rect::new(0, 0, v.w, v.h));
        if r.empty() { return Rect::default(); }
        let (x, y) = (edge(r.x, v.w, v.dst.w), edge(r.y, v.h, v.dst.h));
        Rect::new(v.dst.x + x, v.dst.y + y,
            edge(r.right(), v.w, v.dst.w) - x, edge(r.bottom(), v.h, v.dst.h) - y)
            .intersect(self.clip)
    }
    fn fill(&mut self, r: Rect, color: u32) {
        let r = self.map(r);
        if r.empty() { return; }
        for y in r.y..r.bottom() {
            let start = y as usize * self.pitch + r.x as usize;
            self.pixels[start..start + r.w as usize].fill(color);
        }
    }
    fn round(&mut self, r: Rect, radius: i32, color: u32) {
        if r.empty() { return; }
        let n = radius.min(r.w / 2).min(r.h / 2);
        self.fill(Rect::new(r.x, r.y + n, r.w, r.h - 2 * n), color);
        for y in 0..n {
            let mut inset = 0;
            while (n - inset - 1).pow(2) + (n - y - 1).pow(2) >= n * n { inset += 1; }
            self.fill(Rect::new(r.x + inset, r.y + y, r.w - 2 * inset, 1), color);
            self.fill(Rect::new(r.x + inset, r.bottom() - y - 1, r.w - 2 * inset, 1), color);
        }
    }
    fn ink(&mut self, x: i32, y: i32, fg: u32, alpha: u8) {
        if alpha == 0 { return; }
        let r = self.map(Rect::new(x, y, 1, 1));
        let a = alpha as u32;
        for yy in r.y..r.bottom() {
            for xx in r.x..r.right() {
                let p = &mut self.pixels[yy as usize * self.pitch + xx as usize];
                let mix = |shift: u32| {
                    (((fg >> shift & 255) * a + (*p >> shift & 255) * (255 - a) + 127) / 255) << shift
                };
                *p = mix(16) | mix(8) | mix(0);
            }
        }
    }
}

const ROWS: usize = 128;
const COLS: usize = 384;

#[derive(Clone, Copy)]
struct Line { data: [u8; COLS], len: usize }

struct Ring { lines: [Line; ROWS], tail: usize, count: usize }

impl Ring {
    const fn new() -> Self {
        Self { lines: [Line { data: [0; COLS], len: 0 }; ROWS], tail: 0, count: 1 }
    }
    fn newline(&mut self) {
        self.tail = (self.tail + 1) % ROWS;
        self.lines[self.tail].len = 0;
        self.count = (self.count + 1).min(ROWS);
    }
    fn push(&mut self, bytes: &[u8]) {
        for &b in bytes {
            match b {
                b'\n' => self.newline(),
                12 => { self.tail = 0; self.count = 1; self.lines[0].len = 0; }
                8 => {
                    if self.lines[self.tail].len != 0 { self.lines[self.tail].len -= 1; }
                    else if self.count > 1 { self.tail = (self.tail + ROWS - 1) % ROWS; self.count -= 1; }
                }
                b'\t' => self.push(b"    "),
                32..=126 => {
                    if self.lines[self.tail].len == COLS { self.newline(); }
                    let l = &mut self.lines[self.tail];
                    l.data[l.len] = b;
                    l.len += 1;
                }
                _ => {}
            }
        }
    }
    fn recent(&self, back: usize) -> &[u8] {
        let l = &self.lines[(self.tail + ROWS - back) % ROWS];
        &l.data[..l.len]
    }
}

static mut SCROLLBACK: [Ring; BUILTIN_COUNT] = [Ring::new(), Ring::new(), Ring::new()];

fn wrap(s: &[u8], at: usize, cols: usize) -> (usize, usize) {
    let limit = (at + cols).min(s.len());
    if limit == s.len() { return (limit, limit); }
    if s[limit] == b' ' {
        let mut next = limit;
        while next < s.len() && s[next] == b' ' { next += 1; }
        return (limit, next);
    }
    if let Some(space) = (at + 1..limit).rev().find(|&i| s[i] == b' ') {
        (space, space + 1)
    } else { (limit, limit) }
}

#[derive(Clone, Copy)]
struct Font { size: RasterHeight, w: i32, h: i32 }

impl Font {
    fn text(self, c: &mut Canvas<'_>, x: i32, y: i32, s: &[u8], fg: u32, bold: bool) {
        let weight = if bold { FontWeight::Bold } else { FontWeight::Regular };
        for (i, &byte) in s.iter().enumerate() {
            if byte == b' ' { continue; }
            let gx = x + i as i32 * self.w;
            if c.map(Rect::new(gx, y, self.w, self.h)).empty() { continue; }
            if let Some(glyph) = get_raster(char::from(byte), weight, self.size) {
                for (yy, row) in glyph.raster().iter().enumerate() {
                    for (xx, &alpha) in row.iter().enumerate() {
                        c.ink(gx + xx as i32, y + yy as i32, fg, alpha);
                    }
                }
            }
        }
    }
    fn center(self, c: &mut Canvas<'_>, r: Rect, s: &[u8], fg: u32, bold: bool) {
        if r.h < self.h { return; }
        let s = &s[..s.len().min((r.w.max(0) / self.w) as usize)];
        self.text(c, r.x + (r.w - s.len() as i32 * self.w) / 2,
            r.y + (r.h - self.h) / 2, s, fg, bold);
    }
    fn scrollback(self, c: &mut Canvas<'_>, r: Rect, ring: &Ring) {
        let step = self.h + 3;
        let rows = r.h / step;
        let cols = (r.w / self.w).max(0) as usize;
        if rows <= 0 || cols == 0 || c.map(r).empty() { return; }
        let mut spans = [(0u16, 0u16); COLS];
        let mut used = 0;
        'count: for back in 0..ring.count {
            let s = ring.recent(back);
            let mut at = 0;
            loop {
                used += 1;
                if used == rows { break 'count; }
                at = wrap(s, at, cols).1;
                if at == s.len() { break; }
            }
        }
        for back in 0..ring.count {
            let s = ring.recent(back);
            let mut at = 0;
            let mut count = 0;
            loop {
                let (end, next) = wrap(s, at, cols);
                spans[count] = (at as u16, end as u16);
                count += 1;
                at = next;
                if at == s.len() { break; }
            }
            for &(a, b) in spans[..count].iter().rev() {
                used -= 1;
                self.text(c, r.x, r.y + used * step, &s[a as usize..b as usize], LIGHT, false);
                if used == 0 { return; }
            }
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Text { buf: [u8; 64], len: usize }

impl Text {
    const fn new() -> Self { Self { buf: [0; 64], len: 0 } }
    fn bytes(&self) -> &[u8] { &self.buf[..self.len] }
}

impl fmt::Write for Text {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        if s.len() > self.buf.len() - self.len { return Err(fmt::Error); }
        self.buf[self.len..self.len + s.len()].copy_from_slice(s.as_bytes());
        self.len += s.len();
        Ok(())
    }
}

fn cmos(reg: u8) -> Option<u8> {
    port_out(RTC, 0x70, reg.into()).ok()?;
    Some(port_in(RTC, 0x71).ok()? as u8)
}

fn sample() -> Option<[u8; 7]> {
    for _ in 0..64 {
        if cmos(0x0a)? & 0x80 != 0 { continue; }
        let s = [cmos(0)?, cmos(2)?, cmos(4)?, cmos(6)?, cmos(7)?, cmos(8)?, cmos(0x0b)?];
        if cmos(0x0a)? & 0x80 == 0 { return Some(s); }
    }
    None
}

fn clock() -> Option<(u32, Text)> {
    let a = sample()?;
    if a != sample()? { return None; }
    let binary = a[6] & 4 != 0;
    let decode = |v: u8| {
        if binary { Some(v) }
        else if v & 15 <= 9 && v >> 4 <= 9 { Some((v >> 4) * 10 + (v & 15)) }
        else { None }
    };
    let second = decode(a[0])?;
    let minute = decode(a[1])?;
    let mut hour = decode(a[2] & 0x7f)?;
    if a[6] & 2 == 0 {
        if !(1..=12).contains(&hour) { return None; }
        hour = hour % 12 + if a[2] & 0x80 != 0 { 12 } else { 0 };
    }
    let day = decode(a[4])?;
    if second >= 60 || minute >= 60 || hour >= 24 || !(1..=31).contains(&day) { return None; }
    let weekdays = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
    let months = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
    let weekday = weekdays.get(decode(a[3])?.checked_sub(1)? as usize)?;
    let month = months.get(decode(a[5])?.checked_sub(1)? as usize)?;
    let mut text = Text::new();
    write!(text, "{} {} {}  {:02}:{:02}", weekday, month, day, hour, minute).ok()?;
    Some((u32::from(hour) * 3600 + u32::from(minute) * 60 + u32::from(second), text))
}

const TITLES: [&[u8]; BUILTIN_COUNT] = [b"Terminal", b"System Log", b"About SecureOS"];
const APPS: [&[u8]; BUILTIN_COUNT] = [b"Terminal", b"System Log", b"About"];
const WALLPAPERS: [(u32, u32); 3] = [
    (0x1a237e, 0x4a148c), (0x004d40, 0x1b5e20), (0x263238, 0x000000),
];
const MENU_ITEMS: [&[u8]; 3] = [
    b"New Terminal Window", b"Change Background...", b"Display Settings",
];
const MENU_PAD: i32 = 5;
const MENU_GAP: i32 = 7;
const MENU_TEXT_PAD: i32 = 10;

#[derive(Clone, Copy)]
struct Menu { rect: Rect, row: i32 }

impl Menu {
    fn height(row: i32) -> i32 { 2 * MENU_PAD + 3 * row + MENU_GAP }
    fn band(self, offset: i32, height: i32, inset: i32) -> Rect {
        let full = Self::height(self.row);
        let y = edge(offset, full, self.rect.h);
        let bottom = edge(offset + height, full, self.rect.h);
        Rect::new(self.rect.x + inset, self.rect.y + y, self.rect.w - 2 * inset, bottom - y)
    }
    fn item(self, i: usize) -> Rect {
        let offset = MENU_PAD + i as i32 * self.row + if i == 2 { MENU_GAP } else { 0 };
        self.band(offset, self.row, MENU_PAD.min(self.rect.w / 4))
    }
    fn hit(self, x: i32, y: i32) -> Option<usize> {
        (0..MENU_ITEMS.len()).find(|&i| self.item(i).contains(x, y))
    }
    fn shadow(self) -> Rect { Rect::new(self.rect.x + SHADOW, self.rect.y + SHADOW, self.rect.w, self.rect.h) }
    fn bounds(self) -> Rect { self.rect.union(self.shadow()) }
}

#[derive(Clone, Copy, Default)]
struct Window { rect: Rect, open: bool }

struct Desktop {
    screen: Rect,
    bar: i32,
    title: i32,
    margin: i32,
    font: Font,
    windows: [Window; WINDOW_COUNT],
    rings: &'static mut [Ring; BUILTIN_COUNT],
    z: [usize; WINDOW_COUNT],
    overview: bool,
    query: [u8; 32],
    query_len: usize,
    mouse: (i32, i32),
    absolute: bool,
    left: bool,
    right: bool,
    drag: Option<(usize, i32, i32)>,
    menu: Option<Menu>,
    wallpaper: usize,
    dirty: Rect,
    clock: Text,
    second: Option<u32>,
    ticks: u64,
    lights: [u64; 2],
    poll: u32,
    keys: Keys,
    clients: [ClientState; CLIENTS.len()],
    /// Some while the disk is locked: the login screen owns the whole display and keyboard.
    login: Option<login::Login>,
    alerts: alerts::Alerts,
    /// A pending assistant request waiting for the user's decision.
    confirm: Option<confirm::Confirm>,
}

impl Desktop {
    fn new(screen: Rect, rings: &'static mut [Ring; BUILTIN_COUNT]) -> Self {
        let tall = screen.h >= 900;
        let (bar, h, size) = if tall { (36, 20, RasterHeight::Size20) } else { (32, 16, RasterHeight::Size16) };
        let bar = bar.min(screen.h / 3);
        let title = (h + 14).min(screen.h - bar);
        let margin = (screen.w.min(screen.h) / 26).clamp(1, 40);
        let half = ((screen.w - 3 * margin) / 2).max(1);
        let wh = ((screen.h - bar) * 3 / 4).max(1);
        let ww = (screen.w * 5 / 9).max(1);
        let ah = ((screen.h - bar) / 2).max(1);
        let mut windows = [Window::default(); WINDOW_COUNT];
        windows[..BUILTIN_COUNT].copy_from_slice(&[
            Window { rect: Rect::new(margin, bar + margin, half, wh), open: true },
            Window { rect: Rect::new(screen.w - margin - half, bar + margin, half, wh), open: true },
            Window { rect: Rect::new((screen.w - ww) / 2, bar + (screen.h - bar - ah) / 2, ww, ah), open: false },
        ]);
        rings[2].push(b"SecureOS 0.9\nCapability-based microkernel\nSecure boot: Ed25519 verified programs\nStorage: XChaCha20-Poly1305 encrypted\n");
        let mut line = Text::new();
        let _ = write!(line, "Screen: {}x{}", screen.w, screen.h);
        rings[2].push(line.bytes());
        let mut initial_clock = Text::new();
        let _ = initial_clock.write_str("--:--");
        Self {
            screen, bar, title, margin, font: Font { size, h, w: get_raster_width(FontWeight::Regular, size) as i32 },
            windows, rings, z: core::array::from_fn(|i| WINDOW_COUNT - 1 - i),
            overview: false, query: [0; 32], query_len: 0,
            mouse: (screen.w / 2, screen.h / 2), absolute: false, left: false, right: false,
            drag: None, menu: None, wallpaper: 0, dirty: screen, clock: initial_clock,
            second: None, ticks: 0, lights: [0; 2], poll: 0, keys: Keys::default(),
            clients: [ClientState::EMPTY; CLIENTS.len()],
            login: Some(login::Login::new()),
            alerts: alerts::Alerts::new(),
            confirm: None,
        }
    }

    fn event(&self, i: usize, bytes: &[u8]) {
        if let Some(slot) = i.checked_sub(BUILTIN_COUNT) {
            if self.clients[slot].created() { let _ = send(CLIENTS[slot].event_cap, bytes, None); }
        }
    }
    fn focused(&self) -> Option<usize> { self.z.iter().rev().copied().find(|&i| self.windows[i].open) }
    fn focus_event(&self, old: Option<usize>, new: Option<usize>) {
        if old == new { return; }
        if let Some(i) = old { self.event(i, &[b'F', 0]); }
        if let Some(i) = new { self.event(i, &[b'F', 1]); }
    }
    fn cursor(&self) -> Rect { Rect::new(self.mouse.0, self.mouse.1, 11, 16) }
    fn top(&self) -> Rect { Rect::new(0, 0, self.screen.w, self.bar) }
    fn activities(&self) -> Rect { Rect::new(0, 0, (10 * self.font.w + 20).min(self.screen.w / 4), self.bar) }
    fn damage(&mut self, r: Rect) { self.dirty = self.dirty.union(r.intersect(self.screen)); }

    fn window_at(&self, x: i32, y: i32) -> Option<usize> {
        self.z.iter().rev().copied().find(|&i| self.windows[i].open && self.windows[i].rect.contains(x, y))
    }
    fn raise(&mut self, i: usize) {
        let old = self.focused();
        self.windows[i].open = true;
        if let Some(p) = self.z.iter().position(|&id| id == i) { self.z[p..].rotate_left(1); }
        self.dirty = self.screen;
        self.focus_event(old, self.focused());
    }
    fn close_box(&self, w: i32) -> Rect {
        let width = self.title.min(w);
        Rect::new(w - width, 0, width, self.title)
    }
    fn set_overview(&mut self, show: bool) {
        self.close_menu();
        self.overview = show;
        self.query_len = 0;
        self.drag = None;
        self.dirty = self.screen;
    }
    fn open_menu(&mut self, x: i32, y: i32) {
        let row = self.font.h + 10;
        let cols = MENU_ITEMS.iter().map(|label| label.len()).max().unwrap_or(0) as i32;
        let w = (cols * self.font.w + 2 * (MENU_PAD + MENU_TEXT_PAD)).min(self.screen.w);
        let h = Menu::height(row).min(self.screen.h - self.bar);
        let menu = Menu { rect: Rect::new(x.min(self.screen.w - w), y.min(self.screen.h - h), w, h), row };
        self.drag = None;
        self.menu = Some(menu);
        self.damage(menu.bounds());
    }
    fn close_menu(&mut self) { if let Some(menu) = self.menu.take() { self.damage(menu.bounds()); } }

    fn accept_client(&mut self, slot: usize, cap: u64, bytes: &[u8]) {
        if self.clients[slot].created() || bytes.len() < 6 || bytes[0] != b'C' {
            let _ = cap_drop(cap);
            return;
        }
        let w = u16::from_le_bytes([bytes[1], bytes[2]]) as usize;
        let h = u16::from_le_bytes([bytes[3], bytes[4]]) as usize;
        let title_len = bytes[5] as usize;
        if !valid_title(title_len, &bytes[6..]) { let _ = cap_drop(cap); return; }
        let Some(need) = w.checked_mul(h).and_then(|n| n.checked_mul(4)) else { let _ = cap_drop(cap); return; };
        let Ok((kind, pages)) = cap_info(cap) else { let _ = cap_drop(cap); return; };
        // Bound the entire grant, not just its pixel payload, to this client's slot.
        if kind != 8 || w < 64 || h < 64 || w > self.screen.w as usize
            || h > (self.screen.h - self.bar - self.title) as usize
            || pages > CLIENT_SLOT_SIZE / PAGE || pages * PAGE < need as u64
        { let _ = cap_drop(cap); return; }
        // Slots 0..=5 fill the kernel's shared window [0x4000_1C00_0000, 0x4000_1F00_0000).
        let addr = CLIENT_BASE + slot as u64 * CLIENT_SLOT_SIZE;
        if shm_map(cap, addr).is_err() { let _ = cap_drop(cap); return; }

        let client = &mut self.clients[slot];
        client.pixels = addr as *const u32;
        client.w = w;
        client.h = h;
        client.title[..title_len].copy_from_slice(&bytes[6..]);
        client.title_len = title_len;
        let i = BUILTIN_COUNT + slot;
        self.windows[i].rect = Rect::new((self.screen.w - w as i32) / 2,
            self.bar + (self.screen.h - self.bar - h as i32 - self.title) / 2,
            w as i32, h as i32 + self.title);
        self.raise(i);
        self.event(i, &[b'O']);
        if CLIENTS[slot].badge == SETTINGS_BADGE {
            // Settings shows the live screen size and the current background.
            let mut info = [b'R', 0, 0, 0, 0];
            info[1..3].copy_from_slice(&(self.screen.w as u16).to_le_bytes());
            info[3..5].copy_from_slice(&(self.screen.h as u16).to_le_bytes());
            self.event(i, &info);
            self.event(i, &[b'w', self.wallpaper as u8]);
        }
    }

    fn set_client_title(&mut self, slot: usize, len: usize, title: &[u8]) {
        let client = &mut self.clients[slot];
        if !client.created() || !valid_title(len, title) { return; }
        client.title[..len].copy_from_slice(title);
        client.title_len = len;
        let i = BUILTIN_COUNT + slot;
        if self.windows[i].open {
            let r = if self.overview {
                let (preview, label) = self.preview(i);
                preview.union(label)
            } else { self.windows[i].rect };
            self.damage(r);
        }
    }

    /// Writes one line to the System Log (the assistant cannot erase it).
    fn audit(&mut self, parts: &[&[u8]]) {
        let mut line = [0u8; 160];
        let mut n = 0;
        for part in [&b"[assistant-audit] "[..]].iter().chain(parts.iter()).chain([&b"\n"[..]].iter()) {
            let take = part.len().min(line.len() - n);
            line[n..n + take].copy_from_slice(&part[..take]);
            n += take;
        }
        self.output(1, &line[..n]);
    }

    fn assistant_reply(&self, tool: u8, result: u8) {
        if let Some(a) = CLIENTS.iter().position(|c| c.badge == ASSISTANT_BADGE) {
            self.event(BUILTIN_COUNT + a, &[b'a', tool, result]);
        }
    }

    /// A typed tool request from the AI assistant. Harmless tools run at once;
    /// sensitive ones open a dialog that only the user can answer.
    fn assistant_tool(&mut self, tool: u8, arg: u8) {
        const APPS: [(u8, &[u8]); 5] = [(0, b"Terminal"), (3, b"Text Editor"), (4, b"Linux Terminal"), (5, b"Files"), (6, b"Settings")];
        const BACKGROUNDS: [&[u8]; 3] = [b"Blue", b"Green", b"Dark"];
        match tool {
            b'o' => match APPS.iter().find(|(i, _)| *i == arg) {
                Some(&(i, name)) if (i as usize) < BUILTIN_COUNT || self.clients[i as usize - BUILTIN_COUNT].created() => {
                    self.raise(i as usize);
                    self.audit(&[b"open app ", name, b": done (harmless, no approval needed)"]);
                    self.assistant_reply(tool, 1);
                }
                _ => { self.audit(&[b"open app: refused (not an allowed app)"]); self.assistant_reply(tool, 2); }
            },
            b'w' if (arg as usize) < WALLPAPERS.len() && self.confirm.is_none() => {
                let name = BACKGROUNDS[arg as usize];
                let mut text = [0u8; 80];
                let msg: &[&[u8]] = &[b"Change the desktop background to ", name, b"."];
                let mut n = 0;
                for part in msg { text[n..n + part.len()].copy_from_slice(part); n += part.len(); }
                self.confirm = Some(confirm::Confirm::new(tool, arg, &text[..n]));
                self.audit(&[b"change background to ", name, b": asked the user"]);
                self.dirty = self.screen;
            }
            _ => { self.audit(&[b"request refused (unknown tool, bad argument or a dialog is already open)"]); self.assistant_reply(tool, 2); }
        }
    }

    /// The user's answer in the permission dialog (a real click or Escape).
    fn decide(&mut self, allow: bool) {
        let Some(dialog) = self.confirm.take() else { return };
        self.dirty = self.screen;
        if !allow {
            self.audit(&[b"user DENIED the request"]);
            self.assistant_reply(dialog.tool(), 0);
            return;
        }
        if dialog.tool() == b'w' && (dialog.arg() as usize) < WALLPAPERS.len() {
            self.wallpaper = dialog.arg() as usize;
            if let Some(s) = CLIENTS.iter().position(|c| c.badge == SETTINGS_BADGE) {
                self.event(BUILTIN_COUNT + s, &[b'w', self.wallpaper as u8]);
            }
            self.audit(&[b"user ALLOWED the request: background changed"]);
            self.assistant_reply(dialog.tool(), 1);
        }
    }

    fn open_in_editor(&mut self, event: &[u8]) {
        let Some(e) = CLIENTS.iter().position(|c| c.badge == EDITOR_BADGE) else { return };
        if !self.clients[e].created() { return; }
        self.event(BUILTIN_COUNT + e, event);
        self.windows[BUILTIN_COUNT + e].open = true;
        self.raise(BUILTIN_COUNT + e);
        self.dirty = self.screen;
    }
    fn client_dirty(&mut self, slot: usize) {
        let i = BUILTIN_COUNT + slot;
        if self.windows[i].open {
            let r = if self.overview { self.preview(i).0 } else { self.windows[i].rect };
            self.damage(r);
        }
    }

    fn title_bytes(&self, i: usize, cols: usize, out: &mut [u8; 64]) -> usize {
        let cols = cols.min(out.len());
        if i < BUILTIN_COUNT {
            let n = TITLES[i].len().min(cols);
            out[..n].copy_from_slice(&TITLES[i][..n]);
            return n;
        }
        let slot = i - BUILTIN_COUNT;
        let client = &self.clients[slot];
        let app = CLIENTS[slot].name;
        // Reserve space for the trusted app name before fitting the client title.
        let mut n = client.title_len.min(cols.saturating_sub(app.len() + 3));
        if n != 0 {
            out[..n].copy_from_slice(&client.title[..n]);
            out[n..n + 3].copy_from_slice(b" - ");
            n += 3;
        }
        let take = app.len().min(cols - n);
        out[n..n + take].copy_from_slice(&app[..take]);
        n + take
    }

    /// Appends text to a built-in window, repaints it and lights the
    /// matching top-bar security indicator for system log lines.
    fn output(&mut self, i: usize, bytes: &[u8]) {
        if bytes.is_empty() { return; }
        self.rings[i].push(bytes);
        if self.windows[i].open {
            let r = if self.overview { self.preview(i).0 } else { self.windows[i].rect };
            self.damage(r);
        }
        if i == 1 {
            let light = if bytes.starts_with(b"[net]") { Some(0) }
                else if bytes.starts_with(b"[disk]") || bytes.starts_with(b"[fs]") { Some(1) }
                else { None };
            if let Some(k) = light {
                let was_off = self.lights[k] <= self.ticks;
                self.lights[k] = self.ticks + 2;
                if was_off { self.damage(self.top()); }
            }
        }
    }

    fn poll_clock(&mut self) {
        self.poll = self.poll.wrapping_add(1);
        if self.poll & 63 != 1 { return; }
        let Some((second, text)) = clock() else { return; };
        let old_lights = self.lights.map(|end| end > self.ticks);
        if let Some(prev) = self.second { self.ticks += u64::from((second + 86400 - prev) % 86400); }
        self.second = Some(second);
        if self.clock != text || old_lights != self.lights.map(|end| end > self.ticks) {
            self.clock = text;
            self.damage(self.top());
        }
    }

    fn top_bar(&self, c: &mut Canvas<'_>) {
        let top = self.top();
        let a = self.activities();
        c.fill(top, 0x1e1e1e);
        if self.overview || a.contains(self.mouse.0, self.mouse.1) {
            c.round(Rect::new(a.x + 4, a.y + 3, a.w - 8, a.h - 6), 6, 0x3b3b42);
        }
        self.font.center(c, a, b"Activities", LIGHT, true);
        self.font.center(c, Rect::new(top.w / 4, 0, top.w - 2 * (top.w / 4), top.h), self.clock.bytes(), LIGHT, true);
        let cell = self.font.w;
        let left = top.w - 11 * cell - 12;
        for (i, text) in [b"net".as_slice(), b"disk".as_slice()].iter().enumerate() {
            let col = if self.lights[i] > self.ticks { 0x8ff0bd } else { MUTED };
            let r = Rect::new(left + i as i32 * 4 * cell, 0, 4 * cell, top.h);
            if r.x >= top.w * 3 / 4 { self.font.center(c, r, text, col, false); }
        }
    }

    fn window(&self, c: &mut Canvas<'_>, i: usize, dst: Rect) {
        let w = self.windows[i].rect;
        if dst.intersect(c.clip).empty() { return; }
        let old = c.view;
        c.view = View { dst, w: w.w, h: w.h };
        let t = self.title.min(w.h);
        let focused = self.focused() == Some(i);
        let title_color = if focused { 0x414149 } else { 0x303030 };
        c.round(Rect::new(0, 0, w.w, w.h), 8, if focused { 0x777786 } else { 0x50505b });
        c.round(Rect::new(1, 1, w.w - 2, w.h - 2), 7, 0x242424);
        c.round(Rect::new(1, 1, w.w - 2, t - 1), 7, title_color);
        c.fill(Rect::new(1, t / 2, w.w - 2, t - t / 2), title_color);
        c.fill(Rect::new(1, t, w.w - 2, 1), 0x18181b);
        let close = self.close_box(w.w);
        let title_rect = Rect::new(close.w, 0, w.w - 2 * close.w, t);
        let mut title = [0u8; 64];
        let len = self.title_bytes(i, (title_rect.w.max(0) / self.font.w) as usize, &mut title);
        self.font.center(c, title_rect, &title[..len], LIGHT, true);
        c.round(Rect::new(close.x + 5, 5, close.w - 10, t - 10), 8, 0x53535d);
        self.font.center(c, Rect::new(close.x, 0, close.w, t), b"x", LIGHT, true);
        if i >= BUILTIN_COUNT {
            let client = &self.clients[i - BUILTIN_COUNT];
            let body = Rect::new(0, t, (client.w as i32).min(w.w), (client.h as i32).min(w.h - t));
            let clipped = c.map(body);
            if !clipped.empty() && client.created() {
                // Invert the view transform for previews; on the desktop it is 1:1.
                for y in clipped.y..clipped.bottom() {
                    let sy = ((i64::from(y - dst.y) * i64::from(w.h) / i64::from(dst.h))
                        - i64::from(t)) as usize;
                    if sy >= client.h { continue; }
                    for x in clipped.x..clipped.right() {
                        let sx = (i64::from(x - dst.x) * i64::from(w.w) / i64::from(dst.w)) as usize;
                        if sx >= client.w { continue; }
                        // SAFETY: The grant covers w*h aligned u32 pixels, the source
                        // coordinates are bounded above, and reads do not borrow shared memory.
                        let pixel = unsafe { client.pixels.add(sy * client.w + sx).read_volatile() };
                        c.pixels[y as usize * c.pitch + x as usize] = pixel & 0x00ff_ffff;
                    }
                }
            }
        } else {
            let pad = (self.font.w + 2).min(w.w / 4);
            self.font.scrollback(c, Rect::new(pad, t + pad, w.w - 2 * pad, w.h - t - 2 * pad), &self.rings[i]);
        }
        c.view = old;
    }

    fn draw_menu(&self, c: &mut Canvas<'_>, menu: Menu) {
        if menu.bounds().intersect(c.clip).empty() { return; }
        let r = menu.rect;
        c.round(menu.shadow(), 8, 0x141322);
        c.round(r, 7, 0x444444);
        c.round(Rect::new(r.x + 1, r.y + 1, r.w - 2, r.h - 2), 6, 0x2b2b2b);
        let inset = (MENU_PAD + MENU_TEXT_PAD).min(r.w / 4);
        c.fill(menu.band(MENU_PAD + 2 * menu.row + MENU_GAP / 2, 1, inset), 0x444444);
        let hovered = menu.hit(self.mouse.0, self.mouse.1);
        for (i, &label) in MENU_ITEMS.iter().enumerate() {
            let item = menu.item(i);
            if hovered == Some(i) { c.round(item, 4, 0x3647aa); }
            if item.h >= self.font.h {
                let cols = ((r.w - 2 * inset) / self.font.w) as usize;
                self.font.text(c, r.x + inset, item.y + (item.h - self.font.h) / 2,
                    &label[..label.len().min(cols)], LIGHT, false);
            }
        }
    }

    fn draw(&self, c: &mut Canvas<'_>) {
        if let Some(login) = &self.login {
            login.draw(c, self.screen, self.font, self.clock.bytes());
            self.alerts.draw(c, self.screen, self.font, self.bar);
            return;
        }
        let (start, end) = WALLPAPERS[self.wallpaper];
        for y in c.clip.y..c.clip.bottom() {
            let n = i64::from(y);
            let d = i64::from((self.screen.h - 1).max(1));
            let tone = |shift: u32| -> u32 {
                let a = i64::from(start >> shift & 255);
                let b = i64::from(end >> shift & 255);
                let channel = (a * (d - n) + b * n) / d;
                (if self.overview { channel * 5 / 9 } else { channel }) as u32
            };
            c.fill(Rect::new(c.clip.x, y, c.clip.w, 1), tone(16) << 16 | tone(8) << 8 | tone(0));
        }
        if self.overview { self.draw_overview(c); }
        else {
            for &i in &self.z {
                let w = self.windows[i];
                if !w.open { continue; }
                c.round(Rect::new(w.rect.x + SHADOW, w.rect.y + SHADOW, w.rect.w, w.rect.h), 9, 0x141322);
                self.window(c, i, w.rect);
            }
        }
        self.top_bar(c);
        if let Some(menu) = self.menu { self.draw_menu(c, menu); }
        if let Some(dialog) = &self.confirm { dialog.draw(c, self.screen, self.font); }
        self.alerts.draw(c, self.screen, self.font, self.bar);
    }

    fn search(&self) -> Rect {
        let w = (self.font.w * 34).min((self.screen.w - 2 * self.margin).max(1));
        Rect::new((self.screen.w - w) / 2, self.bar + self.margin, w, self.font.h + 18)
    }
    fn matches(&self, i: usize) -> bool {
        let title = if i < BUILTIN_COUNT { TITLES[i] } else { CLIENTS[i - BUILTIN_COUNT].name };
        let query = &self.query[..self.query_len];
        query.is_empty() || title.windows(query.len()).any(|part| part.eq_ignore_ascii_case(query))
    }
    fn dock_label(i: usize) -> &'static [u8] {
        if i < BUILTIN_COUNT { APPS[i] } else { CLIENTS[i - BUILTIN_COUNT].dock_label }
    }
    fn dock(&self) -> Rect {
        let mut count = 0;
        let mut cols = 12;
        for i in (0..WINDOW_COUNT).filter(|&i| self.matches(i)) {
            count += 1;
            cols = cols.max(Self::dock_label(i).len() as i32);
        }
        let w = (count.max(1) * (self.font.w * cols + 16) + 20)
            .min((self.screen.w - 2 * self.margin).max(1));
        let h = self.font.h * 3 + 22;
        Rect::new((self.screen.w - w) / 2, self.screen.h - self.margin - h, w, h)
    }
    fn dock_item(&self, i: usize) -> Option<Rect> {
        if !self.matches(i) { return None; }
        let dock = self.dock();
        let count = (0..WINDOW_COUNT).filter(|&j| self.matches(j)).count() as i32;
        let rank = (0..i).filter(|&j| self.matches(j)).count() as i32;
        let pad = 8.min(dock.w / 4);
        let width = (dock.w - 2 * pad) / count;
        Some(Rect::new(dock.x + pad + rank * width, dock.y + 5, width, dock.h - 10))
    }
    fn preview(&self, i: usize) -> (Rect, Rect) {
        let count = self.windows.iter().filter(|w| w.open).count().max(1) as i32;
        let rank = self.windows[..i].iter().filter(|w| w.open).count() as i32;
        let search = self.search();
        let dock = self.dock();
        let left = self.margin;
        let top = search.bottom() + self.margin;
        let cell_w = ((self.screen.w - 2 * left) / count).max(1);
        let label_h = self.font.h + 12;
        let max_w = (cell_w - self.margin).max(1);
        let max_h = ((dock.y - top) - self.margin - label_h).max(1);
        let w = self.windows[i].rect;
        let pw = (i64::from(max_h) * i64::from(w.w) / i64::from(w.h)).min(i64::from(max_w)).min(i64::from(w.w)).max(1) as i32;
        let ph = (i64::from(pw) * i64::from(w.h) / i64::from(w.w)).min(i64::from(max_h)).max(1) as i32;
        let cell_x = left + rank * cell_w;
        let y = top + (max_h - ph) / 2;
        (Rect::new(cell_x + (cell_w - pw) / 2, y, pw, ph), Rect::new(cell_x, y + ph, cell_w, label_h))
    }
    fn draw_overview(&self, c: &mut Canvas<'_>) {
        let search = self.search();
        c.round(search, 12, 0x626279);
        c.round(Rect::new(search.x + 1, search.y + 1, search.w - 2, search.h - 2), 11, 0x222231);
        if self.query_len == 0 { self.font.center(c, search, b"Type to search", MUTED, false); }
        else { self.font.center(c, search, &self.query[..self.query_len], LIGHT, false); }
        for i in 0..WINDOW_COUNT {
            if !self.windows[i].open { continue; }
            let (p, label) = self.preview(i);
            c.round(Rect::new(p.x - 3, p.y - 3, p.w + 6, p.h + 6), 6, 0x171624);
            self.window(c, i, p);
            let mut title = [0u8; 64];
            let n = self.title_bytes(i, (label.w / self.font.w) as usize, &mut title);
            self.font.center(c, label, &title[..n], LIGHT, true);
        }
        let dock = self.dock();
        c.round(dock, 17, 0x201f2c);
        let mut any = false;
        for i in 0..WINDOW_COUNT {
            let Some(item) = self.dock_item(i) else { continue; };
            any = true;
            let n = (item.h - self.font.h - 8).min(item.w - 6).max(0);
            let icon = Rect::new(item.x + (item.w - n) / 2, item.y + 2, n, n);
            let color = match i { 0 => 0x394863, 1 => 0x4e3e63, 2 => 0x315755, _ => 0x43504a };
            c.round(icon, 9, color);
            match i {
                0 => self.font.center(c, icon, b">_", LIGHT, true),
                1 => for row in 0..3 {
                    let y = icon.y + n / 3 + row * (n / 6);
                    c.fill(Rect::new(icon.x + n / 4, y, n / 12, 2), LIGHT);
                    c.fill(Rect::new(icon.x + n * 2 / 5, y, n / 3, 2), LIGHT);
                },
                2 => self.font.center(c, icon, b"i", LIGHT, true),
                _ => self.font.center(c, icon, CLIENTS[i - BUILTIN_COUNT].dock_icon, LIGHT, true),
            }
            self.font.center(c, Rect::new(item.x, icon.bottom(), item.w, item.bottom() - icon.bottom()),
                Self::dock_label(i), LIGHT, false);
        }
        if !any { self.font.center(c, dock, b"No matching apps", MUTED, false); }
    }

    fn absolute_pointer(&mut self, x: u16, y: u16) {
        fn scale(value: u16, extent: i32) -> i32 {
            let v = u32::from(value);
            let n = extent as u32;
            (v * (n >> 16) + ((v * (n & 0xffff)) >> 16)) as i32
        }
        self.absolute = true;
        self.pointer(scale(x, self.screen.w), scale(y, self.screen.h), self.left, self.right);
    }
    fn relative_pointer(&mut self, dx: i16, dy: i16, buttons: u8) {
        let (x, y) = self.mouse;
        let (x, y) = if self.absolute { (x, y) } else { (x + i32::from(dx), y + i32::from(dy)) };
        self.pointer(x, y, buttons & 1 != 0, buttons & 2 != 0);
    }
    fn pointer(&mut self, x: i32, y: i32, left: bool, right: bool) {
        self.move_to(x, y);
        self.buttons(left, right);
    }
    fn move_to(&mut self, x: i32, y: i32) {
        let (x, y) = (x.clamp(0, self.screen.w - 1), y.clamp(0, self.screen.h - 1));
        let (old_x, old_y) = self.mouse;
        self.mouse = (x, y);
        let a = self.activities();
        if a.contains(old_x, old_y) != a.contains(x, y) { self.damage(a); }
        if let Some(menu) = self.menu {
            let old = menu.hit(old_x, old_y);
            let new = menu.hit(x, y);
            if old != new {
                if let Some(i) = old { self.damage(menu.item(i)); }
                if let Some(i) = new { self.damage(menu.item(i)); }
            }
        }
        if self.left {
            if let Some((i, ox, oy)) = self.drag {
                let r = &mut self.windows[i].rect;
                let nx = (x - ox).clamp(0, (self.screen.w - r.w).max(0));
                let ny = (y - oy).clamp(self.bar, self.screen.h - self.title);
                if (r.x, r.y) != (nx, ny) { r.x = nx; r.y = ny; self.dirty = self.screen; }
            }
        }
    }
    fn buttons(&mut self, left: bool, right: bool) {
        let left_pressed = left && !self.left;
        let right_pressed = right && !self.right;
        self.left = left;
        self.right = right;
        if !left { self.drag = None; }
        // A click on a security banner dismisses it and goes nowhere else.
        if left_pressed {
            let (x, y) = self.mouse;
            let before = self.alerts.bounds(self.screen, self.font, self.bar);
            if self.alerts.click(x, y, self.screen, self.font, self.bar) {
                self.damage(Rect::new(before.x, before.y, before.w + 4, before.h + 4));
                return;
            }
        }
        if self.login.is_some() { return; }
        // A permission dialog is open: only its buttons react to the mouse.
        if let Some(dialog) = &self.confirm {
            if left_pressed {
                if let Some(allow) = dialog.click(self.mouse.0, self.mouse.1, self.screen, self.font) {
                    self.decide(allow);
                }
            }
            return;
        }
        let (x, y) = self.mouse;
        if let Some(menu) = self.menu {
            if left_pressed {
                if let Some(i) = menu.hit(x, y) {
                    self.close_menu();
                    match i {
                        0 => self.raise(0),
                        1 => {
                            self.wallpaper = (self.wallpaper + 1) % WALLPAPERS.len();
                            self.dirty = self.screen;
                            // Keep Settings in sync so it can save the choice.
                            if let Some(s) = CLIENTS.iter().position(|c| c.badge == SETTINGS_BADGE) {
                                self.event(BUILTIN_COUNT + s, &[b'w', self.wallpaper as u8]);
                            }
                        }
                        2 => {
                            // "Display Settings" opens Settings when it is running.
                            match CLIENTS.iter().position(|c| c.badge == SETTINGS_BADGE) {
                                Some(s) if self.clients[s].created() => self.raise(BUILTIN_COUNT + s),
                                _ => self.raise(2),
                            }
                        }
                        _ => {}
                    }
                } else if !menu.rect.contains(x, y) { self.close_menu(); }
                return;
            }
            if !right_pressed || menu.rect.contains(x, y) { return; }
            self.close_menu();
        }
        if left_pressed { self.left_click(x, y); }
        else if right_pressed && !self.overview && y >= self.bar && self.window_at(x, y).is_none() {
            self.open_menu(x, y);
        }
    }
    fn left_click(&mut self, x: i32, y: i32) {
        if self.activities().contains(x, y) { self.set_overview(!self.overview); }
        else if y >= self.bar {
            if self.overview {
                let hit = (0..WINDOW_COUNT).find(|&i| self.dock_item(i).is_some_and(|r| r.contains(x, y)))
                    .or_else(|| (0..WINDOW_COUNT).find(|&i| {
                        if !self.windows[i].open { return false; }
                        let (p, label) = self.preview(i);
                        p.union(label).contains(x, y)
                    }));
                if let Some(i) = hit {
                    if i < BUILTIN_COUNT || self.clients[i - BUILTIN_COUNT].created() {
                        self.raise(i);
                        self.set_overview(false);
                    }
                }
            } else if let Some(i) = self.window_at(x, y) {
                let r = self.windows[i].rect;
                let (ox, oy) = (x - r.x, y - r.y);
                if self.close_box(r.w).contains(ox, oy) {
                    let old = self.focused();
                    self.windows[i].open = false;
                    self.event(i, &[b'X']);
                    self.dirty = self.screen;
                    self.focus_event(old, self.focused());
                } else {
                    self.raise(i);
                    if oy < self.title { self.drag = Some((i, ox, oy)); }
                    else if i >= BUILTIN_COUNT {
                        let body_y = oy - self.title;
                        let mut ev = [0u8; 6];
                        ev[0] = b'P';
                        ev[1..3].copy_from_slice(&(ox.min(u16::MAX as i32) as u16).to_le_bytes());
                        ev[3..5].copy_from_slice(&(body_y.min(u16::MAX as i32) as u16).to_le_bytes());
                        ev[5] = 1;
                        self.event(i, &ev);
                    }
                }
            }
        }
    }
    fn key(&mut self, raw: u8) {
        let key = self.keys.feed(raw);
        // A permission dialog is open: only Escape (= Deny) does anything.
        if let Some(dialog) = &self.confirm {
            if let Some(allow) = dialog.key(key) { self.decide(allow); }
            return;
        }
        // Locked: keys never reach the shell or any client window.
        if let Some(login) = self.login.as_mut() {
            if login.key(key) { self.dirty = self.screen; }
            return;
        }
        match key {
            Key::None => {}
            Key::Toggle => self.set_overview(!self.overview),
            Key::Snap(code) => {
                if let Some(i) = self.focused() {
                    let half = self.screen.w / 2;
                    let (x, w) = match code {
                        0x4b => (0, half.max(1)), 0x4d => (half, self.screen.w - half),
                        0x48 => (0, self.screen.w), _ => return,
                    };
                    self.windows[i].rect = Rect::new(x, self.bar, w, self.screen.h - self.bar);
                    self.drag = None;
                    self.dirty = self.screen;
                }
            }
            Key::Escape if self.menu.is_some() => self.close_menu(),
            Key::Escape if self.overview => self.set_overview(false),
            Key::Ascii(byte) if self.overview => {
                match byte {
                    8 if self.query_len != 0 => self.query_len -= 1,
                    32..=126 if self.query_len < self.query.len() => {
                        self.query[self.query_len] = byte; self.query_len += 1;
                    }
                    _ => return,
                }
                self.dirty = self.screen;
            }
            Key::Ascii(_) | Key::Special(_) | Key::Ctrl(_) | Key::Escape => {
                if let Some(i) = self.focused() {
                    if i >= BUILTIN_COUNT { self.client_key(i, key); }
                    else if let (0, Key::Ascii(byte)) = (i, key) { let _ = send(SHELL, &[byte], None); }
                }
            }
        }
    }
    fn client_key(&self, i: usize, key: Key) {
        match CLIENTS[i - BUILTIN_COUNT].key_mode {
            KeyMode::Editor => {
                let code = match key {
                    Key::Ascii(byte) => { self.event(i, &[b'T', byte]); return; }
                    Key::Special(code @ (1..=7 | 9 | 10)) => code,
                    Key::Ctrl(b's') => 11,
                    Key::Ctrl(b'o') => 12,
                    Key::Ctrl(b'n') => 13,
                    Key::Escape => 14,
                    _ => return,
                };
                self.event(i, &[b'k', code]);
            }
            KeyMode::Terminal => {
                let event: &[u8] = match key {
                    Key::Ascii(b'\n') | Key::Special(9) => b"T\r",
                    Key::Ascii(8) => b"T\x7f",
                    Key::Ascii(byte) => { self.event(i, &[b'T', byte]); return; }
                    Key::Ctrl(letter @ b'a'..=b'z') => {
                        self.event(i, &[b'T', letter - b'a' + 1]);
                        return;
                    }
                    Key::Special(1) => b"T\x1b[D",
                    Key::Special(2) => b"T\x1b[C",
                    Key::Special(3) => b"T\x1b[A",
                    Key::Special(4) => b"T\x1b[B",
                    Key::Special(5) => b"T\x1b[H",
                    Key::Special(6) => b"T\x1b[F",
                    Key::Special(7) => b"T\x1b[3~",
                    Key::Special(10) => b"T\t",
                    Key::Special(KEY_PAGE_UP) => b"T\x1b[5~",
                    Key::Special(KEY_PAGE_DOWN) => b"T\x1b[6~",
                    Key::Escape => b"T\x1b",
                    _ => return,
                };
                self.event(i, event);
            }
        }
    }
}

fn valid_title(len: usize, title: &[u8]) -> bool {
    len <= CLIENT_TITLE_MAX && title.len() == len && title.iter().all(|b| (32..=126).contains(b))
}

const KEY_PAGE_UP: u8 = 15;
const KEY_PAGE_DOWN: u8 = 16;
const KEY_ROWS: [(u8, &[u8], &[u8]); 4] = [
    (0x02, b"1234567890-=", b"!@#$%^&*()_+"),
    (0x10, b"qwertyuiop[]", b"QWERTYUIOP{}"),
    (0x1e, b"asdfghjkl;'`", b"ASDFGHJKL:\"~"),
    (0x2b, b"\\zxcvbnm,./", b"|ZXCVBNM<>?"),
];

#[derive(Default)]
struct Keys {
    extended: bool, pause: u8, shifts: u8, ctrl: u8, alt: u8, caps: bool,
    caps_down: bool, super_down: u8, super_tap: bool,
}

#[derive(Clone, Copy)]
enum Key { None, Toggle, Snap(u8), Escape, Ascii(u8), Special(u8), Ctrl(u8) }

fn modifier(bits: &mut u8, mask: u8, down: bool) {
    if down { *bits |= mask; } else { *bits &= !mask; }
}

impl Keys {
    fn feed(&mut self, raw: u8) -> Key {
        if self.pause != 0 { self.pause -= 1; return Key::None; }
        match raw {
            0xe0 => { self.extended = true; return Key::None; }
            0xe1 => { self.extended = false; self.pause = 5; if self.super_down != 0 { self.super_tap = false; } return Key::None; }
            _ => {}
        }
        let ext = core::mem::take(&mut self.extended);
        let code = raw & 0x7f;
        let down = raw & 0x80 == 0;
        if ext && matches!(code, 0x5b | 0x5c) {
            let mask = if code == 0x5b { 1 } else { 2 };
            let before = self.super_down;
            modifier(&mut self.super_down, mask, down);
            if down && before == 0 { self.super_tap = self.ctrl == 0 && self.alt == 0 && self.shifts == 0; }
            else if down && before != self.super_down { self.super_tap = false; }
            if !down && before != 0 && self.super_down == 0 && self.super_tap {
                self.super_tap = false; return Key::Toggle;
            }
            return Key::None;
        }
        if down && self.super_down != 0 { self.super_tap = false; }
        match (ext, code) {
            (false, 0x2a | 0x36) => { modifier(&mut self.shifts, if code == 0x2a { 1 } else { 2 }, down); return Key::None; }
            (_, 0x1d) => { modifier(&mut self.ctrl, if ext { 2 } else { 1 }, down); return Key::None; }
            (_, 0x38) => { modifier(&mut self.alt, if ext { 2 } else { 1 }, down); return Key::None; }
            (false, 0x3a) => { if down && !self.caps_down { self.caps = !self.caps; } self.caps_down = down; return Key::None; }
            _ => {}
        }
        if !down { return Key::None; }
        if ext {
            if self.super_down != 0 && matches!(code, 0x4b | 0x4d | 0x48) { return Key::Snap(code); }
            if self.super_down != 0 || self.ctrl != 0 || self.alt != 0 { return Key::None; }
            return match code {
                0x4b => Key::Special(1), 0x4d => Key::Special(2),
                0x48 => Key::Special(3), 0x50 => Key::Special(4),
                0x47 => Key::Special(5), 0x4f => Key::Special(6),
                0x53 => Key::Special(7), 0x1c => Key::Special(9),
                0x49 => Key::Special(KEY_PAGE_UP), 0x51 => Key::Special(KEY_PAGE_DOWN),
                _ => Key::None,
            };
        }
        if code == 1 { return Key::Escape; }
        if self.super_down != 0 || self.alt != 0 { return Key::None; }
        let glyph = KEY_ROWS.iter().find_map(|&(base, normal, upper)| {
            let i = code.wrapping_sub(base) as usize;
            normal.get(i).map(|&byte| (byte, upper[i]))
        });
        if self.ctrl != 0 {
            return match glyph {
                Some((letter @ b'a'..=b'z', _)) => Key::Ctrl(letter),
                _ => Key::None,
            };
        }
        let byte = match code {
            0x1c => b'\n',
            0x0e => 8,
            0x0f => return Key::Special(10),
            0x39 => b' ',
            0x37 => b'*',
            0x4a => b'-',
            0x4e => b'+',
            _ => {
                let Some((normal, upper)) = glyph else { return Key::None; };
                if (self.shifts != 0) ^ (normal.is_ascii_lowercase() && self.caps) { upper }
                else { normal }
            }
        };
        Key::Ascii(byte)
    }
}

fn main() {
    let Some(mut video) = Video::init() else { exit(1); };
    // SAFETY: The compositor entry point owns the only reference to this static state.
    let rings = unsafe { &mut *ptr::addr_of_mut!(SCROLLBACK) };
    let mut desk = Desktop::new(video.screen, rings);
    let mut old_cursor = desk.cursor();
    let mut msg = [0u8; 256];
    loop {
        for _ in 0..512 {
            let Ok(m) = recv(INBOX, &mut msg) else { break; };
            let bytes = msg.get(..m.len);
            let slot = CLIENTS.iter().position(|app| app.badge == m.badge);
            if let Some(cap) = m.cap {
                if let (Some(slot), Some(bytes)) = (slot, bytes) { desk.accept_client(slot, cap, bytes); }
                else { let _ = cap_drop(cap); }
                continue;
            }
            let Some(bytes) = bytes else { continue; };
            if let Some(slot) = slot {
                match bytes {
                    [b'D'] => desk.client_dirty(slot),
                    // Typed tool requests: accepted from the assistant's badge only.
                    [b'A', tool, arg] if CLIENTS[slot].badge == ASSISTANT_BADGE => desk.assistant_tool(*tool, *arg),
                    [b'N', len, title @ ..] => desk.set_client_title(slot, *len as usize, title),
                    // File portal: Files asks to open one file (already granted
                    // to the editor by the file server) in the Text Editor.
                    [b'o', len, path @ ..] if CLIENTS[slot].badge == FILES_BADGE
                        && path.len() == *len as usize && !path.is_empty() =>
                    {
                        desk.open_in_editor(bytes);
                    }
                    // Desktop background: accepted from the Settings app only.
                    [b'W', idx] if CLIENTS[slot].badge == SETTINGS_BADGE && (*idx as usize) < WALLPAPERS.len() => {
                        desk.wallpaper = *idx as usize;
                        desk.dirty = desk.screen;
                    }
                    _ => {}
                }
                continue;
            }
            match m.badge {
                GUARDIAN_BADGE => if let [b'!', level, len, text @ ..] = bytes {
                    if text.len() == *len as usize {
                        desk.alerts.push(*level, text);
                        let b = desk.alerts.bounds(desk.screen, desk.font, desk.bar);
                        desk.damage(Rect::new(b.x, b.y, b.w + 4, b.h + 4));
                    }
                },
                1 => match bytes {
                    [b'K', raw] => desk.key(*raw),
                    [b'A', xl, xh, yl, yh] => desk.absolute_pointer(
                        u16::from_le_bytes([*xl, *xh]), u16::from_le_bytes([*yl, *yh])),
                    [b'M', xl, xh, yl, yh, buttons] => desk.relative_pointer(
                        i16::from_le_bytes([*xl, *xh]), i16::from_le_bytes([*yl, *yh]), *buttons),
                    _ => {}
                },
                10 => desk.output(0, bytes),
                GUARDIAN_LOG_BADGE => desk.output(1, bytes),
                // Many programs share badge 0: defuse any reserved tag so they
                // cannot forge audit or guardian lines in the System Log.
                0 => {
                    let mut line = [0u8; 256];
                    let n = bytes.len().min(line.len());
                    line[..n].copy_from_slice(&bytes[..n]);
                    for tag in RESERVED_TAGS {
                        let mut i = 0;
                        while i + tag.len() <= n {
                            if &line[i..i + tag.len()] == tag { line[i] = b'?'; i += tag.len(); } else { i += 1; }
                        }
                    }
                    desk.output(1, &line[..n]);
                }
                _ => {}
            }
        }
        if let Some(login) = desk.login.as_mut() {
            if let Ok(m) = recv(login::LOGIN_REPLY, &mut msg) {
                let redraw = msg.get(..m.len).is_some_and(|bytes| login.reply(bytes));
                if login.unlocked() {
                    desk.login = None; // Drop zeroizes any leftover input.
                    desk.dirty = desk.screen;
                } else if redraw {
                    desk.dirty = desk.screen;
                }
            }
        }
        desk.poll_clock();
        let cursor = desk.cursor();
        let scene = core::mem::take(&mut desk.dirty);
        if !scene.empty() {
            let screen = video.screen;
            let mut c = Canvas {
                pixels: &mut *video.back, pitch: screen.w as usize, clip: scene,
                view: View { dst: screen, w: screen.w, h: screen.h },
            };
            desk.draw(&mut c);
        }
        let damage = if cursor == old_cursor { scene } else { scene.union(old_cursor).union(cursor) };
        if !damage.empty() { video.present(damage, cursor); }
        old_cursor = cursor;
        let _ = yield_now();
    }
}
