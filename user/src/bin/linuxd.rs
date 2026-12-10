#![no_std]
#![no_main]

use core::arch::asm;
use noto_sans_mono_bitmap::{get_raster, get_raster_width, FontWeight, RasterHeight};
use user::{cap_info, entry, rdrand64, recv, send_bytes, send_with_grant, shm_create, shm_map, yield_now};

const PROC: u64 = 1;
const COMP: u64 = 2;
const WIN: u64 = 3;
const FS: u64 = 4;
const FS_IN: u64 = 5;
const FB: u64 = 0x4000_1c00_0000;
const COLS: usize = 90;
const ROWS: usize = 28;
const ALL_ROWS: u32 = (1 << ROWS) - 1;
const RASTER: RasterHeight = RasterHeight::Size16;
const IO_MAX: u64 = 65536;
const CHUNK: usize = 4096;
const FILE_MAX: usize = 65536; // per open file (whole-file buffer)
const NFDS: usize = 16;
const FS_POLLS: usize = 512;

const ENOENT: i64 = -2;
const EINTR: i64 = -4;
const EIO: i64 = -5;
const EBADF: i64 = -9;
const EFAULT: i64 = -14;
const EACCES: i64 = -13;
const EEXIST: i64 = -17;
const ENOTDIR: i64 = -20;
const EISDIR: i64 = -21;
const EINVAL: i64 = -22;
const EMFILE: i64 = -24;
const ENOTTY: i64 = -25;
const EFBIG: i64 = -27;
const ESPIPE: i64 = -29;
const ENOSYS: i64 = -38;
const WAIT: i64 = i64::MIN;

const CREAT: u32 = 0x40;
const EXCL: u32 = 0x80;
const TRUNC: u32 = 0x200;
const APPEND: u32 = 0x400;
const DIRECTORY: u32 = 0x10000;
const ICRNL: u32 = 0x100;
const OPOST: u32 = 1;
const ONLCR: u32 = 4;
const ISIG: u32 = 1;
const ICANON: u32 = 2;
const ECHO: u32 = 8;
const ECHOE: u32 = 16;
const VINTR: usize = 0;
const VERASE: usize = 2;
const VEOF: usize = 4;
const VMIN: usize = 6;

fn u16_at(b: &[u8], i: usize) -> u16 {
    u16::from_le_bytes([b[i], b[i + 1]])
}

fn u32_at(b: &[u8], i: usize) -> u32 {
    let mut a = [0; 4];
    a.copy_from_slice(&b[i..i + 4]);
    u32::from_le_bytes(a)
}

fn u64_at(b: &[u8], i: usize) -> u64 {
    let mut a = [0; 8];
    a.copy_from_slice(&b[i..i + 8]);
    u64::from_le_bytes(a)
}

fn raw(n: u64, a: u64, b: u64, c: u64, d: u64) -> i64 {
    let mut r = n;
    // SAFETY: SecureOS defines this interrupt ABI. The kernel preserves
    // registers other than RAX and validates capabilities and user pointers.
    unsafe {
        asm!(
            "int 0x80",
            inlateout("rax") r,
            in("rdi") a, in("rsi") b, in("rdx") c, in("r10") d,
        );
    }
    r as i64
}

fn peek(addr: u64, out: &mut [u8]) -> Result<(), i64> {
    if out.is_empty() {
        return Ok(());
    }
    if addr == 0 || out.len() > CHUNK || addr.checked_add(out.len() as u64).is_none() {
        return Err(EFAULT);
    }
    let n = raw(22, PROC, addr, out.as_mut_ptr() as u64, out.len() as u64);
    if n == out.len() as i64 { Ok(()) } else { Err(EFAULT) }
}

fn poke(addr: u64, bytes: &[u8]) -> Result<(), i64> {
    if bytes.is_empty() {
        return Ok(());
    }
    if addr == 0 || bytes.len() > CHUNK || addr.checked_add(bytes.len() as u64).is_none() {
        return Err(EFAULT);
    }
    let n = raw(23, PROC, addr, bytes.as_ptr() as u64, bytes.len() as u64);
    if n == bytes.len() as i64 { Ok(()) } else { Err(EFAULT) }
}

fn resume(ret: i64) {
    let _ = raw(24, PROC, ret as u64, 0, 0);
}

fn decimal(mut n: u64, out: &mut [u8]) -> usize {
    let mut rev = [0; 20];
    let mut len = 0;
    loop {
        rev[len] = b'0' + (n % 10) as u8;
        len += 1;
        n /= 10;
        if n == 0 {
            break;
        }
    }
    for i in 0..len {
        out[i] = rev[len - 1 - i];
    }
    len
}

#[derive(Clone, Copy)]
struct Cell {
    ch: u8,
    fg: u8,
    bg: u8,
    attr: u8,
}

const DEFAULT: Cell = Cell { ch: b' ', fg: 16, bg: 17, attr: 0 };
const PALETTE: [u32; 18] = [
    0x000000, 0xcd0000, 0x00cd00, 0xcdcd00, 0x0000ee, 0xcd00cd, 0x00cdcd, 0xe5e5e5,
    0x7f7f7f, 0xff0000, 0x00ff00, 0xffff00, 0x5c5cff, 0xff00ff, 0x00ffff, 0xffffff,
    0xd0d0d0, 0x1e1e1e,
];

struct Input {
    q: [u16; 1024],
    head: usize,
    len: usize,
    ready: usize,
    interrupted: bool,
}

impl Input {
    const fn new() -> Self {
        Self { q: [0; 1024], head: 0, len: 0, ready: 0, interrupted: false }
    }

    fn get(&self, i: usize) -> u16 {
        self.q[(self.head + i) % self.q.len()]
    }

    fn set(&mut self, i: usize, v: u16) {
        let k = (self.head + i) % self.q.len();
        self.q[k] = v;
    }

    fn push(&mut self, v: u16) -> bool {
        if self.len == self.q.len() {
            return false;
        }
        self.set(self.len, v);
        self.len += 1;
        true
    }

    fn drop_front(&mut self, n: usize) {
        self.head = (self.head + n) % self.q.len();
        self.len -= n;
        self.ready -= n;
    }

    fn reply(&mut self, bytes: &[u8]) {
        if bytes.len() > self.q.len() - self.len {
            return;
        }
        for i in (self.ready..self.len).rev() {
            self.set(i + bytes.len(), self.get(i));
        }
        for (i, &b) in bytes.iter().enumerate() {
            self.set(self.ready + i, b as u16);
        }
        self.ready += bytes.len();
        self.len += bytes.len();
    }

    fn available(&self, canon: bool) -> usize {
        for i in 0..self.ready {
            match self.get(i) {
                256 => return i,
                10 if canon => return i + 1,
                _ => {}
            }
        }
        self.ready
    }

    fn make_raw(&mut self) {
        let mut n = 0;
        for i in 0..self.len {
            let v = self.get(i);
            if v < 256 {
                self.set(n, v);
                n += 1;
            }
        }
        self.len = n;
        self.ready = n;
    }
}

struct Termios {
    flags: [u32; 4],
    line: u8,
    cc: [u8; 19],
}

impl Termios {
    const fn new() -> Self {
        let mut cc = [0; 19];
        cc[VINTR] = 3;
        cc[VERASE] = 0x7f;
        cc[VEOF] = 4;
        cc[VMIN] = 1;
        Self {
            flags: [ICRNL, OPOST | ONLCR, 0xb0, ISIG | ICANON | ECHO | ECHOE | 0x8000],
            line: 0,
            cc,
        }
    }

    fn canon(&self) -> bool {
        self.flags[3] & ICANON != 0
    }
}

struct Terminal {
    cells: [Cell; COLS * ROWS],
    pen: Cell,
    x: usize,
    y: usize,
    saved: (usize, usize),
    top: usize,
    bottom: usize,
    visible: bool,
    wrap: bool,
    dirty: u32,
    state: u8,
    private: bool,
    reject: bool,
    params: [u16; 8],
    count: usize,
}

impl Terminal {
    const fn new() -> Self {
        Self {
            cells: [DEFAULT; COLS * ROWS],
            pen: DEFAULT, x: 0, y: 0, saved: (0, 0), top: 0, bottom: ROWS - 1,
            visible: true, wrap: false, dirty: ALL_ROWS, state: 0,
            private: false, reject: false, params: [0; 8], count: 0,
        }
    }

    fn clear(&mut self, start: usize, end: usize) {
        if start < end {
            self.cells[start..end].fill(self.pen);
            for y in start / COLS..=(end - 1) / COLS {
                self.dirty |= 1 << y;
            }
        }
    }

    fn scroll(&mut self, first: usize, last: usize, count: usize, down: bool) {
        let rows = last + 1 - first;
        let n = count.min(rows) * COLS;
        let a = first * COLS;
        let b = (last + 1) * COLS;
        if down {
            self.cells.copy_within(a..b - n, a + n);
            self.clear(a, a + n);
        } else {
            self.cells.copy_within(a + n..b, a);
            self.clear(b - n, b);
        }
        self.dirty |= ((1u32 << rows) - 1) << first;
    }

    fn index(&mut self, reverse: bool) {
        self.wrap = false;
        if reverse {
            if self.y == self.top {
                self.scroll(self.top, self.bottom, 1, true);
            } else {
                self.y = self.y.saturating_sub(1);
            }
        } else if self.y == self.bottom {
            self.scroll(self.top, self.bottom, 1, false);
        } else {
            self.y = (self.y + 1).min(ROWS - 1);
        }
    }

    fn csi(&mut self, end: u8, input: &mut Input) {
        if self.reject {
            return;
        }
        let p = self.params;
        let n = usize::from(p[0].max(1));
        let at = self.y * COLS + self.x;
        let line = self.y * COLS;
        if self.private {
            if end == b'h' || end == b'l' {
                for &mode in &p[..self.count] {
                    match mode {
                        25 => self.visible = end == b'h',
                        1049 => {
                            self.clear(0, COLS * ROWS);
                            self.wrap = false;
                            if end == b'h' {
                                self.x = 0;
                                self.y = 0;
                            }
                        }
                        _ => {}
                    }
                }
            }
            return;
        }
        if matches!(end, b'A'..=b'D' | b'H' | b'f' | b'G' | b'd' | b'u' | b'r') {
            self.wrap = false;
        }
        match end {
            b'A' => self.y = self.y.saturating_sub(n),
            b'B' => self.y = (self.y + n).min(ROWS - 1),
            b'C' => self.x = (self.x + n).min(COLS - 1),
            b'D' => self.x = self.x.saturating_sub(n),
            b'H' | b'f' => {
                self.y = (n - 1).min(ROWS - 1);
                self.x = usize::from(p[1].max(1) - 1).min(COLS - 1);
            }
            b'G' => self.x = (n - 1).min(COLS - 1),
            b'd' => self.y = (n - 1).min(ROWS - 1),
            b'J' => match p[0] {
                0 => self.clear(at, COLS * ROWS),
                1 => self.clear(0, at + 1),
                2 => self.clear(0, COLS * ROWS),
                _ => {}
            },
            b'K' => match p[0] {
                0 => self.clear(at, line + COLS),
                1 => self.clear(line, at + 1),
                2 => self.clear(line, line + COLS),
                _ => {}
            },
            b'm' => {
                for &v in &p[..self.count] {
                    match v {
                        0 => self.pen = DEFAULT,
                        1 => self.pen.attr |= 1,
                        7 => self.pen.attr |= 2,
                        22 => self.pen.attr &= !1,
                        27 => self.pen.attr &= !2,
                        30..=37 => self.pen.fg = (v - 30) as u8,
                        39 => self.pen.fg = 16,
                        40..=47 => self.pen.bg = (v - 40) as u8,
                        49 => self.pen.bg = 17,
                        90..=97 => self.pen.fg = (v - 90 + 8) as u8,
                        100..=107 => self.pen.bg = (v - 100 + 8) as u8,
                        _ => {}
                    }
                }
            }
            b'r' => {
                let b = if p[1] == 0 { ROWS } else { usize::from(p[1]) };
                if n < b && b <= ROWS {
                    self.top = n - 1;
                    self.bottom = b - 1;
                    self.x = 0;
                    self.y = 0;
                }
            }
            b'L' | b'M' if (self.top..=self.bottom).contains(&self.y) => {
                self.scroll(self.y, self.bottom, n, end == b'L');
            }
            b'P' | b'@' | b'X' => {
                let end_col = line + COLS;
                let k = n.min(end_col - at);
                match end {
                    b'P' => {
                        self.cells.copy_within(at + k..end_col, at);
                        self.clear(end_col - k, end_col);
                    }
                    b'@' => {
                        self.cells.copy_within(at..end_col - k, at + k);
                        self.clear(at, at + k);
                    }
                    _ => self.clear(at, at + k),
                }
            }
            b's' => self.saved = (self.x, self.y),
            b'u' => (self.x, self.y) = self.saved,
            b'n' if p[0] == 6 => {
                let mut b = [0; 12];
                b[..2].copy_from_slice(b"\x1b[");
                let i = 2 + decimal(self.y as u64 + 1, &mut b[2..]);
                b[i] = b';';
                let j = i + 1 + decimal(self.x as u64 + 1, &mut b[i + 1..]);
                b[j] = b'R';
                input.reply(&b[..j + 1]);
            }
            _ => {}
        }
    }

    fn feed(&mut self, b: u8, input: &mut Input) {
        let before = (self.x, self.y, self.visible);
        self.parse(b, input);
        if before != (self.x, self.y, self.visible) {
            if before.2 {
                self.dirty |= 1 << before.1;
            }
            if self.visible {
                self.dirty |= 1 << self.y;
            }
        }
    }

    fn parse(&mut self, b: u8, input: &mut Input) {
        // States: ground, ESC, CSI, ESC intermediates, string, string ESC.
        if self.state >= 4 {
            self.state = if b == 7 || b == 0x9c || (self.state == 5 && b == b'\\') {
                0
            } else if b == 27 {
                5
            } else {
                4
            };
            return;
        }
        if b == 27 {
            self.state = 1;
            return;
        }
        if b == 0x18 || b == 0x1a {
            self.state = 0;
            return;
        }
        match self.state {
            1 => {
                self.state = 0;
                match b {
                    b'[' => {
                        self.state = 2;
                        self.private = false;
                        self.reject = false;
                        self.params = [0; 8];
                        self.count = 1;
                    }
                    b']' | b'P' | b'X' | b'^' | b'_' => self.state = 4,
                    0x20..=0x2f => self.state = 3,
                    b'7' => self.saved = (self.x, self.y),
                    b'8' => {
                        (self.x, self.y) = self.saved;
                        self.wrap = false;
                    }
                    b'M' => self.index(true),
                    _ => {}
                }
            }
            2 => match b {
                b'?' if self.count == 1 && self.params[0] == 0 && !self.private => {
                    self.private = true;
                }
                b'0'..=b'9' => {
                    let p = &mut self.params[self.count - 1];
                    *p = (*p * 10 + u16::from(b - b'0')).min(9999);
                }
                b';' if self.count < self.params.len() => self.count += 1,
                0x40..=0x7e => {
                    self.state = 0;
                    self.csi(b, input);
                }
                _ => self.reject = true,
            },
            3 => {
                if !(0x20..=0x2f).contains(&b) {
                    self.state = 0;
                }
            }
            _ => match b {
                b'\r' => {
                    self.x = 0;
                    self.wrap = false;
                }
                b'\n' => self.index(false),
                8 => {
                    self.x = self.x.saturating_sub(1);
                    self.wrap = false;
                }
                b'\t' => {
                    self.x = ((self.x / 8 + 1) * 8).min(COLS - 1);
                    self.wrap = false;
                }
                b' '..=b'~' => {
                    if self.wrap {
                        self.x = 0;
                        self.index(false);
                    }
                    let i = self.y * COLS + self.x;
                    self.cells[i] = Cell { ch: b, ..self.pen };
                    self.dirty |= 1 << self.y;
                    if self.x == COLS - 1 {
                        self.wrap = true;
                    } else {
                        self.x += 1;
                    }
                }
                _ => {}
            },
        }
    }

    fn draw(&mut self, surface: &Surface) -> bool {
        let dirty = core::mem::replace(&mut self.dirty, 0);
        for y in 0..ROWS {
            if dirty & (1 << y) == 0 {
                continue;
            }
            for x in 0..COLS {
                let cell = self.cells[y * COLS + x];
                let bold = cell.attr & 1 != 0;
                let reverse = (cell.attr & 2 != 0) ^ (self.visible && x == self.x && y == self.y);
                let (fg, bg) = if reverse { (cell.bg, cell.fg) } else { (cell.fg, cell.bg) };
                let fg = PALETTE[fg as usize];
                let bg = PALETTE[bg as usize];
                let glyph = get_raster(
                    char::from(cell.ch),
                    if bold { FontWeight::Bold } else { FontWeight::Regular },
                    RASTER,
                );
                for gy in 0..surface.ch {
                    let row = glyph.as_ref().and_then(|g| g.raster().get(gy));
                    for gx in 0..surface.cw {
                        let a = u32::from(row.and_then(|r| r.get(gx)).copied().unwrap_or(0));
                        let mix = |s: u32| {
                            ((((fg >> s) & 255) * a + ((bg >> s) & 255) * (255 - a)) / 255) << s
                        };
                        surface.pixel(6 + x * surface.cw + gx, 6 + y * surface.ch + gy,
                                      mix(16) | mix(8) | mix(0));
                    }
                }
            }
        }
        dirty != 0
    }
}

struct Surface {
    cw: usize,
    ch: usize,
    w: usize,
    h: usize,
}

impl Surface {
    fn new() -> Self {
        let cw = get_raster_width(FontWeight::Regular, RASTER);
        let ch = 18;
        Self { cw, ch, w: COLS * cw + 12, h: ROWS * ch + 12 }
    }

    fn pixel(&self, x: usize, y: usize, rgb: u32) {
        // SAFETY: Only called after successfully mapping a surface at FB.
        // Coordinates are within the dimensions used to size that mapping.
        // Volatile writes publish pixels in the compositor's shared mapping.
        unsafe {
            ((FB as *mut u32).add(y * self.w + x)).write_volatile(0xff00_0000 | rgb);
        }
    }

    fn create(&self, term: &mut Terminal) -> Result<([u8; 20], u64), i64> {
        let pages = (self.w * self.h * 4 + 4095) / 4096;
        let shm = shm_create(6, pages as _)?;
        shm_map(shm, FB)?;
        for y in 0..self.h {
            for x in 0..self.w {
                self.pixel(x, y, PALETTE[17]);
            }
        }
        term.draw(self);
        // The compositor appends the app name ("Linux Terminal") itself;
        // the client part of the title is the running program.
        let mut msg = [0; 20];
        msg[0] = b'C';
        msg[1..3].copy_from_slice(&(self.w as u16).to_le_bytes());
        msg[3..5].copy_from_slice(&(self.h as u16).to_le_bytes());
        msg[5] = 14;
        msg[6..].copy_from_slice(b"user@secureos ");
        Ok((msg, shm))
    }
}

/// A path relative to the program's home "/home/user" ("" = home itself),
/// made of validated components joined by '/'. It can never contain "." or
/// "..", so it can never point outside the home folder.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Name {
    bytes: [u8; NAME_MAX],
    len: u8,
}

const NAME_MAX: usize = 200;

fn valid_component(c: &[u8]) -> bool {
    !c.is_empty() && c.len() <= 58 && c != b"." && c != b".."
        && c.iter().all(|&b| matches!(b, b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b' ' | b'.' | b'_' | b'-'))
}

impl Name {
    const EMPTY: Self = Self { bytes: [0; NAME_MAX], len: 0 };

    fn bytes(&self) -> &[u8] {
        &self.bytes[..self.len as usize]
    }

    fn push(&mut self, c: &[u8]) -> Result<(), i64> {
        if !valid_component(c) { return Err(ENOENT); }
        let len = self.len as usize;
        let extra = c.len() + usize::from(len > 0);
        if len + extra > NAME_MAX { return Err(-36); } // ENAMETOOLONG
        let mut at = len;
        if len > 0 { self.bytes[at] = b'/'; at += 1; }
        self.bytes[at..at + c.len()].copy_from_slice(c);
        self.len = (at + c.len()) as u8;
        Ok(())
    }

    fn pop(&mut self) -> Result<(), i64> {
        if self.len == 0 { return Err(EACCES); } // ".." above home is not allowed
        let b = self.bytes();
        self.len = b.iter().rposition(|&c| c == b'/').unwrap_or(0) as u8;
        Ok(())
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Path {
    Tty,
    Node(Name),
}

/// Resolves a NUL-terminated path from program memory against `base`.
fn path_at(addr: u64, base: Name) -> Result<Path, i64> {
    let mut b = [0; 256];
    let mut n = None;
    for i in 0..b.len() {
        peek(addr.checked_add(i as u64).ok_or(EFAULT)?, &mut b[i..i + 1])?;
        if b[i] == 0 { n = Some(i); break; }
    }
    let s = &b[..n.ok_or(-36)?];
    if s.is_empty() { return Err(ENOENT); }
    if s == b"/dev/tty" { return Ok(Path::Tty); }
    let (mut name, rest) = if let Some(r) = s.strip_prefix(b"/home/user") {
        if !(r.is_empty() || r.starts_with(b"/")) { return Err(ENOENT); }
        (Name::EMPTY, r)
    } else if s.starts_with(b"/") {
        return Err(ENOENT); // nothing outside /home/user exists for the program
    } else {
        (base, s)
    };
    for c in rest.split(|&x| x == b'/') {
        match c {
            b"" | b"." => {}
            b".." => name.pop()?,
            c => name.push(c)?,
        }
    }
    Ok(Path::Node(name))
}

struct Fs {
    broken: bool,
}

impl Fs {
    // File server path protocol (user/src/bin/fs/main.rs). The fs root for
    // linuxd (badge 4) is /home/user, so a Name is sent as-is.
    //   request [op, path_len, path, extra]; reply [b'O', payload] / [b'E', reason]
    //   S -> kind u8, flags u8, size u64, mtime u64 | Q extra: offset u64, len u16 -> data
    //   P extra: flags u8 (1 create, 2 truncate), offset u64, data -> written u16
    //   G extra: start u32 -> next u32, entries (kind u8, size u64, name_len u8, name)
    //   M mkdir, X remove, N extra: path2_len u8, path2; T extra: size u64
    // Returns the payload length; the payload starts at out[1].
    fn call(&mut self, op: u8, name: &Name, extra: &[u8], out: &mut [u8]) -> Result<usize, i64> {
        let path = name.bytes();
        let n = 2 + path.len() + extra.len();
        if self.broken || n > 600 {
            return Err(EIO);
        }
        let mut msg = [0; 600];
        msg[0] = op;
        msg[1] = path.len() as u8;
        msg[2..2 + path.len()].copy_from_slice(path);
        msg[2 + path.len()..n].copy_from_slice(extra);
        let _ = send_bytes(FS, &msg[..n]);
        for _ in 0..FS_POLLS {
            match recv(FS_IN, out) {
                Ok(r) if r.len > 0 && r.len <= out.len() => {
                    return match out[0] {
                        b'O' => Ok(r.len - 1),
                        b'E' => Err(match &out[1..r.len] {
                            b"not found" => ENOENT,
                            b"denied" | b"locked" | b"no read" => EACCES,
                            b"exists" => EEXIST,
                            b"not a directory" => ENOTDIR,
                            b"is a directory" => EISDIR,
                            b"not empty" => -39, // ENOTEMPTY
                            b"too large" => EFBIG,
                            b"no space" | b"full" => -28, // ENOSPC
                            b"bad request" => EINVAL,
                            _ => EIO,
                        }),
                        _ => Err(EIO),
                    };
                }
                Err(-11) => { let _ = yield_now(); }
                _ => break,
            }
        }
        // A reply that never came could still arrive later and be mistaken for
        // the answer to another request, so stop talking to the server.
        self.broken = true;
        Err(EIO)
    }

    /// (kind, size) of a file or directory.
    fn stat(&mut self, name: &Name) -> Result<(Kind, usize), i64> {
        let mut r = [0; 600];
        let n = self.call(b'S', name, &[], &mut r)?;
        if n < 10 { return Err(EIO); }
        let size = u64_at(&r, 3) as usize;
        match r[1] {
            1 => Ok((Kind::File, size)),
            2 => Ok((Kind::Dir, 0)),
            _ => Err(EIO),
        }
    }

    fn load(&mut self, name: &Name, data: &mut [u8; FILE_MAX]) -> Result<usize, i64> {
        let (kind, size) = self.stat(name)?;
        if kind != Kind::File { return Err(EISDIR); }
        if size > FILE_MAX { return Err(EFBIG); }
        let mut off = 0;
        let mut r = [0; 600];
        while off < size {
            let want = (size - off).min(512);
            let mut extra = [0; 10];
            extra[..8].copy_from_slice(&(off as u64).to_le_bytes());
            extra[8..].copy_from_slice(&(want as u16).to_le_bytes());
            let n = self.call(b'Q', name, &extra, &mut r)?;
            if n == 0 { break; }
            let n = n.min(size - off);
            data[off..off + n].copy_from_slice(&r[1..1 + n]);
            off += n;
        }
        Ok(off)
    }

    /// Replaces the whole file content (creates it if needed).
    fn store(&mut self, name: &Name, data: &[u8]) -> Result<(), i64> {
        let chunk = (600 - 2 - 9 - name.bytes().len()).min(512);
        let mut r = [0; 600];
        let mut off = 0;
        loop {
            let end = (off + chunk).min(data.len());
            let mut extra = [0u8; 9 + 512];
            extra[0] = if off == 0 { 0b11 } else { 0 }; // create + truncate on the first chunk
            extra[1..9].copy_from_slice(&(off as u64).to_le_bytes());
            extra[9..9 + end - off].copy_from_slice(&data[off..end]);
            self.call(b'P', name, &extra[..9 + end - off], &mut r)?;
            off = end;
            if off >= data.len() { return Ok(()); }
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Free,
    Tty,
    Dir,
    File,
}

struct Description {
    kind: Kind,
    refs: u8,
    flags: u32,
    name: Name,
    pos: u64,
    len: usize,
    dirty: bool,
    unlinked: bool,
    data: [u8; FILE_MAX],
}

impl Description {
    const fn new(kind: Kind, flags: u32) -> Self {
        Self {
            kind, refs: if matches!(kind, Kind::Free) { 0 } else { 1 }, flags,
            name: Name::EMPTY, pos: 0, len: 0, dirty: false, unlinked: false,
            data: [0; FILE_MAX],
        }
    }

    fn flush(&mut self, fs: &mut Fs) -> Result<(), i64> {
        if !self.dirty || self.unlinked {
            return Ok(());
        }
        fs.store(&self.name, &self.data[..self.len])?;
        self.dirty = false;
        Ok(())
    }
}

#[derive(Clone, Copy)]
struct Request {
    nr: u64,
    a: [u64; 6],
}

#[derive(Clone, Copy)]
struct Pending {
    req: Request,
    finite: bool,
    idle: u16,
}

struct State {
    pid: u32,
    fds: [i8; NFDS],
    desc: [Description; NFDS],
    fs: Fs,
    input: Input,
    tty: Termios,
    term: Terminal,
    pending: Option<Pending>,
    focus: bool,
    killed: bool,
    unsupported: u64,
    last_unsupported: Option<u64>,
    title_dirty: bool,
    /// Current directory, relative to /home/user.
    cwd: Name,
}

impl State {
    const fn new() -> Self {
        let mut fds = [-1; NFDS];
        fds[0] = 0;
        fds[1] = 1;
        fds[2] = 2;
        let mut desc = [const { Description::new(Kind::Free, 0) }; NFDS];
        desc[0] = Description::new(Kind::Tty, 0);
        desc[1] = Description::new(Kind::Tty, 1);
        desc[2] = Description::new(Kind::Tty, 1);
        Self {
            pid: 0, fds, desc, fs: Fs { broken: false }, input: Input::new(),
            tty: Termios::new(), term: Terminal::new(), pending: None, focus: false,
            killed: false, unsupported: 0, last_unsupported: None, title_dirty: false,
            cwd: Name::EMPTY,
        }
    }

    fn fd(&self, fd: u64) -> Result<usize, i64> {
        let fd = fd as u32 as usize;
        if fd >= NFDS || self.fds[fd] < 0 { Err(EBADF) } else { Ok(self.fds[fd] as usize) }
    }

    fn output(&mut self, bytes: &[u8], post: bool) {
        for &b in bytes {
            if post && b == b'\n' && self.tty.flags[1] & (OPOST | ONLCR) == (OPOST | ONLCR) {
                self.term.feed(b'\r', &mut self.input);
            }
            self.term.feed(b, &mut self.input);
        }
    }

    fn key(&mut self, mut b: u8) {
        if b == b'\r' && self.tty.flags[0] & ICRNL != 0 {
            b = b'\n';
        }
        let flags = self.tty.flags[3];
        let echo = flags & ECHO != 0;
        if flags & ISIG != 0 && self.tty.cc[VINTR] != 0 && b == self.tty.cc[VINTR] {
            self.input.len = self.input.ready;
            self.input.interrupted = self.pending.is_some();
            if echo {
                self.output(b"^C\n", true);
            }
            return;
        }
        if self.tty.canon() {
            if b == 8 || (self.tty.cc[VERASE] != 0 && b == self.tty.cc[VERASE]) {
                if self.input.len > self.input.ready {
                    self.input.len -= 1;
                    if echo {
                        if flags & ECHOE != 0 {
                            self.output(b"\x08 \x08", true);
                        } else {
                            self.output(&[b], true);
                        }
                    }
                }
                return;
            }
            if self.tty.cc[VEOF] != 0 && b == self.tty.cc[VEOF] {
                if self.input.push(256) {
                    self.input.ready = self.input.len;
                }
                return;
            }
            // Reserve room for a delimiter so a long line can still finish.
            if b != b'\n' && self.input.len >= self.input.q.len() - 1 {
                return;
            }
            if !self.input.push(u16::from(b)) {
                return;
            }
            if b == b'\n' {
                self.input.ready = self.input.len;
            }
        } else {
            if !self.input.push(u16::from(b)) {
                return;
            }
            self.input.ready = self.input.len;
        }
        if echo {
            self.output(&[b], true);
        }
    }

    fn open(&mut self, addr: u64, dir: u64, flags: u32) -> Result<i64, i64> {
        if flags & 3 == 3 {
            return Err(EINVAL);
        }
        let p = self.at_path(dir, addr)?;
        let fd = self.fds.iter().position(|&f| f < 0).ok_or(EMFILE)?;
        let slot = self.desc.iter().position(|d| d.refs == 0).ok_or(EMFILE)?;
        let d = &mut self.desc[slot];
        d.pos = 0;
        d.len = 0;
        d.dirty = false;
        d.unlinked = false;
        d.flags = flags & !(CREAT | EXCL | TRUNC);
        d.kind = match p {
            Path::Tty if flags & DIRECTORY != 0 => return Err(ENOTDIR),
            Path::Tty => Kind::Tty,
            Path::Node(name) => {
                d.name = name;
                match self.fs.stat(&name) {
                    Ok((Kind::Dir, _)) if flags & 3 != 0 => return Err(EISDIR),
                    Ok((Kind::Dir, _)) => Kind::Dir,
                    Ok(_) if flags & DIRECTORY != 0 => return Err(ENOTDIR),
                    Ok(_) if flags & (CREAT | EXCL) == (CREAT | EXCL) => return Err(EEXIST),
                    Ok(_) => {
                        d.len = self.fs.load(&name, &mut d.data)?;
                        if flags & TRUNC != 0 && flags & 3 != 0 {
                            d.len = 0;
                            d.dirty = true;
                        }
                        Kind::File
                    }
                    Err(ENOENT) if flags & CREAT != 0 && flags & DIRECTORY == 0 => {
                        d.dirty = true;
                        Kind::File
                    }
                    Err(e) => return Err(e),
                }
            }
        };
        d.refs = 1;
        self.fds[fd] = slot as i8;
        Ok(fd as i64)
    }

    /// Resolves `addr` relative to the directory fd `dir` (AT_FDCWD = cwd).
    fn at_path(&self, dir: u64, addr: u64) -> Result<Path, i64> {
        let base = if dir as i32 == -100 {
            self.cwd
        } else {
            let d = &self.desc[self.fd(dir)?];
            if d.kind != Kind::Dir { return Err(ENOTDIR); }
            d.name
        };
        path_at(addr, base)
    }

    fn cwd_path(&self, addr: u64) -> Result<Path, i64> {
        path_at(addr, self.cwd)
    }

    fn close(&mut self, fd: u64) -> Result<i64, i64> {
        let slot = self.fd(fd)?;
        let d = &mut self.desc[slot];
        self.fds[fd as u32 as usize] = -1;
        d.refs -= 1;
        let result = if d.refs == 0 {
            let result = d.flush(&mut self.fs);
            d.kind = Kind::Free;
            result
        } else {
            Ok(())
        };
        result.map(|()| 0)
    }

    fn dup(&mut self, fd: u64, target: u64, exact: bool, reject_same: bool) -> Result<i64, i64> {
        let slot = self.fd(fd)?;
        let target = target as u32 as usize;
        if target >= NFDS {
            return Err(if exact { EBADF } else { EINVAL });
        }
        let new = if exact {
            if target == fd as u32 as usize {
                return if reject_same { Err(EINVAL) } else { Ok(target as i64) };
            }
            if self.fds[target] >= 0 {
                let _ = self.close(target as u64);
            }
            target
        } else {
            (target..NFDS).find(|&i| self.fds[i] < 0).ok_or(EMFILE)?
        };
        self.fds[new] = slot as i8;
        self.desc[slot].refs += 1;
        Ok(new as i64)
    }

    fn read(&mut self, fd: u64, addr: u64, len: u64) -> Result<i64, i64> {
        let i = self.fd(fd)?;
        let d = &mut self.desc[i];
        if d.kind == Kind::Dir {
            return Err(EISDIR);
        }
        if d.flags & 3 == 1 {
            return Err(EBADF);
        }
        let len = len.min(IO_MAX) as usize;
        if len == 0 {
            return Ok(0);
        }
        if d.kind == Kind::Tty {
            if self.input.ready == 0 {
                return Ok(if !self.tty.canon() && self.tty.cc[VMIN] == 0 { 0 } else { WAIT });
            }
            let avail = self.input.available(self.tty.canon());
            let n = avail.min(len);
            let mut b = [0; 1024];
            for (j, byte) in b[..n].iter_mut().enumerate() {
                *byte = self.input.get(j) as u8;
            }
            poke(addr, &b[..n])?;
            let eof = n == avail && n < self.input.ready && self.input.get(n) == 256;
            self.input.drop_front(n + usize::from(eof));
            return Ok(n as i64);
        }
        let start = d.pos.min(d.len as u64) as usize;
        let n = len.min(d.len - start);
        let mut done = 0;
        while done < n {
            let k = (n - done).min(CHUNK); // poke's per-call limit
            poke(addr.checked_add(done as u64).ok_or(EFAULT)?, &d.data[start + done..start + done + k])?;
            done += k;
        }
        d.pos += n as u64;
        Ok(n as i64)
    }

    fn write(&mut self, fd: u64, addr: u64, len: u64) -> Result<i64, i64> {
        let i = self.fd(fd)?;
        let d = &mut self.desc[i];
        if d.kind == Kind::Dir {
            return Err(EISDIR);
        }
        if d.flags & 3 == 0 {
            return Err(EBADF);
        }
        let len = len.min(IO_MAX) as usize;
        if len == 0 {
            return Ok(0);
        }
        if d.kind == Kind::File {
            let start = if d.flags & APPEND != 0 { d.len as u64 } else { d.pos };
            let end = start.checked_add(len as u64).filter(|&n| n <= FILE_MAX as u64).ok_or(EFBIG)?;
            let (start, end) = (start as usize, end as usize);
            // Copy in CHUNK-sized pieces (peek's limit) straight into the file
            // buffer; a FILE_MAX temporary would not fit on the 64 KiB stack.
            let mut chunk = [0; CHUNK];
            let mut done = 0;
            while done < len {
                let k = (len - done).min(CHUNK);
                peek(addr.checked_add(done as u64).ok_or(EFAULT)?, &mut chunk[..k])?;
                d.data[start + done..start + done + k].copy_from_slice(&chunk[..k]);
                done += k;
            }
            if start > d.len {
                d.data[d.len..start].fill(0);
            }
            d.len = d.len.max(end);
            d.pos = end as u64;
            d.dirty = true;
            return Ok(len as i64);
        }
        let mut b = [0; CHUNK];
        let mut n = 0;
        while n < len {
            let k = (len - n).min(CHUNK);
            let result = addr.checked_add(n as u64).ok_or(EFAULT)
                .and_then(|p| peek(p, &mut b[..k]));
            if let Err(e) = result {
                return if n == 0 { Err(e) } else { Ok(n as i64) };
            }
            self.output(&b[..k], true);
            n += k;
        }
        Ok(n as i64)
    }

    fn writev(&mut self, fd: u64, addr: u64, count: u64) -> Result<i64, i64> {
        self.fd(fd)?;
        if count > 1024 {
            return Err(EINVAL);
        }
        let mut vec = [0; 16];
        let mut total = 0;
        for i in 0..count {
            let result = addr.checked_add(i * 16).ok_or(EFAULT)
                .and_then(|p| peek(p, &mut vec))
                .and_then(|()| {
                    let want = u64_at(&vec, 8).min(IO_MAX - total);
                    let n = self.write(fd, u64_at(&vec, 0), want)? as u64;
                    Ok((n, want))
                });
            match result {
                Ok((n, want)) => {
                    total += n;
                    if n < want || total == IO_MAX {
                        break;
                    }
                }
                Err(e) => return if total == 0 { Err(e) } else { Ok(total as i64) },
            }
        }
        Ok(total as i64)
    }

    fn ioctl(&mut self, fd: u64, cmd: u64, addr: u64) -> Result<i64, i64> {
        if self.desc[self.fd(fd)?].kind != Kind::Tty {
            return Err(ENOTTY);
        }
        let mut b = [0; 36];
        match cmd {
            0x5401 => {
                for i in 0..4 {
                    b[i * 4..i * 4 + 4].copy_from_slice(&self.tty.flags[i].to_le_bytes());
                }
                b[16] = self.tty.line;
                b[17..].copy_from_slice(&self.tty.cc);
                poke(addr, &b)?;
            }
            0x5402..=0x5404 => {
                peek(addr, &mut b)?;
                for i in 0..4 {
                    self.tty.flags[i] = u32_at(&b, i * 4);
                }
                self.tty.line = b[16];
                self.tty.cc.copy_from_slice(&b[17..]);
                if cmd == 0x5404 {
                    self.input = Input::new();
                } else if !self.tty.canon() {
                    self.input.make_raw();
                }
            }
            0x5413 => {
                b[..2].copy_from_slice(&(ROWS as u16).to_le_bytes());
                b[2..4].copy_from_slice(&(COLS as u16).to_le_bytes());
                poke(addr, &b[..8])?;
            }
            0x5414 | 0x5410 => {}
            0x540f => poke(addr, &self.pid.to_le_bytes())?,
            0x541b => {
                let avail = self.input.available(self.tty.canon()) as i32;
                poke(addr, &avail.to_le_bytes())?;
            }
            _ => return Err(ENOTTY),
        }
        Ok(0)
    }

    fn path_meta(&mut self, p: Path, _need_size: bool) -> Result<(Kind, usize), i64> {
        match p {
            Path::Tty => Ok((Kind::Tty, 0)),
            Path::Node(name) => {
                // An open, possibly unsaved file is the freshest view.
                if let Some(d) = self.desc.iter().find(|d| {
                    d.refs != 0 && d.kind == Kind::File && !d.unlinked && d.name == name
                }) {
                    return Ok((Kind::File, d.len));
                }
                self.fs.stat(&name)
            }
        }
    }

    fn stat(kind: Kind, size: usize, addr: u64) -> Result<i64, i64> {
        let mode: u32 = match kind {
            Kind::Tty => 0o020620,
            Kind::Dir => 0o040755,
            Kind::File => 0o100644,
            Kind::Free => return Err(EBADF),
        };
        let mut b = [0; 144];
        b[16..24].copy_from_slice(&1u64.to_le_bytes());
        b[24..28].copy_from_slice(&mode.to_le_bytes());
        b[48..56].copy_from_slice(&(size as u64).to_le_bytes());
        b[56..64].copy_from_slice(&4096u64.to_le_bytes());
        poke(addr, &b)?;
        Ok(0)
    }

    /// getdents64: one file-server batch per call; `pos` holds the server's
    /// continuation index (u64::MAX once the listing is complete).
    fn dents(&mut self, fd: u64, addr: u64, len: u64) -> Result<i64, i64> {
        let slot = self.fd(fd)?;
        if self.desc[slot].kind != Kind::Dir {
            return Err(ENOTDIR);
        }
        let start = self.desc[slot].pos;
        if start == u64::MAX {
            return Ok(0);
        }
        let name = self.desc[slot].name;
        let mut r = [0; 600];
        let n = self.fs.call(b'G', &name, &(start as u32).to_le_bytes(), &mut r)?;
        if n < 4 { return Err(EIO); }
        let next = u32_at(&r, 1);
        let mut i = 5;
        let mut written = 0usize;
        let mut count = 0u64;
        while i + 10 <= 1 + n {
            let kind = r[i];
            let nlen = r[i + 9] as usize;
            let Some(entry_name) = r.get(i + 10..i + 10 + nlen) else { break };
            let reclen = (19 + nlen + 1 + 7) & !7;
            if written + reclen > len.min(IO_MAX) as usize {
                // The user buffer is smaller than one batch: ask for more room.
                if written == 0 { return Err(EINVAL); }
                return Ok(written as i64); // the rest of this batch is re-read next time
            }
            count += 1;
            let mut ent = [0u8; 96];
            ent[..8].copy_from_slice(&(start + count).to_le_bytes()); // d_ino (nonzero)
            ent[8..16].copy_from_slice(&(start + count).to_le_bytes()); // d_off
            ent[16..18].copy_from_slice(&(reclen as u16).to_le_bytes());
            ent[18] = if kind == 2 { 4 } else { 8 }; // DT_DIR / DT_REG
            ent[19..19 + nlen].copy_from_slice(entry_name);
            poke(addr.checked_add(written as u64).ok_or(EFAULT)?, &ent[..reclen])?;
            written += reclen;
            i += 10 + nlen;
        }
        self.desc[slot].pos = if next == u32::MAX { u64::MAX } else { u64::from(next) };
        Ok(written as i64)
    }

    fn readiness(&self, fd: u64) -> Result<u16, i64> {
        let d = &self.desc[self.fd(fd)?];
        Ok(if d.kind == Kind::Tty {
            4 | u16::from(self.input.ready != 0)
        } else {
            5
        })
    }

    fn wait_mode(req: Request) -> Result<(bool, bool), i64> {
        let a = req.a;
        if req.nr == 7 {
            let t = a[2] as i32;
            return Ok((t != 0, t > 0));
        }
        let ptr = if req.nr == 271 { a[2] } else { a[4] };
        if ptr == 0 {
            return Ok((true, false));
        }
        let mut t = [0; 16];
        peek(ptr, &mut t)?;
        let sec = u64_at(&t, 0) as i64;
        let sub = u64_at(&t, 8) as i64;
        let limit = if req.nr == 23 { 1_000_000 } else { 1_000_000_000 };
        if sec < 0 || !(0..limit).contains(&sub) {
            return Err(EINVAL);
        }
        Ok((sec != 0 || sub != 0, true))
    }

    fn multiplex(&mut self, req: Request, allow_wait: bool) -> Result<i64, i64> {
        let a = req.a;
        let mut count = 0;
        if matches!(req.nr, 7 | 271) {
            if a[1] > NFDS as u64 {
                return Err(EINVAL);
            }
            let mut b = [0; 8 * NFDS];
            let len = a[1] as usize * 8;
            peek(a[0], &mut b[..len])?;
            for item in b[..len].chunks_exact_mut(8) {
                let fd = u32_at(item, 0) as i32;
                let events = u16_at(item, 4);
                let ready = if fd < 0 {
                    0
                } else {
                    self.readiness(fd as u64).map_or(0x20, |r| r & events)
                };
                item[6..8].copy_from_slice(&ready.to_le_bytes());
                count += i64::from(ready != 0);
            }
            if count == 0 && allow_wait {
                return Ok(WAIT);
            }
            poke(a[0], &b[..len])?;
        } else {
            if a[0] > 1024 {
                return Err(EINVAL);
            }
            let n = a[0] as usize;
            let bytes = ((n + 63) / 64) * 8;
            let mut sets = [[0; 128]; 3];
            for k in 0..3 {
                if a[1 + k] != 0 {
                    peek(a[1 + k], &mut sets[k][..bytes])?;
                }
            }
            for fd in 0..bytes * 8 {
                let mask = 1u8 << (fd % 8);
                for (k, set) in sets.iter_mut().enumerate() {
                    if set[fd / 8] & mask != 0 {
                        let ready = fd < n && self.readiness(fd as u64)? & [1, 4, 0][k] != 0;
                        if ready {
                            count += 1;
                        } else {
                            set[fd / 8] &= !mask;
                        }
                    }
                }
            }
            if count == 0 && allow_wait {
                return Ok(WAIT);
            }
            for k in 0..3 {
                if a[1 + k] != 0 {
                    poke(a[1 + k], &sets[k][..bytes])?;
                }
            }
        }
        Ok(count)
    }

    fn unsupported(&mut self, nr: u64) -> i64 {
        self.unsupported = self.unsupported.saturating_add(1);
        if self.last_unsupported != Some(nr) {
            self.last_unsupported = Some(nr);
            self.title_dirty = true;
        }
        ENOSYS
    }

    fn title(&mut self) {
        if !self.title_dirty {
            return;
        }
        let Some(nr) = self.last_unsupported else { return };
        const PREFIX: &[u8] = b"Linux Terminal (unsupported: ";
        let mut b = [0; 64];
        b[0] = b'N';
        b[2..2 + PREFIX.len()].copy_from_slice(PREFIX);
        let start = 2 + PREFIX.len();
        let end = start + decimal(nr, &mut b[start..]);
        b[end] = b')';
        b[1] = (end - 1) as u8;
        let _ = send_bytes(COMP, &b[..end + 1]);
        self.title_dirty = false;
    }

    fn signal(&mut self, sig: u64) -> Result<i64, i64> {
        if sig == 0 {
            return Ok(0);
        }
        if !(1..=64).contains(&sig) {
            return Err(EINVAL);
        }
        let ret = raw(25, PROC, 0, 0, 0);
        if ret < 0 {
            return Err(ret);
        }
        self.killed = true;
        self.term.state = 0;
        self.output(b"\r\n[process killed by signal ", false);
        let mut b = [0; 20];
        let n = decimal(sig, &mut b);
        self.output(&b[..n], false);
        self.output(b"]\r\n[process exited]\r\n", false);
        Ok(0)
    }

    fn call(&mut self, req: Request) -> Result<i64, i64> {
        let a = req.a;
        match req.nr {
            0 => self.read(a[0], a[1], a[2]),
            1 => self.write(a[0], a[1], a[2]),
            20 => self.writev(a[0], a[1], a[2]),
            2 => self.open(a[0], (-100i64) as u64, a[1] as u32),
            257 => self.open(a[1], a[0], a[2] as u32),
            3 => self.close(a[0]),
            74 => {
                let i = self.fd(a[0])?;
                self.desc[i].flush(&mut self.fs)?;
                Ok(0)
            }
            8 => {
                let i = self.fd(a[0])?;
                let d = &mut self.desc[i];
                if d.kind == Kind::Tty {
                    return Err(ESPIPE);
                }
                let base = match a[2] as u32 {
                    0 => 0,
                    1 => d.pos as i64,
                    2 => d.len as i64,
                    _ => return Err(EINVAL),
                };
                let pos = base.checked_add(a[1] as i64).filter(|&p| p >= 0).ok_or(EINVAL)?;
                d.pos = pos as u64;
                Ok(pos)
            }
            16 => self.ioctl(a[0], a[1], a[2]),
            4 | 6 | 262 => {
                let (dir, addr, out) = if req.nr == 262 {
                    (a[0], a[1], a[2])
                } else {
                    ((-100i64) as u64, a[0], a[1])
                };
                if req.nr == 262 && a[3] & 0x1000 != 0 {
                    let mut b = [0; 1];
                    peek(addr, &mut b)?;
                    if b[0] == 0 {
                        let d = &self.desc[self.fd(dir)?];
                        return Self::stat(d.kind, d.len, out);
                    }
                }
                let p = self.at_path(dir, addr)?;
                let (kind, size) = self.path_meta(p, true)?;
                Self::stat(kind, size, out)
            }
            5 => {
                let d = &self.desc[self.fd(a[0])?];
                Self::stat(d.kind, d.len, a[1])
            }
            21 | 269 => {
                let p = if req.nr == 21 { self.cwd_path(a[0])? } else { self.at_path(a[0], a[1])? };
                self.path_meta(p, false)?;
                Ok(0)
            }
            79 => {
                let mut cwd = [0u8; 12 + NAME_MAX];
                cwd[..10].copy_from_slice(b"/home/user");
                let mut n = 10;
                if self.cwd.len > 0 {
                    cwd[n] = b'/';
                    n += 1;
                    cwd[n..n + self.cwd.len as usize].copy_from_slice(self.cwd.bytes());
                    n += self.cwd.len as usize;
                }
                n += 1; // NUL
                if a[1] < n as u64 {
                    return Err(-34); // ERANGE
                }
                poke(a[0], &cwd[..n])?;
                Ok(n as i64)
            }
            80 | 81 => {
                let name = if req.nr == 80 {
                    match self.cwd_path(a[0])? { Path::Node(n) => n, Path::Tty => return Err(ENOTDIR) }
                } else {
                    let d = &self.desc[self.fd(a[0])?];
                    if d.kind != Kind::Dir { return Err(ENOTDIR); }
                    d.name
                };
                match self.fs.stat(&name)? {
                    (Kind::Dir, _) => { self.cwd = name; Ok(0) }
                    _ => Err(ENOTDIR),
                }
            }
            // mkdir / mkdirat
            83 | 258 => {
                let p = if req.nr == 83 { self.cwd_path(a[0])? } else { self.at_path(a[0], a[1])? };
                let Path::Node(name) = p else { return Err(EEXIST) };
                self.fs.call(b'M', &name, &[], &mut [0; 600])?;
                Ok(0)
            }
            // rmdir
            84 => {
                let Path::Node(name) = self.cwd_path(a[0])? else { return Err(ENOTDIR) };
                if self.fs.stat(&name)?.0 != Kind::Dir { return Err(ENOTDIR); }
                self.fs.call(b'X', &name, &[], &mut [0; 600])?;
                Ok(0)
            }
            // rename / renameat / renameat2 (flags must be 0)
            82 | 264 | 316 => {
                if req.nr == 316 && a[4] != 0 { return Err(EINVAL); }
                let (from, to) = if req.nr == 82 {
                    (self.cwd_path(a[0])?, self.cwd_path(a[1])?)
                } else {
                    (self.at_path(a[0], a[1])?, self.at_path(a[2], a[3])?)
                };
                let (Path::Node(from), Path::Node(to)) = (from, to) else { return Err(EINVAL) };
                for d in &mut self.desc {
                    if d.refs != 0 && d.kind == Kind::File && d.name == from { d.flush(&mut self.fs)?; }
                }
                let mut extra = [0u8; 1 + NAME_MAX];
                extra[0] = to.len;
                extra[1..1 + to.len as usize].copy_from_slice(to.bytes());
                self.fs.call(b'N', &from, &extra[..1 + to.len as usize], &mut [0; 600])?;
                for d in &mut self.desc {
                    if d.refs != 0 && d.name == from { d.name = to; }
                }
                Ok(0)
            }
            // ftruncate / truncate
            77 | 76 => {
                let size = usize::try_from(a[1]).map_err(|_| EFBIG)?;
                if size > FILE_MAX { return Err(EFBIG); }
                if req.nr == 77 {
                    let i = self.fd(a[0])?;
                    let d = &mut self.desc[i];
                    if d.kind != Kind::File || d.flags & 3 == 0 { return Err(EINVAL); }
                    if size > d.len { d.data[d.len..size].fill(0); }
                    d.len = size;
                    d.dirty = true;
                    Ok(0)
                } else {
                    let Path::Node(name) = self.cwd_path(a[0])? else { return Err(EINVAL) };
                    let mut extra = [0u8; 8];
                    extra.copy_from_slice(&(size as u64).to_le_bytes());
                    self.fs.call(b'T', &name, &extra, &mut [0; 600])?;
                    Ok(0)
                }
            }
            72 => {
                let i = self.fd(a[0])?;
                match a[1] as u32 {
                    3 => Ok(i64::from(self.desc[i].flags)),
                    1 | 2 | 4 => Ok(0),
                    0 | 1030 => self.dup(a[0], a[2], false, false),
                    _ => Err(EINVAL),
                }
            }
            32 => self.dup(a[0], 0, false, false),
            33 => self.dup(a[0], a[1], true, false),
            292 if a[2] & !0x80000 == 0 => self.dup(a[0], a[1], true, true),
            292 => Err(EINVAL),
            217 => self.dents(a[0], a[1], a[2]),
            // unlink / unlinkat (AT_REMOVEDIR 0x200 = rmdir)
            87 | 263 => {
                let p = if req.nr == 87 { self.cwd_path(a[0])? } else { self.at_path(a[0], a[1])? };
                let Path::Node(name) = p else { return Err(EACCES) };
                let is_dir = self.fs.stat(&name)?.0 == Kind::Dir;
                let want_dir = req.nr == 263 && a[2] & 0x200 != 0;
                if is_dir != want_dir { return Err(if is_dir { EISDIR } else { ENOTDIR }); }
                self.fs.call(b'X', &name, &[], &mut [0; 600])?;
                for d in &mut self.desc {
                    if d.refs != 0 && d.kind == Kind::File && d.name == name {
                        d.unlinked = true;
                    }
                }
                Ok(0)
            }
            7 | 23 | 270 | 271 => {
                let (wait, _) = Self::wait_mode(req)?;
                self.multiplex(req, wait)
            }
            13 | 14 | 131 | 109 | 112 | 35 | 230 => Ok(0),
            15 | 56..=59 => Ok(self.unsupported(req.nr)),
            95 => Ok(0o022),
            102 | 104 | 107 | 108 => Ok(1000),
            // setuid, setgid, setreuid, setregid, setresuid, setresgid: no-op success for uid 1000
            105 | 106 | 113 | 114 | 117 | 119 => Ok(0),
            110 => Ok(1),
            111 | 121 => Ok(i64::from(self.pid)),
            96 | 201 | 228 => {
                // SAFETY: RDTSC is available to this x86-64 user task and
                // reads only the processor's time-stamp counter.
                let ticks = unsafe { core::arch::x86_64::_rdtsc() };
                let ns = (ticks / 2).max(1_000_000_000);
                let sec = ns / 1_000_000_000;
                let sub = ns % 1_000_000_000;
                if req.nr == 201 {
                    if a[0] != 0 {
                        poke(a[0], &sec.to_le_bytes())?;
                    }
                    return Ok(sec as i64);
                }
                let mut b = [0; 16];
                b[..8].copy_from_slice(&sec.to_le_bytes());
                b[8..].copy_from_slice(&(if req.nr == 96 { sub / 1000 } else { sub }).to_le_bytes());
                if req.nr == 228 || a[0] != 0 {
                    poke(if req.nr == 228 { a[1] } else { a[0] }, &b)?;
                }
                Ok(0)
            }
            318 => {
                let len = a[1].min(IO_MAX) as usize;
                let mut b = [0; CHUNK];
                let mut done = 0;
                while done < len {
                    let n = (len - done).min(CHUNK);
                    for chunk in b[..n].chunks_mut(8) {
                        let Some(r) = (0..10).find_map(|_| rdrand64()) else {
                            return if done == 0 { Err(-11) } else { Ok(done as i64) };
                        };
                        chunk.copy_from_slice(&r.to_le_bytes()[..chunk.len()]);
                    }
                    let r = a[0].checked_add(done as u64).ok_or(EFAULT)
                        .and_then(|p| poke(p, &b[..n]));
                    if let Err(e) = r {
                        return if done == 0 { Err(e) } else { Ok(done as i64) };
                    }
                    done += n;
                }
                Ok(done as i64)
            }
            97 | 302 => {
                let limit = (8u64 * 1024 * 1024).to_le_bytes();
                let mut b = [0; 16];
                b[..8].copy_from_slice(&limit);
                b[8..].copy_from_slice(&limit);
                if req.nr == 97 || a[3] != 0 {
                    poke(if req.nr == 97 { a[1] } else { a[3] }, &b)?;
                }
                Ok(0)
            }
            99 => {
                let mut b = [0; 112];
                b[32..40].copy_from_slice(&(256u64 * 1024 * 1024).to_le_bytes());
                b[104..108].copy_from_slice(&1u32.to_le_bytes());
                poke(a[0], &b)?;
                Ok(0)
            }
            89 | 267 => Err(EINVAL),
            62 | 200 => self.signal(a[1]),
            234 => self.signal(a[2]),
            _ => Ok(self.unsupported(req.nr)),
        }
    }

    fn request(&mut self, req: Request) {
        // The controlled task has only one in-flight syscall. Never replace
        // a parked request with a second message.
        if self.pending.is_some() {
            return;
        }
        let ret = if self.killed { -3 } else { self.call(req).unwrap_or_else(|e| e) };
        if ret != WAIT {
            // For a successful kill the process may already be gone; still
            // issue the single completion call for this syscall message.
            resume(ret);
            return;
        }
        let finite = req.nr != 0 && Self::wait_mode(req).map_or(false, |(_, f)| f);
        self.pending = Some(Pending { req, finite, idle: 0 });
    }

    fn service_pending(&mut self, idle: bool) {
        let Some(mut p) = self.pending.take() else { return };
        let ret = if core::mem::take(&mut self.input.interrupted) {
            EINTR
        } else if p.req.nr == 0 {
            let a = p.req.a;
            self.read(a[0], a[1], a[2]).unwrap_or_else(|e| e)
        } else {
            if idle {
                p.idle = p.idle.saturating_add(1);
            }
            self.multiplex(p.req, !p.finite || p.idle < 200).unwrap_or_else(|e| e)
        };
        if ret == WAIT {
            self.pending = Some(p);
        } else {
            resume(ret);
        }
    }
}

static mut STATE: State = State::new();

fn main() -> ! {
    // SAFETY: Entry is single-threaded and non-reentrant; this is the sole
    // access to STATE's address and creates its only mutable reference.
    let s = unsafe { &mut *core::ptr::addr_of_mut!(STATE) };
    if let Ok((9, detail)) = cap_info(PROC) {
        if detail != 0 && detail <= u32::MAX as u64 {
            s.pid = detail as u32;
        }
    }

    let surface = Surface::new();
    let mut create = surface.create(&mut s.term).ok();
    let mut issued = false;
    let mut opened = false;
    let mut damage = false;
    let mut msg = [0; CHUNK];

    loop {
        if !issued {
            if let Some((bytes, shm)) = create.as_ref() {
                if send_with_grant(COMP, bytes, *shm).is_ok() {
                    issued = true;
                    create = None;
                }
            }
        }
        let mut idle = true;
        // Bound each drain for fairness even if one producer never empties.
        for _ in 0..64 {
            let Ok(r) = recv(0, &mut msg) else { break };
            idle = false;
            if s.pid == 0 || r.badge != 0 || r.len != 61 || msg[0] != b'S'
                || u32_at(&msg, 1) != s.pid
            {
                continue;
            }
            let mut a = [0; 6];
            for (i, v) in a.iter_mut().enumerate() {
                *v = u64_at(&msg, 13 + 8 * i);
            }
            s.request(Request { nr: u64_at(&msg, 5), a });
        }
        for _ in 0..64 {
            let Ok(r) = recv(WIN, &mut msg) else { break };
            idle = false;
            if r.len == 0 || r.len > msg.len() {
                continue;
            }
            match msg[0] {
                b'O' if r.len == 1 && issued => {
                    opened = true;
                    damage = true;
                }
                b'T' if opened && !s.killed => {
                    for &b in &msg[1..r.len] {
                        s.key(b);
                    }
                }
                b'F' if r.len == 2 => s.focus = msg[1] != 0,
                _ => {}
            }
        }
        s.service_pending(idle);
        if opened {
            damage |= s.term.draw(&surface);
            if damage && send_bytes(COMP, b"D").is_ok() {
                damage = false;
            }
            s.title();
        }
        yield_now();
    }
}

entry!(main);
