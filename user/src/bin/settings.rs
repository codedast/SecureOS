#![no_std]
#![no_main]

use core::arch::asm;
use core::cmp::{max, min};
use core::fmt::{self, Write};

use noto_sans_mono_bitmap::{get_raster, get_raster_width, FontWeight, RasterHeight};
use user::{recv, send_bytes, send_with_grant, shm_create, shm_map, yield_now};

const W: usize = 860;
const H: usize = 540;
const FB: usize = 0x4000_1C00_0000;
const PAGES: usize = (W * H * 4 + 4095) / 4096;

const BG: u32 = 0x00242424;
const SIDE: u32 = 0x002d2d2d;
const CARD: u32 = 0x00303030;
const TEXT: u32 = 0x00e6e6e6;
const MUTED: u32 = 0x009a9a9a;
const ACCENT: u32 = 0x003584e4;
const RED: u32 = 0x00d35f5f;

const PANEL_COUNT: usize = 5;
const MAX_PROCS: usize = 32;
const MAX_CAPS: usize = 20;

#[derive(Clone, Copy)]
struct Proc {
    present: bool,
    pid: u32,
    state: u8,
    personality: u8,
    name: [u8; 16],
    name_len: usize,
    caps: [Cap; MAX_CAPS],
    cap_len: usize,
}

#[derive(Clone, Copy)]
struct Cap {
    kind: u8,
    rights: u8,
    badge: u16,
    detail: u16,
}

impl Cap {
    const EMPTY: Cap = Cap { kind: 0, rights: 0, badge: 0, detail: 0 };
}

impl Proc {
    const EMPTY: Proc = Proc {
        present: false,
        pid: 0,
        state: 3,
        personality: 0,
        name: [0; 16],
        name_len: 0,
        caps: [Cap::EMPTY; MAX_CAPS],
        cap_len: 0,
    };
}

struct Buf<'a> {
    b: &'a mut [u8],
    n: usize,
}

impl<'a> Buf<'a> {
    fn new(b: &'a mut [u8]) -> Self {
        Self { b, n: 0 }
    }

    fn push(&mut self, c: u8) {
        if self.n < self.b.len() {
            self.b[self.n] = c;
            self.n += 1;
        }
    }

    fn bytes(&mut self, s: &[u8]) {
        for &c in s {
            self.push(c);
        }
    }

    fn len(&self) -> usize {
        self.n
    }
}

impl Write for Buf<'_> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        self.bytes(s.as_bytes());
        Ok(())
    }
}

fn num(out: &mut Buf<'_>, mut n: u32) {
    let mut a = [0u8; 10];
    let mut i = 10;
    if n == 0 {
        out.push(b'0');
        return;
    }
    while n != 0 {
        i -= 1;
        a[i] = b'0' + (n % 10) as u8;
        n /= 10;
    }
    out.bytes(&a[i..]);
}

fn hex(out: &mut Buf<'_>, mut n: u32) {
    let d = b"0123456789abcdef";
    out.bytes(b"0x");
    let mut started = false;
    let mut shift = 28;
    while shift > 0 || !started {
        let v = ((n >> shift) & 15) as usize;
        if v != 0 || started || shift == 0 {
            out.push(d[v]);
            started = true;
        }
        if shift == 0 {
            break;
        }
        shift -= 4;
    }
}

fn px(x: i32, y: i32, c: u32) {
    if x < 0 || y < 0 || x >= W as i32 || y >= H as i32 {
        return;
    }
    let off = (y as usize)
        .saturating_mul(W)
        .saturating_add(x as usize)
        .saturating_mul(4);
    if off.checked_add(4).map_or(false, |e| e <= W * H * 4) {
        // The compositor supplied a mapped W*H*4 byte shared memory region at FB.
        unsafe {
            core::ptr::write_unaligned((FB + off) as *mut u32, c);
        }
    }
}

fn rect(x: i32, y: i32, w: i32, h: i32, c: u32) {
    if w <= 0 || h <= 0 {
        return;
    }
    let x0 = max(0, x);
    let y0 = max(0, y);
    let x1 = min(W as i32, x.saturating_add(w));
    let y1 = min(H as i32, y.saturating_add(h));
    for yy in y0..y1 {
        for xx in x0..x1 {
            px(xx, yy, c);
        }
    }
}

fn border(x: i32, y: i32, w: i32, h: i32, c: u32) {
    rect(x, y, w, 1, c);
    rect(x, y + h - 1, w, 1, c);
    rect(x, y, 1, h, c);
    rect(x + w - 1, y, 1, h, c);
}

fn blend(dst: u32, src: u32, a: u8) -> u32 {
    let aa = a as u32;
    let inv = 255 - aa;
    let r = (((dst >> 16) & 255) * inv + ((src >> 16) & 255) * aa) / 255;
    let g = (((dst >> 8) & 255) * inv + ((src >> 8) & 255) * aa) / 255;
    let b = ((dst & 255) * inv + (src & 255) * aa) / 255;
    (r << 16) | (g << 8) | b
}

fn text(x: i32, y: i32, s: &[u8], bold: bool, color: u32) {
    let weight = if bold { FontWeight::Bold } else { FontWeight::Regular };
    let mut xx = x;
    let cw = get_raster_width(weight, RasterHeight::Size16) as i32;
    for &ch in s {
        if ch == b'\n' {
            xx = x;
            continue;
        }
        if let Some(g) = get_raster(ch as char, weight, RasterHeight::Size16) {
            let rows = g.raster();
            for (ry, row) in rows.iter().enumerate() {
                for (rx, &a) in row.iter().enumerate() {
                    if a != 0 && xx + rx as i32 >= 0 && y + ry as i32 >= 0 {
                        let ox = xx + rx as i32;
                        let oy = y + ry as i32;
                        if ox < W as i32 && oy < H as i32 {
                            let off = (oy as usize) * W * 4 + (ox as usize) * 4;
                            if off.checked_add(4).map_or(false, |e| e <= W * H * 4) {
                                // The mapped framebuffer is valid for the checked pixel offset.
                                let old = unsafe {
                                    core::ptr::read_unaligned((FB + off) as *const u32)
                                };
                                // The checked pixel offset remains within the compositor buffer.
                                unsafe {
                                    core::ptr::write_unaligned(
                                        (FB + off) as *mut u32,
                                        blend(old, color, a),
                                    );
                                }
                            }
                        }
                    }
                }
            }
        }
        xx += cw;
    }
}

fn label_num(x: i32, y: i32, prefix: &[u8], n: u32, suffix: &[u8], color: u32) {
    let mut a = [0u8; 64];
    let mut b = Buf::new(&mut a);
    b.bytes(prefix);
    num(&mut b, n);
    b.bytes(suffix);
    text(x, y, { let n = b.len(); &a[..n] }, false, color);
}

fn gradient(x: i32, y: i32, w: i32, h: i32, top: u32, bot: u32) {
    for yy in 0..h {
        let t = yy as u32 * 255 / max(1, h - 1) as u32;
        let r = (((top >> 16) & 255) * (255 - t) + ((bot >> 16) & 255) * t) / 255;
        let g = (((top >> 8) & 255) * (255 - t) + ((bot >> 8) & 255) * t) / 255;
        let b = ((top & 255) * (255 - t) + (bot & 255) * t) / 255;
        rect(x, y + yy, w, 1, (r << 16) | (g << 8) | b);
    }
}

fn read_u16(b: &[u8], p: usize) -> Option<u16> {
    if p.checked_add(2)? <= b.len() {
        Some(u16::from_le_bytes([b[p], b[p + 1]]))
    } else {
        None
    }
}

fn read_u64(b: &[u8], p: usize) -> Option<u64> {
    if p.checked_add(8)? <= b.len() {
        Some(u64::from_le_bytes([
            b[p], b[p + 1], b[p + 2], b[p + 3],
            b[p + 4], b[p + 5], b[p + 6], b[p + 7],
        ]))
    } else {
        None
    }
}

fn sysinfo(index: u32, out: &mut [u8; 128]) -> bool {
    let result: u64;
    // This invokes the documented read-only system information syscall.
    unsafe {
        asm!(
            "int 0x80",
            in("rax") 26u64,
            in("rdi") 5u64,
            in("rsi") index as u64,
            in("rdx") out.as_mut_ptr(),
            lateout("rax") result,
            options(nostack)
        );
    }
    result == 1
}

fn load_processes(procs: &mut [Proc; MAX_PROCS]) -> usize {
    let mut count = 0;
    let mut raw = [0u8; 128];
    while count < MAX_PROCS && sysinfo(count as u32, &mut raw) {
        let mut p = Proc::EMPTY;
        p.present = true;
        if raw.len() >= 7 {
            p.pid = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
            p.state = raw[4];
            p.personality = raw[5];
            let nl = min(raw[6] as usize, 16);
            if 7usize.checked_add(nl).map_or(false, |e| e <= raw.len()) {
                p.name_len = nl;
                p.name[..nl].copy_from_slice(&raw[7..7 + nl]);
            }
            // name is a fixed 16-byte field (7..23): the cap count is always at byte 23.
            let cp = 23usize;
            if cp < raw.len() {
                let wanted = raw[cp] as usize;
                let available = (raw.len() - cp - 1) / 6;
                p.cap_len = min(min(wanted, available), MAX_CAPS);
                for i in 0..p.cap_len {
                    let q = cp + 1 + i * 6;
                    p.caps[i] = Cap {
                        kind: raw[q],
                        rights: raw[q + 1],
                        badge: u16::from_le_bytes([raw[q + 2], raw[q + 3]]),
                        detail: u16::from_le_bytes([raw[q + 4], raw[q + 5]]),
                    };
                }
            }
        }
        procs[count] = p;
        count += 1;
    }
    count
}

fn config_request(h: u64, op: u8, data: &[u8], extra: &[u8]) -> bool {
    let mut q = [0u8; 256];
    let total = 2usize.saturating_add(data.len()).saturating_add(extra.len());
    if total > q.len() || data.len() > 255 {
        return false;
    }
    q[0] = op;
    q[1] = data.len() as u8;
    q[2..2 + data.len()].copy_from_slice(data);
    q[2 + data.len()..total].copy_from_slice(extra);
    send_bytes(h, &q[..total]).is_ok()
}

fn wait_file_reply(h: u64, buf: &mut [u8; 256]) -> Option<usize> {
    let mut tries = 0u32;
    while tries < 2_000_000 {
        match recv(h, buf) {
            Ok(r) => return Some(min(r.len, buf.len())),
            Err(-11) => {
                let _ = yield_now();
                tries += 1;
            }
            Err(_) => return None,
        }
    }
    None
}

fn read_config(h3: u64, h4: u64) -> Option<u8> {
    let path = b"desktop.conf";
    let mut extra = [0u8; 10];
    extra[8..10].copy_from_slice(&(128u16).to_le_bytes());
    if !config_request(h3, b'Q', path, &extra) {
        return None;
    }
    let mut r = [0u8; 256];
    let n = wait_file_reply(h4, &mut r)?;
    if n >= 2 && r[0] == b'O' {
        let s = &r[1..n];
        let key = b"wallpaper=";
        for i in 0..s.len() {
            if i + key.len() + 1 <= s.len() && &s[i..i + key.len()] == key {
                let v = s[i + key.len()];
                if v >= b'0' && v <= b'2' {
                    return Some(v - b'0');
                }
            }
        }
        return Some(0);
    }
    // No settings file yet (first run): the disk is unlocked, use the default.
    if n >= 2 && r[0] == b'E' && &r[1..n] != b"locked" {
        return Some(0);
    }
    None
}

fn save_config(h3: u64, h4: u64, bg: u8) -> bool {
    let mut contents = [0u8; 12];
    contents[..10].copy_from_slice(b"wallpaper=");
    contents[10] = b'0' + bg;
    contents[11] = b'\n';
    let path = b"desktop.conf";
    let mut extra = [0u8; 11];
    extra[0] = 3;
    extra[1..9].fill(0);
    extra[9..11].copy_from_slice(&(12u16).to_le_bytes());
    let mut req = [0u8; 64]; // P + len + "desktop.conf" + flags + offset + 12 bytes = 35
    let mut n = 0;
    req[n] = b'P'; n += 1;
    req[n] = path.len() as u8; n += 1;
    req[n..n + path.len()].copy_from_slice(path); n += path.len();
    req[n] = 3; n += 1;
    req[n..n + 8].fill(0); n += 8;
    req[n..n + contents.len()].copy_from_slice(&contents); n += contents.len();
    if send_bytes(h3, &req[..n]).is_err() {
        return false;
    }
    let mut r = [0u8; 256];
    wait_file_reply(h4, &mut r).map_or(false, |n| n >= 1 && r[0] == b'O')
}

fn comp_bg(h0: u64, bg: u8) {
    let _ = send_bytes(h0, &[b'W', bg]);
}

fn sidebar(panel: usize) {
    rect(0, 40, 200, 500, SIDE);
    let names: [&[u8]; PANEL_COUNT] = [
        b"Appearance", b"Displays", b"Keyboard", b"Privacy & Security", b"About",
    ];
    for i in 0..PANEL_COUNT {
        let y = 56 + i as i32 * 48;
        if i == panel {
            rect(8, y - 8, 184, 36, ACCENT);
        }
        text(24, y, names[i], i == panel, TEXT);
    }
}

fn header(title: &[u8]) {
    rect(0, 0, W as i32, 40, SIDE);
    let x = 200 + ((W - 200) as i32 - title.len() as i32 * 9) / 2;
    text(x, 12, title, true, TEXT);
}

fn appearance(bg: u8, locked: bool) {
    text(232, 70, b"Background", true, TEXT);
    let colors = [(0x001a237e, 0x004a148c), (0x00004d40, 0x001b5e20), (0x00263238, 0x00000000)];
    let names: [&[u8]; 3] = [b"Blue", b"Green", b"Dark"];
    for i in 0..3 {
        let x = 232 + i as i32 * 190;
        if i == bg as usize {
            border(x - 3, 94, 166, 106, ACCENT);
        }
        gradient(x, 97, 160, 100, colors[i].0, colors[i].1);
        text(x, 207, names[i], false, TEXT);
    }
    rect(232, 250, 600, 82, CARD);
    text(252, 270, b"Style: Dark (light style comes later)", false, TEXT);
    if locked {
        text(252, 296, b"Settings will be saved after the disk is unlocked", false, MUTED);
    } else {
        text(252, 296, b"Background changes are saved automatically", false, MUTED);
    }
}

fn displays(sw: u16, sh: u16) {
    text(232, 70, b"Display", true, TEXT);
    border(390, 102, 360, 190, TEXT);
    rect(405, 117, 330, 240, CARD);
    let mut a = [0u8; 32];
    let mut b = Buf::new(&mut a);
    num(&mut b, sw as u32);
    b.bytes(b" x ");
    num(&mut b, sh as u32);
    let n = b.len();
    text(500, 205, &a[..n], true, TEXT);
    rect(530, 292, 80, 8, TEXT);
    rect(502, 300, 136, 4, TEXT);
    text(248, 342, b"Resolution: ", false, MUTED);
    text(350, 342, &a[..n], false, TEXT);
    text(248, 374, b"Refresh: provided by firmware (UEFI GOP)", false, TEXT);
    text(248, 406, b"Scale: 100%", false, TEXT);
}

fn keyboard() {
    text(232, 70, b"Input Sources", true, TEXT);
    rect(232, 102, 600, 48, CARD);
    text(252, 118, b"English (US)", false, TEXT);
    rect(232, 158, 600, 48, CARD);
    text(252, 174, b"Persian - coming soon", false, MUTED);
    text(232, 244, b"Switch input source: Super+Space (when more than one source)", false, TEXT);
}

/// Human-readable description of one capability. Rights bits:
/// 1 WRITE, 2 SEND, 4 RECV, 8 GRANT, 16 IN, 32 OUT, 64 MAP, 128 CONTROL.
fn cap_text(c: Cap, out: &mut Buf<'_>) {
    let hex4 = |out: &mut Buf<'_>, v: u16| {
        out.bytes(b"0x");
        for shift in [12u32, 8, 4, 0] {
            let d = ((v >> shift) & 0xf) as u8;
            if shift != 0 && d == 0 && out.len() >= 2 && out.b[out.n - 1] == b'x' { continue; }
            out.push(if d < 10 { b'0' + d } else { b'A' + d - 10 });
        }
    };
    match c.kind {
        1 => out.bytes(b"Write to the console"),
        2 => {
            out.bytes(match (c.rights & 2 != 0, c.rights & 4 != 0) {
                (true, true) => b"Send and receive messages" as &[u8],
                (true, false) => b"Send messages",
                (false, true) => b"Receive messages",
                _ => b"Message channel",
            });
            out.bytes(b" (channel ");
            num(out, c.detail as u32);
            out.push(b')');
            if c.rights & 8 != 0 { out.bytes(b", may share permissions"); }
        }
        3 => {
            out.bytes(b"Hardware ports at ");
            hex4(out, c.detail);
            match (c.rights & 16 != 0, c.rights & 32 != 0) {
                (true, true) => out.bytes(b" (read, write)"),
                (true, false) => out.bytes(b" (read only)"),
                (false, true) => out.bytes(b" (write only)"),
                _ => {}
            }
        }
        4 => { out.bytes(b"Hardware interrupt "); num(out, c.detail as u32); }
        5 => out.bytes(b"Draw on the screen"),
        6 => { out.bytes(b"Device memory (DMA), "); num(out, c.detail as u32); out.bytes(b" pages"); }
        7 => { out.bytes(b"Memory, up to "); num(out, c.detail as u32 * 4); out.bytes(b" KB"); }
        8 => out.bytes(b"Shared memory region"),
        9 => { out.bytes(b"Supervise process "); num(out, c.detail as u32); }
        10 => out.bytes(b"See running programs (read-only)"),
        _ => out.bytes(b"Unknown permission"),
    }
    if c.badge != 0 {
        out.bytes(b"  [id ");
        num(out, c.badge as u32);
        out.push(b']');
    }
}

fn privacy(procs: &[Proc; MAX_PROCS], count: usize, selected: usize, scroll: usize) {
    text(232, 70, b"Running programs and their permissions", true, TEXT);
    rect(232, 94, 250, 354, CARD);
    rect(510, 94, 322, 354, CARD);
    let first = min(scroll, count);
    let last = min(count, first + 12);
    for i in first..last {
        let y = 106 + (i - first) as i32 * 28;
        if i == selected {
            rect(240, y - 4, 234, 25, ACCENT);
        }
        let p = procs[i];
        let mut a = [0u8; 48];
        let mut b = Buf::new(&mut a);
        if p.name_len != 0 {
            b.bytes(&p.name[..p.name_len]);
        } else {
            b.bytes(b"pid ");
            num(&mut b, p.pid);
        }
        if p.personality == 1 {
            b.bytes(b"  Linux");
        }
        if p.state == 3 {
            b.bytes(b"  stopped");
        }
        text(248, y, { let n = b.len(); &a[..n] }, false, if p.state == 3 { MUTED } else { TEXT });
    }
    if selected < count {
        let p = procs[selected];
        let mut y = 110;
        if p.cap_len == 0 {
            text(522, y, b"No permissions of its own.", false, TEXT);
            if p.personality == 1 {
                text(522, y + 24, b"Linux program supervised by linuxd:", false, MUTED);
                text(522, y + 48, b"files in /home/user and its terminal only.", false, MUTED);
            }
        }
        for i in 0..p.cap_len {
            let mut a = [0u8; 96];
            let mut b = Buf::new(&mut a);
            cap_text(p.caps[i], &mut b);
            text(522, y, { let n = b.len(); &a[..n] }, false, TEXT);
            y += 24;
            if y > 420 {
                break;
            }
        }
    }
    text(232, 466, b"Programs only have the permissions listed here.", false, MUTED);
    text(232, 490, b"Nothing else is allowed.", false, MUTED);
    rect(700, 462, 132, 32, ACCENT);
    text(718, 470, b"Refresh", true, TEXT);
}

fn about(sw: u16, sh: u16, count: usize) {
    text(232, 70, b"SecureOS 0.14", true, TEXT);
    let rows: [&[u8]; 6] = [
        b"Kernel: capability-based microkernel (Rust)",
        b"Secure boot: Ed25519-signed programs",
        b"Storage: encrypted (XChaCha20-Poly1305), per-block tamper detection",
        b"Linux programs: supervised by linuxd",
        b"Screen: ",
        b"Programs running: ",
    ];
    for (i, row) in rows.iter().enumerate() {
        let y = 112 + i as i32 * 42;
        rect(232, y - 8, 600, 32, CARD);
        text(250, y, row, false, TEXT);
        if i == 4 {
            label_num(330, y, b"", sw as u32, b" x ", TEXT);
            label_num(365, y, b"", sh as u32, b"", TEXT);
        } else if i == 5 {
            label_num(390, y, b"", count as u32, b"", TEXT);
        }
    }
}

fn redraw(bg: u8, locked: bool, panel: usize, sw: u16, sh: u16,
           procs: &[Proc; MAX_PROCS], count: usize, selected: usize, scroll: usize) {
    rect(0, 0, W as i32, H as i32, BG);
    header(match panel {
        0 => b"Appearance",
        1 => b"Displays",
        2 => b"Keyboard",
        3 => b"Privacy & Security",
        _ => b"About",
    });
    sidebar(panel);
    match panel {
        0 => appearance(bg, locked),
        1 => displays(sw, sh),
        2 => keyboard(),
        3 => privacy(procs, count, selected, scroll),
        _ => about(sw, sh, count),
    }
}

fn main() {
    let h0 = 0u64;
    let h1 = 1u64;
    let h3 = 3u64;
    let h4 = 4u64;

    let shm = match shm_create(2, PAGES as u64) {
        Ok(v) => v,
        Err(_) => return,
    };
    if shm_map(shm, FB as u64).is_err() {
        return;
    }

    let mut bg = 0u8;
    let mut locked = true;
    if let Some(v) = read_config(h3, h4) {
        bg = v;
        locked = false;
        comp_bg(h0, bg);
    }

    let mut procs = [Proc::EMPTY; MAX_PROCS];
    let mut count = load_processes(&mut procs);
    let mut selected = 0usize;
    let mut scroll = 0usize;
    let mut panel = 0usize;
    let mut sw = 1280u16;
    let mut sh = 720u16;

    redraw(bg, locked, panel, sw, sh, &procs, count, selected, scroll);

    let mut create = [0u8; 16];
    create[0] = b'C';
    create[1..3].copy_from_slice(&(W as u16).to_le_bytes());
    create[3..5].copy_from_slice(&(H as u16).to_le_bytes());
    create[5] = 8;
    create[6..14].copy_from_slice(b"Settings");
    let _ = send_with_grant(h0, &create[..14], shm);
    loop {
        match recv(h1, &mut [0u8; 64]) {
            Ok(_) => break,
            Err(-11) => { let _ = yield_now(); }
            Err(_) => return,
        }
    }
    let _ = send_bytes(h0, &[b'D']);

    let mut buf = [0u8; 256];
    let mut unlock_tick = 0u32;
    loop {
        if locked {
            unlock_tick = unlock_tick.wrapping_add(1);
            if unlock_tick % 2000 == 0 {
                if let Some(v) = read_config(h3, h4) {
                    bg = v;
                    locked = false;
                    comp_bg(h0, bg);
                    redraw(bg, locked, panel, sw, sh, &procs, count, selected, scroll);
                    let _ = send_bytes(h0, &[b'D']);
                }
            }
        }

        match recv(h1, &mut buf) {
            Ok(r) => {
                let n = min(r.len, buf.len());
                if n == 0 {
                    continue;
                }
                match buf[0] {
                    b'X' => {} // window hidden: keep running and keep state
                    b'O' => {}
                    b'R' if n >= 5 => {
                        if let (Some(w), Some(h)) = (read_u16(&buf, 1), read_u16(&buf, 3)) {
                            sw = w;
                            sh = h;
                        }
                    }
                    b'w' if n >= 2 => {
                        if buf[1] <= 2 {
                            bg = buf[1];
                            comp_bg(h0, bg);
                            locked = !save_config(h3, h4, bg);
                        }
                    }
                    b'F' if n >= 2 => {}
                    b'T' if n >= 2 => {
                        if buf[1] == 10 {
                            if panel == 0 {
                                bg = min(2, bg.saturating_add(1));
                                comp_bg(h0, bg);
                                locked = !save_config(h3, h4, bg);
                            }
                        } else if buf[1] == 8 && panel == 3 && selected > 0 {
                            selected -= 1;
                        }
                    }
                    b'k' if n >= 2 => match buf[1] {
                        3 if panel > 0 => panel -= 1,
                        4 if panel + 1 < PANEL_COUNT => panel += 1,
                        1 if panel == 3 && selected > 0 => selected -= 1,
                        2 if panel == 3 && selected + 1 < count => selected += 1,
                        9 if panel == 3 => {
                            count = load_processes(&mut procs);
                            selected = min(selected, count.saturating_sub(1));
                        }
                        14 => panel = 0,
                        _ => {}
                    },
                    b'P' if n >= 6 => { // [P, x u16, y u16, buttons]
                        let x = read_u16(&buf, 1).unwrap_or(0) as i32;
                        let y = read_u16(&buf, 3).unwrap_or(0) as i32;
                        if x < 200 && y >= 48 && y < 300 {
                            panel = min(4, ((y - 48) / 48) as usize);
                        } else if panel == 0 && y >= 94 && y < 205 {
                            let v = if x >= 232 && x < 398 { 0 } else if x < 588 { 1 } else if x < 778 { 2 } else { 3 };
                            if v < 3 {
                                bg = v as u8;
                                comp_bg(h0, bg);
                                locked = !save_config(h3, h4, bg);
                            }
                        } else if panel == 3 && x >= 232 && x < 482 && y >= 94 && y < 448 {
                            let i = (y.saturating_sub(106) / 28) as usize + scroll;
                            if i < count {
                                selected = i;
                            }
                        } else if panel == 3 && x >= 700 && y >= 462 {
                            count = load_processes(&mut procs);
                            selected = min(selected, count.saturating_sub(1));
                        }
                    }
                    _ => {}
                }
                redraw(bg, locked, panel, sw, sh, &procs, count, selected, scroll);
                let _ = send_bytes(h0, &[b'D']);
            }
            Err(-11) => {
                let _ = yield_now();
            }
            Err(_) => return,
        }
    }
}

user::entry!(main);
