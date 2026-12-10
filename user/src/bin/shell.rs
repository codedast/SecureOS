#![no_std]
#![no_main]

//! SecureOS shell. Capabilities: h0 keyboard input, h1 Terminal window,
//! h2 file server (badge 1: sees the whole tree), h3 file server replies.
//! Paths: absolute ("/home/user/a.txt") or relative to the current folder;
//! "." and ".." are resolved here, so the file server only ever receives
//! clean absolute paths (it rejects "." / ".." components itself as well).

use user::{entry, print, recv_blocking, send_bytes};

const OUT: u64 = 1;
const FS: u64 = 2;
const FS_REPLY: u64 = 3;
const PATH_MAX: usize = 255;

// The compositor reads at most 256 bytes per message: send longer output in pieces.
fn display(bytes: &[u8]) { for chunk in bytes.chunks(200) { let _ = send_bytes(OUT, chunk); } }

fn display_num(mut n: u64) {
    let mut d = [0u8; 20];
    let mut i = d.len();
    loop {
        i -= 1;
        d[i] = b'0' + (n % 10) as u8;
        n /= 10;
        if n == 0 { break; }
    }
    display(&d[i..]);
}

/// A clean absolute path: "/" or "/a/b" (no trailing slash, no "." / "..").
struct Path { buf: [u8; PATH_MAX], len: usize }

impl Path {
    fn root() -> Self { let mut p = Path { buf: [0; PATH_MAX], len: 1 }; p.buf[0] = b'/'; p }
    fn home() -> Self { let mut p = Path::root(); p.push(b"home"); p.push(b"user"); p }
    fn as_bytes(&self) -> &[u8] { &self.buf[..self.len] }
    fn push(&mut self, name: &[u8]) -> bool {
        let extra = name.len() + usize::from(self.len > 1);
        if self.len + extra > PATH_MAX { return false; }
        if self.len > 1 { self.buf[self.len] = b'/'; self.len += 1; }
        self.buf[self.len..self.len + name.len()].copy_from_slice(name);
        self.len += name.len();
        true
    }
    fn pop(&mut self) {
        if self.len <= 1 { return; }
        let cut = self.buf[..self.len].iter().rposition(|&b| b == b'/').unwrap_or(0);
        self.len = cut.max(1);
    }
    /// Resolves `arg` relative to `self` ("~" = home).
    fn join(&self, arg: &[u8]) -> Option<Path> {
        let mut p = if arg.first() == Some(&b'/') { Path::root() }
            else if arg.first() == Some(&b'~') { Path::home() }
            else { Path { buf: self.buf, len: self.len } };
        let rest = if arg.first() == Some(&b'~') { &arg[1..] } else { arg };
        for part in rest.split(|&b| b == b'/') {
            match part {
                b"" | b"." => {}
                b".." => p.pop(),
                name => if !p.push(name) { return None; },
            }
        }
        Some(p)
    }
}

/// Sends [op, path_len, path, extra] and waits for the reply.
/// Returns (ok, payload length); the payload is at reply[1..].
fn call(op: u8, path: &[u8], extra: &[u8], reply: &mut [u8; 600]) -> (bool, usize) {
    let mut msg = [0u8; 600];
    let n = 2 + path.len() + extra.len();
    if path.len() > PATH_MAX || n > msg.len() { return (false, 0); }
    msg[0] = op;
    msg[1] = path.len() as u8;
    msg[2..2 + path.len()].copy_from_slice(path);
    msg[2 + path.len()..n].copy_from_slice(extra);
    if send_bytes(FS, &msg[..n]).is_err() { return (false, 0); }
    let m = recv_blocking(FS_REPLY, reply);
    let len = m.len.min(reply.len());
    (len > 0 && reply[0] == b'O', len.saturating_sub(1))
}

fn show_error(reply: &[u8; 600], n: usize) {
    display(b"error: ");
    if n == 0 { display(b"no reply"); } else { display(&reply[1..1 + n]); }
    display(b"\n");
}

struct Shell { cwd: Path }

impl Shell {
    fn http(&self, rest: &[u8]) {
        let mut args = rest
            .split(|byte| byte.is_ascii_whitespace())
            .filter(|arg| !arg.is_empty());
        let (port, path) = match (
            args.next().and_then(parse_u32),
            args.next(),
            args.next(),
        ) {
            (Some(port @ 1..=65535), Some(path), None)
                if path.starts_with(b"/")
                    && path.len() <= 200
                    && !path.iter().any(u8::is_ascii_control) =>
            {
                (port as u16, path)
            }
            _ => {
                display(b"usage: http <port> </path>\n");
                return;
            }
        };

        let mut reply = [0u8; 600];
        let mut request = [0u8; 512];
        request[..5].copy_from_slice(b"C\x0a\x00\x02\x02");
        request[5..7].copy_from_slice(&port.to_be_bytes());
        let id = match net_call(&request[..7], &mut reply) {
            Some([b'O', id]) => *id,
            Some(_) => {
                net_error(b"invalid connect reply");
                return;
            }
            None => return,
        };

        let suffix = b" HTTP/1.0\r\nHost: 10.0.2.2\r\nUser-Agent: SecureOS\r\nConnection: close\r\n\r\n";
        let path_end = 6 + path.len();
        let request_end = path_end + suffix.len();
        request[2..6].copy_from_slice(b"GET ");
        request[6..path_end].copy_from_slice(path);
        request[path_end..request_end].copy_from_slice(suffix);

        let mut received = 0u64;
        let mut shown = 0usize;
        let mut omitted = 0u64;
        'transfer: {
            let mut offset = 0;
            while offset + 2 < request_end {
                let payload_len = (request_end - offset - 2).min(480);
                // Reuse the two bytes immediately before the unsent payload.
                request[offset] = b'S';
                request[offset + 1] = id;
                let end = offset + 2 + payload_len;
                let sent = match net_call(&request[offset..end], &mut reply) {
                    Some([b'O', lo, hi]) => usize::from(u16::from_le_bytes([*lo, *hi])),
                    Some(_) => {
                        net_error(b"invalid send reply");
                        break 'transfer;
                    }
                    None => break 'transfer,
                };
                if sent == 0 || sent > payload_len {
                    net_error(b"invalid send count");
                    break 'transfer;
                }
                offset += sent;
            }

            request[..2].copy_from_slice(&[b'R', id]);
            loop {
                let data_len = match net_call(&request[..2], &mut reply) {
                    Some([b'O', data @ ..]) if data.len() <= 590 => data.len(),
                    Some([b'F']) => break,
                    Some(_) => {
                        net_error(b"invalid receive reply");
                        break 'transfer;
                    }
                    None => break 'transfer,
                };
                received = received.saturating_add(data_len as u64);

                // Compact the displayable bytes in place, behind the read cursor.
                let mut output_len = 0;
                for index in 1..1 + data_len {
                    let byte = reply[index];
                    if byte == b'\r' {
                        continue;
                    }
                    if shown == 4000 {
                        omitted = omitted.saturating_add(1);
                        continue;
                    }
                    reply[output_len] = match byte {
                        b'\n' | b'\t' | b' '..=b'~' => byte,
                        _ => b'?',
                    };
                    output_len += 1;
                    shown += 1;
                }
                if output_len != 0 {
                    display(&reply[..output_len]);
                }
            }

            if omitted != 0 {
                display(b"\n[... ");
                display_num(omitted);
                display(b" more bytes not shown]\n");
            }
        }

        request[..2].copy_from_slice(&[b'X', id]);
        match net_call(&request[..2], &mut reply) {
            Some([b'O']) => {}
            Some(_) => {
                net_error(b"invalid close reply");
                return;
            }
            None => return,
        }
        display(b"\nhttp: done, ");
        display_num(received);
        display(b" bytes received\n");
    }

    fn bigwrite(&self, rest: &[u8]) {
        const MIB: u64 = 1024 * 1024;
        const CHUNK: usize = 480;
        const HEADER: usize = 9;
        const USAGE: &[u8] = b"usage: bigwrite <path> <MB 1-32>\n";

        let Some(space) = rest.iter().position(|&byte| byte == b' ') else {
            display(USAGE);
            return;
        };
        let (arg, mb) = (&rest[..space], &rest[space + 1..]);
        let Some(mb @ 1..=32) = parse_u32(mb) else {
            display(USAGE);
            return;
        };
        if arg.is_empty() {
            display(USAGE);
            return;
        }
        let Some(path) = self.resolve(arg) else {
            display(b"error: invalid path\n");
            return;
        };
        let path = path.as_bytes();
        if path.len() > 600 - 2 - HEADER - CHUNK {
            display(b"error: path too long\n");
            return;
        }

        let total = u64::from(mb) * MIB;
        let mut reply = [0u8; 600];
        let mut extra = [0u8; HEADER + CHUNK];
        let mut offset = 0u64;

        while offset < total {
            let len = (total - offset).min(CHUNK as u64) as usize;
            extra[0] = if offset == 0 { 0b11 } else { 0 };
            extra[1..HEADER].copy_from_slice(&offset.to_le_bytes());
            // len is at most CHUNK, so both request slices fit in extra.
            let end = HEADER + len;
            for (i, byte) in extra[HEADER..end].iter_mut().enumerate() {
                *byte = pattern(offset + i as u64);
            }

            let (ok, n) = call(b'P', path, &extra[..end], &mut reply);
            if !ok {
                show_error(&reply, n.min(reply.len() - 1));
            } else if n != 2 || usize::from(u16::from_le_bytes([reply[1], reply[2]])) != len {
                display(b"error: unexpected write count\n");
            } else {
                let next = offset + len as u64;
                if next / MIB != offset / MIB {
                    display(b".");
                }
                offset = next;
                continue;
            }

            display(b"bigwrite: failed at offset ");
            display_num(offset);
            display(b"\n");
            return;
        }

        display(b"\nbigwrite: ");
        display_num(offset);
        display(b" bytes written\n");
    }

    fn bigcheck(&self, rest: &[u8]) {
        const MIB: u64 = 1024 * 1024;
        const CHUNK: u64 = 512;

        let Some(path) = self.resolve(rest) else {
            display(b"error: not a file\n");
            return;
        };
        if path.as_bytes().len() > usize::from(u8::MAX) {
            display(b"error: path too long\n");
            return;
        }
        let Some((1, size)) = self.stat(&path) else {
            display(b"error: not a file\n");
            return;
        };

        let mut reply = [0u8; 600];
        let mut extra = [0u8; 10];
        let mut offset = 0u64;

        while offset < size {
            let len = (size - offset).min(CHUNK) as u16;
            extra[..8].copy_from_slice(&offset.to_le_bytes());
            extra[8..].copy_from_slice(&len.to_le_bytes());

            let (ok, n) = call(b'Q', path.as_bytes(), &extra, &mut reply);
            if !ok {
                show_error(&reply, n.min(reply.len() - 1));
                display(b"bigcheck: read failed at offset ");
                display_num(offset);
                display(b"\n");
                return;
            }
            if n == 0 {
                display(b"bigcheck: short read at offset ");
                display_num(offset);
                display(b"\n");
                return;
            }
            if n > usize::from(len) {
                display(b"error: unexpected read count\n");
                return;
            }

            // n is at most 512 and at most the number of bytes left in the file.
            for (i, &byte) in reply[1..1 + n].iter().enumerate() {
                let position = offset + i as u64;
                if byte != pattern(position) {
                    display(b"bigcheck: MISMATCH at offset ");
                    display_num(position);
                    display(b"\n");
                    return;
                }
            }

            let next = offset + n as u64;
            if next / MIB != offset / MIB {
                display(b".");
            }
            offset = next;
        }

        display(b"\nbigcheck: ");
        display_num(offset);
        display(b" bytes verified OK\n");
    }

    fn resolve(&self, arg: &[u8]) -> Option<Path> {
        if arg.is_empty() { return Some(Path { buf: self.cwd.buf, len: self.cwd.len }); }
        let p = self.cwd.join(arg);
        if p.is_none() { display(b"error: path too long\n"); }
        p
    }

    /// Returns (kind, size) or prints the error.
    fn stat(&self, path: &Path) -> Option<(u8, u64)> {
        let mut r = [0u8; 600];
        let (ok, n) = call(b'S', path.as_bytes(), &[], &mut r);
        if !ok || n < 18 { show_error(&r, n); return None; }
        let size = u64::from_le_bytes(r[3..11].try_into().ok()?);
        Some((r[1], size))
    }

    fn ls(&self, arg: &[u8]) {
        let Some(path) = self.resolve(arg) else { return };
        let mut start = 0u32;
        loop {
            let mut r = [0u8; 600];
            let (ok, n) = call(b'G', path.as_bytes(), &start.to_le_bytes(), &mut r);
            if !ok || n < 4 { show_error(&r, n); return; }
            let next = u32::from_le_bytes([r[1], r[2], r[3], r[4]]);
            let mut i = 5;
            while i + 10 <= 1 + n {
                let kind = r[i];
                let size = u64::from_le_bytes(r[i + 1..i + 9].try_into().unwrap_or([0; 8]));
                let len = r[i + 9] as usize;
                let Some(name) = r.get(i + 10..i + 10 + len) else { break };
                display(name);
                if kind == 2 { display(b"/\n"); } else { display(b"  ("); display_num(size); display(b" bytes)\n"); }
                i += 10 + len;
            }
            if next == u32::MAX || next == start { return; }
            start = next;
        }
    }

    fn cat(&self, arg: &[u8]) {
        let Some(path) = self.resolve(arg) else { return };
        let Some((kind, size)) = self.stat(&path) else { return };
        if kind != 1 { display(b"error: is a directory\n"); return; }
        let mut off = 0u64;
        while off < size {
            let mut extra = [0u8; 10];
            extra[..8].copy_from_slice(&off.to_le_bytes());
            extra[8..].copy_from_slice(&512u16.to_le_bytes());
            let mut r = [0u8; 600];
            let (ok, n) = call(b'Q', path.as_bytes(), &extra, &mut r);
            if !ok { show_error(&r, n); return; }
            if n == 0 { break; }
            display(&r[1..1 + n]);
            off += n as u64;
        }
        display(b"\n");
    }

    /// write (flags = create|truncate) or append (flags = 0, offset = size).
    fn write(&self, rest: &[u8], append: bool) {
        let split = rest.iter().position(|&b| b == b' ').unwrap_or(rest.len());
        let (arg, text) = (&rest[..split], rest.get(split + 1..).unwrap_or(&[]));
        if arg.is_empty() { display(b"usage: write|append <file> <text>\n"); return; }
        let Some(path) = self.resolve(arg) else { return };
        let offset = if append { match self.stat(&path) { Some((_, s)) => s, None => return } } else { 0 };
        let mut extra = [0u8; 9 + 60];
        extra[0] = if append { 0 } else { 0b11 }; // bit0 create, bit1 truncate
        extra[1..9].copy_from_slice(&offset.to_le_bytes());
        extra[9..9 + text.len()].copy_from_slice(text);
        let mut r = [0u8; 600];
        let (ok, n) = call(b'P', path.as_bytes(), &extra[..9 + text.len()], &mut r);
        if !ok { show_error(&r, n); }
    }

    fn simple(&self, op: u8, arg: &[u8]) {
        if arg.is_empty() { display(b"error: missing path\n"); return; }
        let Some(path) = self.resolve(arg) else { return };
        let mut r = [0u8; 600];
        let (ok, n) = call(op, path.as_bytes(), &[], &mut r);
        if !ok { show_error(&r, n); }
    }

    fn mv(&self, rest: &[u8]) {
        let split = rest.iter().position(|&b| b == b' ').unwrap_or(rest.len());
        let (a, b) = (&rest[..split], rest.get(split + 1..).unwrap_or(&[]));
        let (Some(from), Some(to)) = (self.resolve(a), self.resolve(b)) else { return };
        if a.is_empty() || b.is_empty() { display(b"usage: mv <from> <to>\n"); return; }
        let mut extra = [0u8; 1 + PATH_MAX];
        extra[0] = to.len as u8;
        extra[1..1 + to.len].copy_from_slice(to.as_bytes());
        let mut r = [0u8; 600];
        let (ok, n) = call(b'N', from.as_bytes(), &extra[..1 + to.len], &mut r);
        if !ok { show_error(&r, n); }
    }

    fn cd(&mut self, arg: &[u8]) {
        let target = if arg.is_empty() { Some(Path::home()) } else { self.resolve(arg) };
        let Some(path) = target else { return };
        match self.stat(&path) {
            Some((2, _)) => self.cwd = path,
            Some(_) => display(b"error: not a directory\n"),
            None => {}
        }
    }

    fn prompt(&self) {
        let home = Path::home();
        let cwd = self.cwd.as_bytes();
        if cwd.starts_with(home.as_bytes()) && (cwd.len() == home.len || cwd[home.len] == b'/') {
            display(b"~"); display(&cwd[home.len..]);
        } else {
            display(cwd);
        }
        display(b"> ");
    }

    fn execute(&mut self, line: &[u8]) {
        let split = line.iter().position(|b| *b == b' ').unwrap_or(line.len());
        let command = &line[..split];
        let rest = if split < line.len() { &line[split + 1..] } else { &[] };
        match command {
            b"help" => display(b"help echo pwd cd ls cat write append mkdir rm mv stat http bigwrite bigcheck whoami clear\n"),
            b"echo" => { display(rest); display(b"\n") }
            b"pwd" => { display(self.cwd.as_bytes()); display(b"\n") }
            b"cd" => self.cd(rest),
            b"ls" => self.ls(rest),
            b"cat" => self.cat(rest),
            b"write" => self.write(rest, false),
            b"append" => self.write(rest, true),
            b"mkdir" => self.simple(b'M', rest),
            b"rm" => self.simple(b'X', rest),
            b"mv" => self.mv(rest),
            b"stat" => {
                let Some(path) = self.resolve(rest) else { return };
                if let Some((kind, size)) = self.stat(&path) {
                    display(if kind == 2 { b"directory, " } else { b"file, " });
                    display_num(size);
                    display(b" bytes\n");
                }
            }
            b"http" => self.http(rest),
            b"bigwrite" => self.bigwrite(rest),
            b"bigcheck" => self.bigcheck(rest),
            b"whoami" => display(b"user (shell, badge 1)\n"),
            b"clear" => display(&[12]),
            b"" => {}
            _ => { display(b"unknown command: "); display(command); display(b"\n") }
        }
    }
}

fn pattern(offset: u64) -> u8 {
    // Fold shifted offsets together and use bits 24 through 31 of the
    // wrapping product so the pattern varies across 256-byte blocks.
    let mixed = offset ^ (offset >> 8) ^ (offset >> 16) ^ (offset >> 24);
    (mixed.wrapping_mul(0x9e37_79b1) >> 24) as u8
}

fn parse_u32(s: &[u8]) -> Option<u32> {
    if s.is_empty() {
        return None;
    }

    let mut value = 0u32;
    for &byte in s {
        if !byte.is_ascii_digit() {
            return None;
        }
        value = value.checked_mul(10)?.checked_add(u32::from(byte - b'0'))?;
    }
    Some(value)
}

const NET: u64 = 4;
const NET_REPLY: u64 = 5;

fn net_call<'a>(request: &[u8], reply: &'a mut [u8; 600]) -> Option<&'a [u8]> {
    if send_bytes(NET, request).is_err() {
        net_error(b"network request failed");
        return None;
    }

    let len = recv_blocking(NET_REPLY, reply).len.min(reply.len());
    match &reply[..len] {
        [b'E', reason @ ..] => {
            net_error(reason);
            None
        }
        bytes => Some(bytes),
    }
}

fn net_error(reason: &[u8]) {
    display(b"http: ");
    display(reason);
    display(b"\n");
}

fn main() {
    // The disk is unlocked on the graphical login screen (compositor),
    // so the shell never sees the passphrase.
    let mut key = [0u8; 64];
    let _ = print(OUT, "SecureOS shell - type 'help'\n");
    let mut shell = Shell { cwd: Path::home() };
    shell.prompt();
    let mut line = [0u8; 60];
    let mut count = 0;
    loop {
        let message = recv_blocking(0, &mut key);
        for &byte in &key[..message.len] {
            match byte {
                8 | 127 => if count != 0 { count -= 1; display(&[8]) },
                b'\n' => { display(b"\n"); shell.execute(&line[..count]); count = 0; shell.prompt() }
                b if (0x20..=0x7e).contains(&b) && count < line.len() => { line[count] = b; count += 1; display(&[b]) }
                _ => {}
            }
        }
    }
}

entry!(main);
