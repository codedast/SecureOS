#![no_std]
#![no_main]

use core::{fmt, fmt::Write, str};
use noto_sans_mono_bitmap::{get_raster, get_raster_width, FontWeight, RasterHeight};

const W: usize = 720;
const H: usize = 520;
const PIXELS: usize = W * H;
const FB_ADDR: usize = 0x4000_1C00_0000;
const PAGES: usize = (PIXELS * 4 + 4095) / 4096;

const COMPOSITOR: u64 = 0;
const EVENTS: u64 = 1;
const MEMORY: u64 = 2;
const NET: u64 = 3;
const NET_REPLY: u64 = 4;
/// h5: tool requests go to the broker (the compositor no longer accepts them).
const BROKER: u64 = 5;

const BG: u32 = 0x242424;
const HEADER: u32 = 0x2d2d2d;
const TEXT: u32 = 0xf2f2f2;
const MUTED: u32 = 0xb5b5bb;
const BLUE: u32 = 0x3584e4;
const ERROR: u32 = 0xff7b72;
const INPUT_BG: u32 = 0x303036;
const CHAT_TOP: i32 = 44;
const CHAT_BOTTOM: i32 = 428;
const INPUT_TOP: i32 = 454;
const INPUT_BOTTOM: i32 = 490;
const LINE: i32 = 19;
const PAD: i32 = 10;
const MAX_BUBBLE: i32 = W as i32 * 7 / 10;
const MARGIN: i32 = 16;

const NO_MODEL: &[u8] = b"No model installed. On the host run: ollama pull llama3.2";
const SYSTEM: &[u8] = b"You are the SecureOS assistant. Answer briefly in plain text. You can do exactly two things by writing one line on its own: ACTION open_app <Terminal|Files|Text Editor|Settings|Linux Terminal> or ACTION set_background <0|1|2> (0 Blue, 1 Green, 2 Dark). The user must approve the background change. Never claim you did something unless asked to and you wrote the ACTION line.";
const PRIVACY: &[u8] =
    b"Sent to: Ollama on this computer (10.0.2.2:11434) - your messages in this chat";

struct Frame {
    top: i32,
    bottom: i32,
}

impl Frame {
    fn pixel(&self, x: i32, y: i32, color: u32) {
        if x < 0 || x >= W as i32 || y < 0 || y >= H as i32
            || y < self.top || y >= self.bottom
        {
            return;
        }
        let index = y as usize * W + x as usize;
        // SAFETY: The coordinate checks bound index to PIXELS. main verifies
        // that the pixel buffer is mapped at FB_ADDR before constructing Frame.
        unsafe {
            (FB_ADDR as *mut u32).add(index).write_volatile(color);
        }
    }

    fn rect(&self, x: i32, y: i32, w: i32, h: i32, radius: i32, color: u32) {
        let left = x.max(0);
        let right = (x + w).min(W as i32);
        let top = y.max(self.top).max(0);
        let bottom = (y + h).min(self.bottom).min(H as i32);
        let radius = radius.min(w / 2).min(h / 2);

        for py in top..bottom {
            for px in left..right {
                let dx = (x + radius - px).max(px - (x + w - 1 - radius)).max(0);
                let dy = (y + radius - py).max(py - (y + h - 1 - radius)).max(0);
                if dx * dx + dy * dy <= radius * radius {
                    self.pixel(px, py, color);
                }
            }
        }
    }

    fn text(
        &self,
        bytes: &[u8],
        x: i32,
        y: i32,
        right: i32,
        weight: FontWeight,
        fg: u32,
        bg: u32,
    ) {
        let cell = get_raster_width(weight, RasterHeight::Size16) as i32;
        let text = str::from_utf8(bytes).unwrap_or("?");
        let mut left = x;
        for ch in text.chars() {
            if left + cell > right {
                break;
            }
            if let Some(glyph) = get_raster(ch, weight, RasterHeight::Size16)
                .or_else(|| get_raster('?', weight, RasterHeight::Size16))
            {
                for (row, pixels) in glyph.raster().iter().enumerate() {
                    for (col, &alpha) in pixels.iter().take(cell as usize).enumerate() {
                        if alpha != 0 {
                            self.pixel(left + col as i32, y + row as i32, blend(fg, bg, alpha));
                        }
                    }
                }
            }
            left += cell;
        }
    }

    fn regular(&self, bytes: &[u8], x: i32, y: i32, right: i32, fg: u32, bg: u32) {
        self.text(bytes, x, y, right, FontWeight::Regular, fg, bg);
    }
}

fn blend(fg: u32, bg: u32, alpha: u8) -> u32 {
    let alpha = u32::from(alpha);
    let mut color = 0;
    for shift in [0, 8, 16] {
        let f = (fg >> shift) & 255;
        let b = (bg >> shift) & 255;
        color |= ((f * alpha + b * (255 - alpha) + 127) / 255) << shift;
    }
    color
}

struct Buffer<'a> {
    bytes: &'a mut [u8],
    len: usize,
}

impl<'a> Buffer<'a> {
    fn new(bytes: &'a mut [u8]) -> Self {
        Self { bytes, len: 0 }
    }

    fn push(&mut self, bytes: &[u8]) -> Result<(), ()> {
        let end = self.len.checked_add(bytes.len()).ok_or(())?;
        self.bytes.get_mut(self.len..end).ok_or(())?.copy_from_slice(bytes);
        self.len = end;
        Ok(())
    }

    fn json_string(&mut self, text: &[u8]) -> Result<(), ()> {
        const HEX: &[u8; 16] = b"0123456789ABCDEF";
        self.push(b"\"")?;
        for &byte in text {
            match byte {
                b'"' => self.push(b"\\\"")?,
                b'\\' => self.push(b"\\\\")?,
                b'\n' => self.push(b"\\n")?,
                b'\r' => self.push(b"\\r")?,
                b'\t' => self.push(b"\\t")?,
                0..=31 | 127 => self.push(&[
                    b'\\', b'u', b'0', b'0', HEX[(byte >> 4) as usize],
                    HEX[(byte & 15) as usize],
                ])?,
                _ => self.push(&[byte])?,
            }
        }
        self.push(b"\"")
    }
}

impl fmt::Write for Buffer<'_> {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        self.push(text.as_bytes()).map_err(|_| fmt::Error)
    }
}

fn whitespace(bytes: &[u8]) -> &[u8] {
    let count = bytes.iter().take_while(|&&b| matches!(b, b' ' | b'\t' | b'\r' | b'\n')).count();
    &bytes[count..]
}

// Return the string contents and the bytes following its closing quote.
fn quoted(bytes: &[u8]) -> Option<(&[u8], &[u8])> {
    let bytes = bytes.strip_prefix(b"\"")?;
    let mut escaped = false;
    for (i, &byte) in bytes.iter().enumerate() {
        if byte < 32 {
            return None;
        }
        if escaped {
            escaped = false;
        } else if byte == b'\\' {
            escaped = true;
        } else if byte == b'"' {
            return Some((&bytes[..i], &bytes[i + 1..]));
        }
    }
    None
}

fn skip_value(bytes: &[u8]) -> Option<&[u8]> {
    let mut rest = whitespace(bytes);
    let mut closers = [0; 32];
    let mut depth = 0;
    loop {
        match *rest.first()? {
            b'"' => rest = quoted(rest)?.1,
            b'{' | b'[' => {
                *closers.get_mut(depth)? = if rest[0] == b'{' { b'}' } else { b']' };
                depth += 1;
                rest = &rest[1..];
            }
            b'}' | b']' => {
                depth = depth.checked_sub(1)?;
                if rest[0] != closers[depth] {
                    return None;
                }
                rest = &rest[1..];
            }
            _ if depth != 0 => rest = &rest[1..],
            _ => {
                let end = rest.iter().position(|&b| {
                    matches!(b, b',' | b'}' | b']' | b' ' | b'\t' | b'\r' | b'\n')
                }).unwrap_or(rest.len());
                return (end != 0).then_some(&rest[end..]);
            }
        }
        if depth == 0 {
            return Some(rest);
        }
    }
}

fn field<'a>(object: &'a [u8], key: &[u8]) -> Option<&'a [u8]> {
    let mut rest = whitespace(object).strip_prefix(b"{")?;
    loop {
        let (name, after) = quoted(whitespace(rest))?;
        let value = whitespace(whitespace(after).strip_prefix(b":")?);
        if name == key {
            return Some(value);
        }
        rest = whitespace(skip_value(value)?).strip_prefix(b",")?;
    }
}

fn first_model(body: &[u8]) -> Option<&[u8]> {
    let mut rest = body;
    while let Some(quote) = rest.iter().position(|&b| b == b'"') {
        let (token, after) = quoted(&rest[quote..])?;
        if token == b"name" {
            if let Some(value) = whitespace(after).strip_prefix(b":") {
                return Some(quoted(whitespace(value))?.0);
            }
        }
        rest = after;
    }
    None
}

fn hex_quad(chars: &mut str::Chars<'_>) -> Option<u32> {
    let mut value = 0;
    for _ in 0..4 {
        value = value * 16 + chars.next()?.to_digit(16)?;
    }
    Some(value)
}

fn decode_string(raw: &[u8], output: &mut [u8], ascii: bool) -> Option<(usize, bool)> {
    let mut chars = str::from_utf8(raw).ok()?.chars();
    let mut out = Buffer::new(output);
    let mut truncated = false;
    while let Some(mut ch) = chars.next() {
        if ch == '\\' {
            ch = match chars.next()? {
                '"' => '"',
                '\\' => '\\',
                '/' => '/',
                'n' => '\n',
                't' => '\t',
                'r' => '\r',
                'b' => '\x08',
                'f' => '\x0c',
                'u' => {
                    let high = hex_quad(&mut chars)?;
                    if ascii && high > 127 {
                        '?'
                    } else if (0xd800..=0xdbff).contains(&high) {
                        if chars.next()? != '\\' || chars.next()? != 'u' {
                            return None;
                        }
                        let low = hex_quad(&mut chars)?;
                        if !(0xdc00..=0xdfff).contains(&low) {
                            return None;
                        }
                        char::from_u32(0x10000 + ((high - 0xd800) << 10) + low - 0xdc00)?
                    } else {
                        char::from_u32(high)?
                    }
                }
                _ => return None,
            };
        }
        if ascii && ch != '\n' && !matches!(ch, ' '..='~') {
            ch = '?';
        }
        let mut encoded = [0; 4];
        if !truncated && out.push(ch.encode_utf8(&mut encoded).as_bytes()).is_err() {
            truncated = true;
        }
    }
    Some((out.len, truncated))
}

const NET_ERROR: &[u8] = b"Ollama connection error";
const NET_TIMEOUT: &[u8] = b"Ollama did not answer";

struct Network {
    unusable: bool,
}

impl Network {
    fn exchange(&mut self, request: &[u8], reply: &mut [u8; 591]) -> Result<usize, &'static [u8]> {
        if self.unusable {
            return Err(NET_ERROR);
        }
        user::send_bytes(NET, request).map_err(|_| NET_ERROR)?;
        let mut event = [0; 16];
        for _ in 0..5_000_000 {
            // Bound each batch so incoming UI events cannot starve the reply.
            for _ in 0..8 {
                if user::recv(EVENTS, &mut event).is_err() {
                    break;
                }
            }
            match user::recv(NET_REPLY, reply) {
                Ok(message) if message.len as usize <= reply.len() => {
                    return Ok(message.len as usize);
                }
                Err(-11) => {
                    let _ = user::yield_now();
                }
                _ => {
                    self.unusable = true;
                    return Err(NET_ERROR);
                }
            }
        }
        // Without request IDs, a late reply cannot be matched to a new request.
        self.unusable = true;
        Err(NET_TIMEOUT)
    }

    fn send_all(&mut self, id: u8, mut bytes: &[u8], reply: &mut [u8; 591])
        -> Result<(), &'static [u8]>
    {
        let mut request = [0; 482];
        request[..2].copy_from_slice(&[b'S', id]);
        while !bytes.is_empty() {
            let chunk = bytes.len().min(480);
            request[2..2 + chunk].copy_from_slice(&bytes[..chunk]);
            let n = self.exchange(&request[..2 + chunk], reply)?;
            let [b'O', lo, hi] = &reply[..n] else {
                return Err(NET_ERROR);
            };
            let written = u16::from_le_bytes([*lo, *hi]) as usize;
            if written == 0 || written > chunk {
                return Err(NET_ERROR);
            }
            bytes = &bytes[written..];
        }
        Ok(())
    }

    fn http(&mut self, headers: &[u8], body: &[u8], response: &mut [u8; 16384])
        -> Result<usize, &'static [u8]>
    {
        let [hi, lo] = 11434u16.to_be_bytes();
        let mut reply = [0; 591];
        let n = self.exchange(&[b'C', 10, 0, 2, 2, hi, lo], &mut reply)?;
        let [b'O', id] = &reply[..n] else {
            return Err(NET_ERROR);
        };
        let id = *id;
        let result = self.transfer(id, headers, body, response, &mut reply);
        if self.unusable {
            let _ = user::send_bytes(NET, &[b'X', id]);
            return result;
        }
        let closed = self.exchange(&[b'X', id], &mut reply).and_then(|n| {
            if &reply[..n] == b"O" { Ok(()) } else { Err(NET_ERROR) }
        });
        match result {
            Err(error) => Err(error),
            Ok(len) => closed.map(|()| len),
        }
    }

    fn transfer(
        &mut self,
        id: u8,
        headers: &[u8],
        body: &[u8],
        response: &mut [u8; 16384],
        reply: &mut [u8; 591],
    ) -> Result<usize, &'static [u8]> {
        self.send_all(id, headers, reply)?;
        self.send_all(id, body, reply)?;
        let mut used = 0;
        loop {
            let n = self.exchange(&[b'R', id], reply)?;
            match &reply[..n] {
                [b'F'] => return Ok(used),
                [b'O', data @ ..] => {
                    let take = data.len().min(response.len() - used);
                    response[used..used + take].copy_from_slice(&data[..take]);
                    used += take;
                }
                _ => return Err(NET_ERROR),
            }
        }
    }
}

struct Status {
    bytes: [u8; 160],
    len: usize,
    error: bool,
}

impl Status {
    const EMPTY: Self = Self { bytes: [0; 160], len: 0, error: false };

    fn set(&mut self, text: &[u8], error: bool) {
        self.len = 0;
        self.error = error;
        self.append(text);
    }

    fn append(&mut self, text: &[u8]) {
        for (dst, &src) in self.bytes[self.len..].iter_mut().zip(text) {
            *dst = if (32..=126).contains(&src) { src } else { b'?' };
            self.len += 1;
        }
    }
}

fn http_body<'a>(response: &'a [u8], status: &mut Status) -> Option<&'a [u8]> {
    let line_end = response.windows(2).position(|pair| pair == b"\r\n");
    let line = &response[..line_end.unwrap_or(response.len())];
    if line_end.is_none() || !line.starts_with(b"HTTP/1.")
        || !line.windows(5).any(|part| part == b" 200 ")
    {
        status.set(b"Ollama error: ", true);
        status.append(line);
        return None;
    }
    match response.windows(4).position(|part| part == b"\r\n\r\n") {
        Some(end) => Some(&response[end + 4..]),
        None => {
            status.set(b"Ollama error: incomplete HTTP headers", true);
            None
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Role {
    User,
    Assistant,
    Note,
}

#[derive(Clone, Copy)]
struct Entry<const N: usize> {
    role: Role,
    len: usize,
    bytes: [u8; N],
}

impl<const N: usize> Entry<N> {
    const EMPTY: Self = Self { role: Role::Note, len: 0, bytes: [0; N] };

    fn set(&mut self, role: Role, bytes: &[u8]) {
        self.role = role;
        self.len = bytes.len().min(N);
        self.bytes[..self.len].copy_from_slice(&bytes[..self.len]);
    }

    fn text(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}

struct Ring<const COUNT: usize, const SIZE: usize> {
    entries: [Entry<SIZE>; COUNT],
    start: usize,
    len: usize,
}

impl<const COUNT: usize, const SIZE: usize> Ring<COUNT, SIZE> {
    const EMPTY: Self = Self { entries: [Entry::EMPTY; COUNT], start: 0, len: 0 };

    fn push(&mut self, role: Role, text: &[u8]) {
        if self.len == COUNT {
            self.drop_oldest();
        }
        let index = (self.start + self.len) % COUNT;
        self.entries[index].set(role, text);
        self.len += 1;
    }

    fn drop_oldest(&mut self) {
        if self.len != 0 {
            self.start = (self.start + 1) % COUNT;
            self.len -= 1;
        }
    }

    fn iter(&self) -> impl DoubleEndedIterator<Item = &Entry<SIZE>> {
        (0..self.len).map(|index| &self.entries[(self.start + index) % COUNT])
    }
}

fn message(buffer: &mut Buffer<'_>, role: &[u8], text: &[u8]) -> Result<(), ()> {
    buffer.push(b"{\"role\":")?;
    buffer.json_string(role)?;
    buffer.push(b",\"content\":")?;
    buffer.json_string(text)?;
    buffer.push(b"}")
}

fn chat_body(output: &mut [u8; 6144], model: &[u8], history: &Ring<8, 400>)
    -> Result<usize, ()>
{
    let mut buffer = Buffer::new(output);
    buffer.push(b"{\"model\":")?;
    buffer.json_string(model)?;
    buffer.push(b",\"stream\":false,\"options\":{\"num_predict\":200},\"messages\":[")?;
    message(&mut buffer, b"system", SYSTEM)?;
    for entry in history.iter() {
        let role: &[u8] = if entry.role == Role::User { b"user" } else { b"assistant" };
        buffer.push(b",")?;
        message(&mut buffer, role, entry.text())?;
    }
    buffer.push(b"]}")?;
    Ok(buffer.len)
}

struct Action {
    tool: u8,
    arg: u8,
    notice: &'static [u8],
}

fn action(mut line: &[u8]) -> Option<Action> {
    while let Some(rest) = line.strip_prefix(b" ") {
        line = rest;
    }
    while let Some(rest) = line.strip_suffix(b" ") {
        line = rest;
    }
    if let Some(name) = line.strip_prefix(b"ACTION open_app ") {
        let (arg, notice): (u8, &[u8]) = match name {
            b"Terminal" => (0, b"[Requested: open Terminal]"),
            b"Text Editor" => (3, b"[Requested: open Text Editor]"),
            b"Linux Terminal" => (4, b"[Requested: open Linux Terminal]"),
            b"Files" => (5, b"[Requested: open Files]"),
            b"Settings" => (6, b"[Requested: open Settings]"),
            _ => return None,
        };
        return Some(Action { tool: b'o', arg, notice });
    }
    let (arg, notice): (u8, &[u8]) = match line {
        b"ACTION set_background 0" => (0, b"[Requested: change background to Blue - waiting for your approval]"),
        b"ACTION set_background 1" => (1, b"[Requested: change background to Green - waiting for your approval]"),
        b"ACTION set_background 2" => (2, b"[Requested: change background to Dark - waiting for your approval]"),
        _ => return None,
    };
    Some(Action { tool: b'w', arg, notice })
}

fn display_reply(chat: &mut Ring<24, 1500>, text: &[u8], truncated: bool) {
    let mut display = [0; 1500];
    let mut out = Buffer::new(&mut display);
    let mut requested = false;
    let mut end = 0;

    for part in text.split_inclusive(|&byte| byte == b'\n') {
        end += part.len();
        let complete = end < text.len() || !truncated || part.ends_with(b"\n");
        let line = part.strip_suffix(b"\n").unwrap_or(part);
        if let Some(request) = complete.then(|| action(line)).flatten() {
            if !requested {
                requested = true;
                if out.len != 0 {
                    chat.push(Role::Assistant, &out.bytes[..out.len]);
                    out.len = 0;
                }
                let notice = if user::send_bytes(BROKER, &[b'A', request.tool, request.arg]).is_ok() {
                    request.notice
                } else {
                    b"[Tool request failed]"
                };
                chat.push(Role::Note, notice);
            }
        } else {
            // The total number of copied bytes cannot exceed the decoded reply.
            let _ = out.push(part);
        }
    }
    if out.len != 0 {
        chat.push(Role::Assistant, &out.bytes[..out.len]);
    }
}

#[derive(Clone)]
struct Lines<'a> {
    rest: Option<&'a [u8]>,
    columns: usize,
}

impl<'a> Lines<'a> {
    fn new(text: &'a [u8], columns: usize) -> Self {
        Self { rest: Some(text), columns: columns.max(1) }
    }
}

impl<'a> Iterator for Lines<'a> {
    type Item = &'a [u8];

    fn next(&mut self) -> Option<Self::Item> {
        let rest = self.rest.take()?;
        let limit = rest.len().min(self.columns.saturating_add(1));
        if let Some(end) = rest[..limit].iter().position(|&b| b == b'\n') {
            if end + 1 < rest.len() {
                self.rest = Some(&rest[end + 1..]);
            }
            return Some(&rest[..end]);
        }
        if rest.len() <= self.columns {
            return Some(rest);
        }

        let break_at = rest[..limit].iter().rposition(|&b| b == b' ' && b != b'\n');
        let end = break_at.filter(|&at| at != 0).unwrap_or(self.columns);
        let mut tail = &rest[end..];
        if break_at == Some(end) {
            let spaces = tail.iter().take_while(|&&b| b == b' ').count();
            tail = &tail[spaces..];
        }
        if !tail.is_empty() {
            self.rest = Some(tail);
        }
        Some(&rest[..end])
    }
}

struct App {
    chat: Ring<24, 1500>,
    history: Ring<8, 400>,
    input: [u8; 300],
    input_len: usize,
    model: [u8; 63],
    model_len: usize,
    status: Status,
    window_focus: bool,
    input_focus: bool,
    network: Network,
    request: [u8; 6144],
    response: [u8; 16384],
}

impl App {
    const NEW: Self = Self {
        chat: Ring::EMPTY,
        history: Ring::EMPTY,
        input: [0; 300],
        input_len: 0,
        model: [0; 63],
        model_len: 0,
        status: Status::EMPTY,
        window_focus: true,
        input_focus: true,
        network: Network { unusable: false },
        request: [0; 6144],
        response: [0; 16384],
    };

    fn redraw(&self) {
        self.draw();
        let _ = user::send_bytes(COMPOSITOR, b"D");
    }

    fn draw(&self) {
        let frame = Frame { top: 0, bottom: H as i32 };
        let cell = get_raster_width(FontWeight::Regular, RasterHeight::Size16) as i32;
        frame.rect(0, 0, W as i32, H as i32, 0, BG);
        frame.rect(0, 0, W as i32, 36, 0, HEADER);
        frame.text(b"Assistant", MARGIN, 10, 180, FontWeight::Bold, TEXT, HEADER);

        let name = if self.model_len == 0 { b"-" } else { &self.model[..self.model_len] };
        let mut label = [0; 70];
        label[..7].copy_from_slice(b"Model: ");
        let mut end = 7;
        for ch in str::from_utf8(name).unwrap_or("?").chars() {
            if (end as i32 + 1) * cell > W as i32 - MARGIN - 180 {
                break;
            }
            if let Some(byte) = label.get_mut(end) {
                *byte = if matches!(ch, ' '..='~') { ch as u8 } else { b'?' };
                end += 1;
            }
        }
        let right = W as i32 - MARGIN;
        frame.regular(&label[..end], right - end as i32 * cell, 10, right, MUTED, HEADER);

        let viewport = Frame { top: CHAT_TOP, bottom: CHAT_BOTTOM };
        let columns = ((MAX_BUBBLE - 2 * PAD) / cell) as usize;
        let mut bottom = CHAT_BOTTOM;
        for entry in self.chat.iter().rev() {
            if bottom <= CHAT_TOP {
                break;
            }

            let lines = Lines::new(entry.text(), columns);
            let mut count = 0;
            let mut longest = 0;
            for line in lines.clone() {
                count += 1;
                longest = longest.max(line.len());
            }
            let height = count * LINE + 2 * PAD;
            let top = bottom - height;
            let width = longest as i32 * cell + 2 * PAD;
            let (left, fill, ink) = match entry.role {
                Role::User => (right - width, BLUE, 0xffffff),
                Role::Assistant => (MARGIN, 0x3a3a40, TEXT),
                Role::Note => (MARGIN, BG, MUTED),
            };
            if entry.role != Role::Note {
                viewport.rect(left, top, width, height, 9, fill);
            }
            let mut y = top + PAD;
            for line in lines {
                if y + 16 > CHAT_TOP && y < CHAT_BOTTOM {
                    viewport.regular(line, left + PAD, y, left + width - PAD, ink, fill);
                }
                y += LINE;
            }
            bottom = top - 6;
        }

        let status_color = if self.status.error { ERROR } else { MUTED };
        frame.regular(&self.status.bytes[..self.status.len], MARGIN, 433, right, status_color, BG);

        let focused = self.window_focus && self.input_focus;
        let border = if focused { BLUE } else { 0x555555 };
        let box_width = right - MARGIN;
        let box_height = INPUT_BOTTOM - INPUT_TOP;
        frame.rect(MARGIN, INPUT_TOP, box_width, box_height, 8, border);
        frame.rect(MARGIN + 1, INPUT_TOP + 1, box_width - 2, box_height - 2, 7, INPUT_BG);
        let input_x = MARGIN + PAD;
        let input_right = right - PAD;
        let visible = ((input_right - input_x - 2) / cell) as usize;
        let start = self.input_len.saturating_sub(visible);
        frame.regular(&self.input[start..self.input_len], input_x, INPUT_TOP + 10, input_right, TEXT, INPUT_BG);
        if focused {
            let cursor = input_x + (self.input_len - start) as i32 * cell;
            frame.rect(cursor, INPUT_TOP + 9, 1, 18, 0, TEXT);
        }
        frame.regular(PRIVACY, MARGIN, 497, right, MUTED, BG);
    }

    fn discover_model(&mut self) {
        let response_len = match self.network.http(
            b"GET /api/tags HTTP/1.0\r\nHost: 10.0.2.2\r\nConnection: close\r\n\r\n",
            b"",
            &mut self.response,
        ) {
            Ok(len) => len,
            Err(error) => {
                self.status.set(error, true);
                return;
            }
        };

        let Some(body) = http_body(&self.response[..response_len], &mut self.status) else {
            return;
        };
        let model = first_model(body).and_then(|raw| decode_string(raw, &mut self.model, false));
        if let Some((len, _)) = model.filter(|&(len, _)| len != 0) {
            self.model_len = len;
            self.status.set(b"", false);
        } else {
            self.status.set(NO_MODEL, true);
        }
    }

    fn submit(&mut self) {
        if !self.input[..self.input_len].iter().any(|&b| b != b' ') {
            return;
        }
        // Ollama may not have been reachable when the app started: try again.
        if self.model_len == 0 && !self.network.unusable {
            self.status.set(b"Connecting to Ollama...", false);
            self.redraw();
            self.discover_model();
            self.redraw();
        }
        if self.model_len == 0 {
            return;
        }
        if self.network.unusable {
            return;
        }

        let input = &self.input[..self.input_len];
        self.chat.push(Role::User, input);
        self.history.push(Role::User, input);
        self.input_len = 0;
        self.status.set(b"Thinking...", false);
        self.redraw();
        self.ask_ollama();
        self.redraw();
    }

    fn ask_ollama(&mut self) {
        let length = loop {
            if let Ok(len) = chat_body(&mut self.request, &self.model[..self.model_len], &self.history) {
                break len;
            }
            if self.history.len <= 1 {
                self.status.set(b"Ollama error: request too large", true);
                return;
            }
            self.history.drop_oldest();
        };

        let mut headers = [0; 192];
        let mut header = Buffer::new(&mut headers);
        if write!(
            header,
            "POST /api/chat HTTP/1.0\r\nHost: 10.0.2.2\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
            length,
        ).is_err() {
            self.status.set(b"Ollama error: request headers too large", true);
            return;
        }

        let received = self.network.http(
            &header.bytes[..header.len],
            &self.request[..length],
            &mut self.response,
        );
        let response_len = match received {
            Ok(len) => len,
            Err(error) => {
                self.status.set(error, true);
                return;
            }
        };
        let Some(body) = http_body(&self.response[..response_len], &mut self.status) else {
            return;
        };

        let mut reply = [0; 1500];
        let decoded = field(body, b"message")
            .and_then(|object| field(object, b"content"))
            .and_then(quoted)
            .and_then(|(raw, _)| decode_string(raw, &mut reply, true));
        let Some((len, truncated)) = decoded else {
            self.status.set(b"Ollama error: invalid chat response", true);
            return;
        };

        self.status.set(b"", false);
        self.history.push(Role::Assistant, &reply[..len]);
        display_reply(&mut self.chat, &reply[..len], truncated);
    }
}

static mut APP: App = App::NEW;

fn idle() -> ! {
    loop {
        let _ = user::yield_now();
    }
}

fn main() {
    let Ok(shm) = user::shm_create(MEMORY, PAGES as _) else {
        idle();
    };
    match user::shm_map(shm, FB_ADDR as _) {
        Ok(pages) if pages >= PAGES as u64 => {}
        _ => idle(),
    }

    // SAFETY: Only this entry point accesses APP. The app has one thread, and
    // no event handler or syscall accesses this static through another reference.
    let app = unsafe { &mut *core::ptr::addr_of_mut!(APP) };
    app.status.set(b"Thinking...", false);
    app.draw();

    let [wl, wh] = (W as u16).to_le_bytes();
    let [hl, hh] = (H as u16).to_le_bytes();
    let mut create = [0; 15];
    create[..6].copy_from_slice(&[b'C', wl, wh, hl, hh, 9]);
    create[6..].copy_from_slice(b"Assistant");
    if user::send_with_grant(COMPOSITOR, &create, shm).is_err() {
        idle();
    }

    let mut bytes = [0; 16];
    loop {
        match user::recv(EVENTS, &mut bytes) {
            Ok(event) => match bytes.get(..event.len as usize) {
                Some(b"O") => break,
                Some(b"X") => idle(),
                _ => {}
            },
            Err(_) => {
                let _ = user::yield_now();
            }
        }
    }

    app.redraw();
    app.discover_model();
    app.redraw();

    loop {
        let event = match user::recv(EVENTS, &mut bytes) {
            Ok(event) => event,
            Err(_) => {
                let _ = user::yield_now();
                continue;
            }
        };
        let Some(event) = bytes.get(..event.len as usize) else {
            continue;
        };

        match event {
            [b'X'] => idle(),
            [b'F', focus @ (0 | 1)] => {
                app.window_focus = *focus == 1;
                app.redraw();
            }
            [b'P', xl, xh, yl, yh, buttons] if *buttons & 1 != 0 => {
                let x = i32::from(u16::from_le_bytes([*xl, *xh]));
                let y = i32::from(u16::from_le_bytes([*yl, *yh]));
                let focused = (MARGIN..W as i32 - MARGIN).contains(&x)
                    && (INPUT_TOP..INPUT_BOTTOM).contains(&y);
                if focused != app.input_focus {
                    app.input_focus = focused;
                    app.redraw();
                }
            }
            [b'T', 10] | [b'k', 9] if app.window_focus && app.input_focus => {
                app.submit();
            }
            [b'k', 14] if app.window_focus && app.input_focus => {
                app.input_len = 0;
                app.redraw();
            }
            [b'T', 8] if app.window_focus && app.input_focus && app.input_len != 0 => {
                app.input_len -= 1;
                app.redraw();
            }
            [b'T', byte @ 32..=126] if app.window_focus && app.input_focus => {
                if let Some(slot) = app.input.get_mut(app.input_len) {
                    *slot = *byte;
                    app.input_len += 1;
                    app.redraw();
                }
            }
            [b'a', _, result] => {
                let note: &[u8] = match result {
                    1 => b"[Done]",
                    0 => b"[You denied this]",
                    2 => b"[Not allowed]",
                    _ => continue,
                };
                app.chat.push(Role::Note, note);
                app.redraw();
            }
            _ => {}
        }
    }
}

user::entry!(main);
