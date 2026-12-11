#![no_std]
#![no_main]

use core::fmt;
use core::fmt::Write;

const H0: u64 = 0;
const H1: u64 = 1;
const H2: u64 = 2;
const H3: u64 = 3;

const ASSISTANT_BADGE: u64 = 25;
const COMPOSITOR_BADGE: u64 = 1;
const NO_MESSAGE: i64 = -11;

const MAX_MESSAGE: usize = 256;
const MAX_AUDIT: usize = 200;
const MAX_COMMAND: usize = 128;

struct FixedBuffer<const N: usize> {
    bytes: [u8; N],
    len: usize,
}

impl<const N: usize> FixedBuffer<N> {
    const fn new() -> Self {
        Self {
            bytes: [0; N],
            len: 0,
        }
    }

    fn as_slice(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}

impl<const N: usize> fmt::Write for FixedBuffer<N> {
    fn write_str(&mut self, value: &str) -> fmt::Result {
        let remaining = N.saturating_sub(self.len);
        if value.len() > remaining {
            return Err(fmt::Error);
        }

        self.bytes[self.len..self.len + value.len()].copy_from_slice(value.as_bytes());
        self.len += value.len();
        Ok(())
    }
}

fn send_audit(text: &str) {
    let mut line = FixedBuffer::<MAX_AUDIT>::new();
    if write!(&mut line, "{}", text).is_ok() {
        let _ = user::send_bytes(H2, line.as_slice());
    }
}

fn app_name(arg: u8) -> Option<&'static str> {
    match arg {
        0 => Some("Terminal"),
        3 => Some("Text Editor"),
        4 => Some("Linux Terminal"),
        5 => Some("Files"),
        6 => Some("Settings"),
        _ => None,
    }
}

fn background_name(arg: u8) -> Option<&'static str> {
    match arg {
        0 => Some("Blue"),
        1 => Some("Green"),
        2 => Some("Dark"),
        _ => None,
    }
}

fn refuse(tool: u8) {
    send_audit("[assistant-audit] request refused (not allowed or a dialog is already open)\n");

    let message = [b'a', tool, 2];
    let _ = user::send_bytes(H3, &message);
}

fn refuse_rate_limited(tool: u8) {
    let message = [b'a', tool, 2];
    let _ = user::send_bytes(H3, &message);
}

fn handle_assistant(
    message: &[u8],
    pending: &mut bool,
    request_count: &mut u8,
    rate_audited: &mut bool,
) {
    let tool = if message.len() >= 2 { message[1] } else { 0 };

    if *request_count >= 10 {
        if !*rate_audited {
            send_audit("[assistant-audit] too many requests, ignoring\n");
            *rate_audited = true;
        }
        refuse_rate_limited(tool);
        return;
    }

    *request_count = request_count.saturating_add(1);

    if message.len() != 3 || message.first().copied() != Some(b'A') {
        refuse(tool);
        return;
    }

    let arg = message[2];

    match tool {
        b'o' => {
            let Some(name) = app_name(arg) else {
                refuse(tool);
                return;
            };

            let mut audit = FixedBuffer::<MAX_AUDIT>::new();
            if write!(
                &mut audit,
                "[assistant-audit] open app {}: requested (harmless, no approval needed)\n",
                name
            )
            .is_ok()
            {
                let _ = user::send_bytes(H2, audit.as_slice());
            }

            let command = [b'o', arg];
            let _ = user::send_bytes(H1, &command);
        }
        b'w' => {
            let Some(name) = background_name(arg) else {
                refuse(tool);
                return;
            };

            if *pending {
                refuse(tool);
                return;
            }

            let mut text = FixedBuffer::<MAX_COMMAND>::new();
            if write!(
                &mut text,
                "Change the desktop background to {}.",
                name
            )
            .is_err()
            {
                refuse(tool);
                return;
            }

            if text.len > u8::MAX as usize {
                refuse(tool);
                return;
            }

            let mut command = [0u8; MAX_COMMAND + 4];
            command[0] = b'Q';
            command[1] = b'w';
            command[2] = arg;
            command[3] = text.len as u8;
            command[4..4 + text.len].copy_from_slice(text.as_slice());

            let _ = user::send_bytes(H1, &command[..4 + text.len]);
            *pending = true;

            let mut audit = FixedBuffer::<MAX_AUDIT>::new();
            if write!(
                &mut audit,
                "[assistant-audit] change background to {}: asked the user\n",
                name
            )
            .is_ok()
            {
                let _ = user::send_bytes(H2, audit.as_slice());
            }
        }
        _ => refuse(tool),
    }
}

fn handle_compositor(message: &[u8], pending: &mut bool) {
    if message.len() != 3 || message.first().copied() != Some(b'd') {
        return;
    }

    let tool = message[1];
    let result = message[2];

    if tool == b'w' {
        *pending = false;
    }

    let response = [b'a', tool, result];
    let _ = user::send_bytes(H3, &response);

    if tool == b'o' && result != 1 {
        send_audit("[assistant-audit] open app failed (app not running)\n");
    }
}

fn main() {
    let mut buffer = [0u8; MAX_MESSAGE];
    let mut pending = false;
    let mut loop_count: u32 = 0;
    let mut request_count: u8 = 0;
    let mut rate_audited = false;

    loop {
        let mut drained = 0usize;

        while drained < 16 {
            let received = match user::recv(H0, &mut buffer) {
                Ok(value) => value,
                Err(error) if error == NO_MESSAGE => break,
                Err(_) => break,
            };

            drained += 1;

            if let Some(cap) = received.cap {
                user::cap_drop(cap);
                continue;
            }

            if received.len > buffer.len() {
                if received.badge == ASSISTANT_BADGE {
                    handle_assistant(
                        &buffer[..],
                        &mut pending,
                        &mut request_count,
                        &mut rate_audited,
                    );
                }
                continue;
            }

            let message = &buffer[..received.len];

            match received.badge {
                ASSISTANT_BADGE => handle_assistant(
                    message,
                    &mut pending,
                    &mut request_count,
                    &mut rate_audited,
                ),
                COMPOSITOR_BADGE => handle_compositor(message, &mut pending),
                _ => {}
            }
        }

        loop_count = loop_count.saturating_add(1);
        if loop_count >= 100_000 {
            loop_count = 0;
            request_count = 0;
            rate_audited = false;
        }

        user::yield_now();
    }
}

user::entry!(main);
