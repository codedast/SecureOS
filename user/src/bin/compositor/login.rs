use core::ptr::write_volatile;
use core::sync::atomic::{compiler_fence, Ordering};

use super::{Canvas, Font, Key, Rect, LIGHT, MUTED};

pub const LOGIN_FS: u64 = 9;
pub const LOGIN_REPLY: u64 = 10;

const ACCENT: u32 = 0x3584e4;
const BAR: u32 = 0x1e1e1e;
const DISABLED: u32 = 0x3a3a44;
const ERROR: u32 = 0xff7b72;
const UNLOCKING: &[u8] = b"Unlocking...";
const PROMPT: &[u8] = b"Enter your passphrase";
const LOCKED_OUT: &[u8] = b"Too many failed attempts. Restart the computer to try again.";

#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    Typing,
    Waiting,
    LockedOut,
    Unlocked,
}

pub struct Login {
    pass: [u8; 32],
    len: usize,
    state: State,
    failures: u8,
    message: &'static [u8],
}

impl Login {
    pub fn new() -> Self {
        Self {
            pass: [0; 32],
            len: 0,
            state: State::Typing,
            failures: 0,
            message: b"",
        }
    }

    pub fn unlocked(&self) -> bool {
        self.state == State::Unlocked
    }

    pub fn key(&mut self, key: Key) -> bool {
        if self.state != State::Typing {
            return false;
        }

        match key {
            Key::Ascii(byte @ 32..=126) => {
                if let Some(slot) = self.pass.get_mut(self.len) {
                    *slot = byte;
                    self.len += 1;
                    true
                } else {
                    false
                }
            }
            Key::Ascii(8) => {
                if self.len == 0 {
                    return false;
                }
                self.len -= 1;
                if let Some(slot) = self.pass.get_mut(self.len) {
                    zeroize(core::slice::from_mut(slot));
                }
                true
            }
            Key::Escape => {
                let changed = self.len != 0;
                zeroize(&mut self.pass);
                self.len = 0;
                changed
            }
            Key::Ascii(b'\n') | Key::Special(9) => {
                if self.len == 0 {
                    self.message = PROMPT;
                } else {
                    self.submit();
                }
                true
            }
            _ => false,
        }
    }

    fn submit(&mut self) {
        let mut request = [0u8; 34];
        let [opcode, _, ..] = &mut request;
        *opcode = b'U';

        let end = 2 + self.len;
        let sent = match (request.get_mut(2..end), self.pass.get(..self.len)) {
            (Some(payload), Some(pass)) => {
                payload.copy_from_slice(pass);
                request
                    .get(..end)
                    .map_or(false, |bytes| user::send_bytes(LOGIN_FS, bytes).is_ok())
            }
            _ => false,
        };

        zeroize(&mut request);
        zeroize(&mut self.pass);
        self.len = 0;

        if sent {
            self.state = State::Waiting;
            self.message = UNLOCKING;
        } else {
            self.state = State::Typing;
            self.message = b"File server unavailable";
        }
    }

    pub fn reply(&mut self, bytes: &[u8]) -> bool {
        if self.state != State::Waiting {
            return false;
        }

        let text = bytes.get(1..).unwrap_or_default();
        if bytes.first() == Some(&b'O') || text.starts_with(b"already unlocked") {
            self.state = State::Unlocked;
            self.message = b"";
        } else if text.starts_with(b"locked out") {
            self.state = State::LockedOut;
            self.message = LOCKED_OUT;
        } else if text.starts_with(b"wrong passphrase") {
            self.failures = self.failures.saturating_add(1);
            if self.failures >= 3 {
                self.state = State::LockedOut;
                self.message = LOCKED_OUT;
            } else {
                self.state = State::Typing;
                self.message = b"Wrong passphrase. Try again.";
            }
        } else {
            self.state = State::Typing;
            self.message = b"Could not unlock the disk";
        }
        true
    }

    pub fn draw(&self, c: &mut Canvas<'_>, screen: Rect, font: Font, clock: &[u8]) {
        let clip = c.clip.intersect(screen);
        if clip.empty() {
            return;
        }

        let span = (screen.h - 1).max(1);
        for y in clip.y..clip.bottom() {
            let offset = y - screen.y;
            let r = 0x1a + (0x4a - 0x1a) * offset / span;
            let g = 0x14 + (0x23 - 0x14) * (span - offset) / span;
            let b = 0x7e + (0x8c - 0x7e) * offset / span;
            let color = ((r as u32) << 16) | ((g as u32) << 8) | b as u32;
            c.fill(Rect::new(clip.x, y, clip.w, 1), color);
        }

        let bar_h = if screen.h >= 900 { 36 } else { 32 };
        let bar = Rect::new(screen.x, screen.y, screen.w, bar_h);
        let bar_center_y = bar.y + bar.h / 2;
        c.fill(bar, BAR);
        font.center(c, bar, clock, LIGHT, true);
        let brand = b"SecureOS";
        let max_chars = ((bar.w / 2 - 12) / font.w.max(1)) as usize;
        if let Some(label) = brand.get(..brand.len().min(max_chars)) {
            font.text(
                c,
                bar.x + 12,
                bar.y + (bar.h - font.h) / 2,
                label,
                LIGHT,
                true,
            );
        }

        let lock_x = bar.right() - 22;
        c.round(Rect::new(lock_x + 2, bar_center_y - 6, 6, 6), 3, LIGHT);
        c.round(Rect::new(lock_x + 3, bar_center_y - 5, 4, 4), 2, BAR);
        c.round(Rect::new(lock_x, bar_center_y - 1, 10, 8), 2, MUTED);

        let center_x = screen.x + screen.w / 2;
        let d = 96.min(screen.h / 6);
        let avatar = Rect::new(
            center_x - d / 2,
            screen.y + screen.h * 3 / 10 - d / 2,
            d,
            d,
        );
        c.round(avatar, d / 2, ACCENT);
        font.center(c, avatar, b"U", LIGHT, true);

        let name = Rect::new(screen.x + 12, avatar.bottom() + 12, screen.w - 24, font.h);
        font.center(c, name, b"user", LIGHT, true);
        let subtitle = Rect::new(name.x, name.bottom() + 6, name.w, font.h);
        font.center(c, subtitle, b"Unlock disk to sign in", MUTED, false);

        let entry_w = 320.min(screen.w - 40);
        let entry = Rect::new(
            center_x - entry_w / 2,
            subtitle.bottom() + 16,
            entry_w,
            font.h + 18,
        );
        let typing = self.state == State::Typing;
        let locked = self.state == State::LockedOut;
        let border = if typing { ACCENT } else { 0x5e5e6a };
        c.round(entry, 8, border);
        c.round(
            Rect::new(entry.x + 1, entry.y + 1, entry.w - 2, entry.h - 2),
            7,
            if locked { DISABLED } else { 0x2a2a33 },
        );

        if locked {
            font.center(c, entry, b"Locked", MUTED, false);
        } else if typing {
            let start_x = entry.x + 12;
            let text_y = entry.y + (entry.h - font.h) / 2;
            let spacing = 14;
            let max_dots = ((entry.w - 24 - 2) / spacing) as usize;
            let visible = self.len.min(max_dots) as i32;

            if self.len == 0 {
                let placeholder = b"Passphrase";
                let max_chars = ((entry.w - 30) / font.w.max(1)) as usize;
                if let Some(label) = placeholder.get(..placeholder.len().min(max_chars)) {
                    font.text(c, start_x + 6, text_y, label, MUTED, false);
                }
            }

            // Keep the newest dots and the cursor visible as the field fills.
            let dot_y = entry.y + (entry.h - 8) / 2;
            for i in 0..visible {
                c.round(Rect::new(start_x + i * spacing, dot_y, 8, 8), 4, LIGHT);
            }
            c.fill(
                Rect::new(start_x + visible * spacing, text_y, 2, font.h),
                LIGHT,
            );
        }

        let button = Rect::new(entry.x, entry.bottom() + 10, entry.w, entry.h);
        let button_color = if typing && self.len > 0 {
            ACCENT
        } else {
            DISABLED
        };
        c.round(button, 8, button_color);
        font.center(c, button, b"Unlock", LIGHT, true);

        let status = Rect::new(name.x, button.bottom() + 12, name.w, font.h);
        if !self.message.is_empty() {
            let status_color = if self.message == UNLOCKING || self.message == PROMPT {
                MUTED
            } else {
                ERROR
            };
            font.center(c, status, self.message, status_color, false);
        }

        if typing && self.failures > 0 {
            let mut attempt = *b"Attempt 0 of 3";
            if let Some(digit) = attempt.get_mut(8) {
                *digit = b'1' + self.failures.min(2);
            }
            let line = Rect::new(status.x, status.bottom() + 4, status.w, font.h);
            font.center(c, line, &attempt, MUTED, false);
        }

        let hint = Rect::new(name.x, screen.bottom() - 24 - font.h, name.w, font.h);
        font.center(
            c,
            hint,
            b"SecureOS - encrypted storage (XChaCha20-Poly1305)",
            MUTED,
            false,
        );
    }
}

impl Drop for Login {
    fn drop(&mut self) {
        zeroize(&mut self.pass);
    }
}

fn zeroize(bytes: &mut [u8]) {
    for byte in bytes {
        // SAFETY: The mutable reference identifies a live, writable byte in the slice.
        unsafe { write_volatile(byte, 0) };
    }
    compiler_fence(Ordering::SeqCst);
}
