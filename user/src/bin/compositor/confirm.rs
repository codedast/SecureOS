use super::{Canvas, Font, Key, Rect, LIGHT, MUTED};

pub struct Confirm {
    tool: u8,
    arg: u8,
    message: [u8; 120],
    len: usize,
}

impl Confirm {
    pub fn new(tool: u8, arg: u8, message: &[u8]) -> Self {
        let mut copied = [0; 120];
        let len = message.len().min(copied.len());
        for (dst, &src) in copied.iter_mut().zip(message.iter()) {
            *dst = if (b' '..=b'~').contains(&src) {
                src
            } else {
                b'?'
            };
        }

        Self {
            tool,
            arg,
            message: copied,
            len,
        }
    }

    pub fn tool(&self) -> u8 {
        self.tool
    }

    pub fn arg(&self) -> u8 {
        self.arg
    }

    pub fn rect(screen: Rect, font: Font) -> Rect {
        let w = screen.w.saturating_sub(40).clamp(0, 520);
        let h = font.h.saturating_mul(7).saturating_add(70);
        Rect::new(
            screen.x.saturating_add(screen.w.saturating_sub(w) / 2),
            screen.y.saturating_add(screen.h.saturating_sub(h) / 2),
            w,
            h,
        )
    }

    pub fn click(&self, x: i32, y: i32, screen: Rect, font: Font) -> Option<bool> {
        if font.w <= 0 || font.h <= 0 || !screen.contains(x, y) {
            return None;
        }

        let (deny, allow) = buttons(screen, font);
        if !allow.empty() && allow.contains(x, y) {
            Some(true)
        } else if !deny.empty() && deny.contains(x, y) {
            Some(false)
        } else {
            None
        }
    }

    pub fn key(&self, key: Key) -> Option<bool> {
        match key {
            Key::Escape => Some(false),
            _ => None,
        }
    }

    pub fn draw(&self, c: &mut Canvas<'_>, screen: Rect, font: Font) {
        let dialog = Self::rect(screen, font);
        if dialog.empty() || font.w <= 0 || font.h <= 0 {
            return;
        }

        let original_clip = c.clip;
        let screen_clip = original_clip.intersect(screen);
        if screen_clip.empty() {
            return;
        }

        c.clip = screen_clip;
        c.round(
            Rect::new(dialog.x + 4, dialog.y + 4, dialog.w, dialog.h),
            14,
            0x08080c,
        );

        c.clip = screen_clip.intersect(dialog);
        if !c.clip.empty() {
            c.round(dialog, 14, 0x303036);

            let icon = Rect::new(dialog.x + 20, dialog.y + 20, 40, 40);
            c.round(icon, 20, 0xe5a50a);
            font.center(c, icon, b"?", 0x303036, true);

            let text_x = dialog.x + 76;
            let title_y = dialog.y + 22;
            font.text(
                c,
                text_x,
                title_y,
                b"AI Assistant needs your permission",
                LIGHT,
                true,
            );

            let max_chars = ((dialog.w - 96).max(0) / font.w) as usize;
            let mut y = title_y + font.h + 12;
            if max_chars > 0 {
                if let Some(mut remaining) = self.message.get(..self.len) {
                    for _ in 0..3 {
                        while let Some((b' ', rest)) = remaining.split_first() {
                            remaining = rest;
                        }
                        if remaining.is_empty() {
                            break;
                        }

                        let limit = remaining.len().min(max_chars);
                        let Some(prefix) = remaining.get(..limit) else {
                            break;
                        };
                        let mut end = limit;
                        if limit < remaining.len() && remaining.get(limit) != Some(&b' ') {
                            if let Some(space) = prefix.iter().rposition(|&byte| byte == b' ') {
                                end = space;
                            }
                        }

                        let (Some(line), Some(rest)) =
                            (remaining.get(..end), remaining.get(end..))
                        else {
                            break;
                        };
                        font.text(c, text_x, y, line, LIGHT, false);
                        y += font.h + 4;
                        remaining = rest;
                    }
                }
            }

            font.text(
                c,
                dialog.x + 20,
                y,
                b"Only you can approve this. The assistant cannot click here.",
                MUTED,
                false,
            );

            let (deny, allow) = buttons(screen, font);
            let dialog_clip = c.clip;
            for (button, color, label) in [
                (deny, 0x45454d, &b"Deny"[..]),
                (allow, 0x2b7a3d, &b"Allow"[..]),
            ] {
                c.clip = dialog_clip.intersect(button);
                if !c.clip.empty() {
                    c.round(button, 8, color);
                    font.center(c, button, label, LIGHT, true);
                }
            }
        }

        c.clip = original_clip;
    }
}

fn buttons(screen: Rect, font: Font) -> (Rect, Rect) {
    let dialog = Confirm::rect(screen, font);
    let w = (dialog.w - 44).max(0) / 2;
    let h = font.h.saturating_add(16);
    let x = dialog.x + 16;
    let y = dialog.bottom() - 16 - h;
    (Rect::new(x, y, w, h), Rect::new(x + w + 12, y, w, h))
}
