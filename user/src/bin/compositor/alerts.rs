use super::{Canvas, Font, Rect, LIGHT, MUTED};

const CAPACITY: usize = 4;
const TEXT_CAPACITY: usize = 100;
const RADIUS: i32 = 12;

#[derive(Clone, Copy)]
struct Alert {
    level: u8,
    text: [u8; TEXT_CAPACITY],
    len: usize,
}

impl Alert {
    const EMPTY: Self = Self {
        level: 1,
        text: [0; TEXT_CAPACITY],
        len: 0,
    };
}

pub struct Alerts {
    items: [Alert; CAPACITY],
    len: usize,
}

impl Alerts {
    pub const fn new() -> Self {
        Self {
            items: [Alert::EMPTY; CAPACITY],
            len: 0,
        }
    }

    pub fn push(&mut self, level: u8, text: &[u8]) {
        if text.is_empty() {
            return;
        }

        let mut alert = Alert {
            level: level.clamp(1, 3),
            len: text.len().min(TEXT_CAPACITY),
            ..Alert::EMPTY
        };
        for (dst, &src) in alert.text.iter_mut().zip(text.iter()) {
            *dst = if (32..=126).contains(&src) { src } else { b'?' };
        }

        self.items.rotate_right(1);
        self.items[0] = alert;
        self.len = (self.len + 1).min(CAPACITY);
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn bounds(&self, screen: Rect, font: Font, bar: i32) -> Rect {
        let mut bounds = Rect::default();
        for i in 0..self.len {
            let rect = banner_rect(i, screen, font, bar);
            bounds = if i == 0 { rect } else { bounds.union(rect) };
        }
        bounds
    }

    pub fn click(&mut self, x: i32, y: i32, screen: Rect, font: Font, bar: i32) -> bool {
        for i in 0..self.len {
            if banner_rect(i, screen, font, bar).contains(x, y) {
                self.items.copy_within(i + 1..self.len, i);
                self.len -= 1;
                self.items[self.len] = Alert::EMPTY;
                return true;
            }
        }
        false
    }

    pub fn draw(&self, c: &mut Canvas<'_>, screen: Rect, font: Font, bar: i32) {
        for (i, alert) in self.items.iter().take(self.len).enumerate() {
            let r = banner_rect(i, screen, font, bar);
            let (accent, title): (u32, &[u8]) = match alert.level {
                3 => (0xe01b24, b"SECURITY ALERT"),
                2 => (0xe5a50a, b"Security warning"),
                _ => (0x3584e4, b"Security notice"),
            };

            c.round(Rect::new(r.x + 3, r.y + 3, r.w, r.h), RADIUS, 0x101014);
            c.round(r, RADIUS, 0x2b2b31);

            // Keep the stripe within the straight portion of the rounded edge.
            c.fill(Rect::new(r.x, r.y + RADIUS, 6, r.h - 2 * RADIUS), accent);

            let diameter = font.h + 6;
            let icon = Rect::new(r.x + 14, r.y + (r.h - diameter) / 2, diameter, diameter);
            c.round(icon, diameter / 2, accent);

            if font.w <= 0 {
                continue;
            }

            let text_x = icon.right() + 12;
            let title_y = r.y + 8;
            let text_right = r.right() - 16;
            let hint_x = text_right - font.w;

            let clip = c.clip;
            c.clip = clip.intersect(r);
            font.center(c, icon, b"!", LIGHT, true);
            if hint_x >= r.x {
                font.text(c, hint_x, title_y, b"x", MUTED, false);
            }

            // Keep the title clear of the dismiss hint.
            let body_clip = c.clip;
            let title_width = hint_x - 8 - text_x;
            if title_width > 0 {
                c.clip = body_clip.intersect(Rect::new(text_x, title_y, title_width, font.h));
                if !c.clip.empty() {
                    font.text(c, text_x, title_y, title, LIGHT, true);
                }
                c.clip = body_clip;
            }

            let max_chars = ((text_right - text_x).max(0) / font.w) as usize;
            draw_message(c, font, text_x, title_y + font.h + 6, alert, max_chars);
            c.clip = clip;
        }
    }
}

fn banner_rect(i: usize, screen: Rect, font: Font, bar: i32) -> Rect {
    let w = (screen.w - 40).min(560);
    let h = 2 * font.h + 26;
    let x = screen.x + (screen.w - w) / 2;
    let y = screen.y + bar + 10 + i as i32 * (h + 8);
    Rect::new(x, y, w, h)
}

fn draw_message(c: &mut Canvas<'_>, font: Font, x: i32, y: i32, alert: &Alert, max_chars: usize) {
    let visible = alert.len.min(max_chars);
    if visible == 0 {
        return;
    }

    if visible == alert.len {
        if let Some(text) = alert.text.get(..visible) {
            font.text(c, x, y, text, LIGHT, false);
        }
    } else {
        let mut text = [b'.'; TEXT_CAPACITY];
        let prefix = visible.saturating_sub(3);
        for (dst, &src) in text.iter_mut().zip(alert.text.iter()).take(prefix) {
            *dst = src;
        }
        if let Some(text) = text.get(..visible) {
            font.text(c, x, y, text, LIGHT, false);
        }
    }
}
