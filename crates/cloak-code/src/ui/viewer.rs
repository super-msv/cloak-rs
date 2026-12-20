//! Ctrl+O: the last tool's (or subagent's) whole output, shown in place
//! above the prompt, never printed into the scrollback, so ctrl+o again
//! (or esc) hides it and the session looks as before. Output taller than
//! the room there scrolls in place with ↑↓, pgup/pgdn, home/end.

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

use super::state::Ui;
use super::term;
use super::text::{self, St, paint};
use super::theme::Palette;

/// The open view: a title, the lines, and where it's scrolled to.
pub struct Viewer {
    title: String,
    lines: Vec<String>,
    top: usize,
}

/// What a key did.
#[derive(Debug, PartialEq, Eq)]
pub enum Step {
    /// Scrolled (or nothing): still open.
    Stay,
    /// Hidden.
    Close,
    /// Not the view's key: it goes to the editor.
    Pass,
}

impl Viewer {
    /// A view of `lines`, from the top.
    pub fn new(title: String, lines: Vec<String>) -> Viewer {
        Viewer {
            title,
            lines,
            top: 0,
        }
    }

    /// The first line shown when scrolled to the end, with `room` rows
    /// for the text.
    fn last_top(&self, room: usize) -> usize {
        self.lines.len().saturating_sub(room)
    }

    /// One key, with `room` rows for the text.
    pub fn key(&mut self, k: &KeyEvent, room: usize) -> Step {
        let ctrl = k.modifiers.contains(KeyModifiers::CONTROL);
        let plain = k.modifiers.is_empty() || k.modifiers == KeyModifiers::SHIFT;
        let end = self.last_top(room);
        match k.code {
            KeyCode::Char('o') if ctrl => return Step::Close,
            KeyCode::Esc => return Step::Close,
            KeyCode::Up if plain => self.top = self.top.saturating_sub(1),
            KeyCode::Down if plain => self.top += 1,
            KeyCode::PageUp => self.top = self.top.saturating_sub(room),
            KeyCode::PageDown => self.top += room,
            KeyCode::Home if ctrl || self.lines.len() > room => self.top = 0,
            KeyCode::End if ctrl || self.lines.len() > room => self.top = end,
            _ => return Step::Pass,
        }
        self.top = self.top.min(end);
        Step::Stay
    }

    /// Its rows at `width`, the text taking at most `room` of them: a
    /// title rule, the text, and the keys.
    pub fn rows(&self, pal: &Palette, width: usize, room: usize) -> Vec<String> {
        let n = self.lines.len();
        let room = room.max(1);
        let top = self.top.min(self.last_top(room));
        let head = format!(
            "⎿ {} · all {n} line{}",
            self.title,
            if n == 1 { "" } else { "s" }
        );
        let head = text::truncate(&head, width.saturating_sub(1));
        let mut rows = vec![paint(&head, St::fg(pal.accent()).bold(), pal)];
        rows.extend(self.lines.iter().skip(top).take(room).map(|l| {
            let l = format!("  {l}");
            if text::width(&l) >= width {
                text::truncate(&text::strip_ansi(&l), width.saturating_sub(1))
            } else {
                l
            }
        }));
        let scrolls = n > room;
        let mut keys = String::new();
        if scrolls {
            keys.push_str(&format!(
                "{}–{} of {n} · ↑↓ pgup pgdn scroll · ",
                top + 1,
                (top + room).min(n)
            ));
        }
        keys.push_str("ctrl+o or esc hides it");
        let keys = if text::width(&keys) >= width {
            "ctrl+o hides it".to_string()
        } else {
            keys
        };
        rows.push(paint(&keys, St::dim(), pal));
        rows
    }
}

/// Rows the text may take: about half the screen, leaving the prompt and
/// the status rows their place.
pub fn room() -> usize {
    (term::size().1 / 2).saturating_sub(2).max(4)
}

/// The panel (in `panels::PANELS`): the open view, if any.
pub fn panel(ui: &Ui, width: usize) -> Vec<String> {
    match &ui.viewer {
        Some(v) => v.rows(&ui.pal, width, room()),
        None => Vec::new(),
    }
}

/// A key while the view is open: scrolls or hides it; `false` when it
/// isn't the view's (the editor takes it).
pub fn key(ui: &mut Ui, k: &KeyEvent) -> bool {
    let Some(v) = &mut ui.viewer else {
        return false;
    };
    match v.key(k, room()) {
        Step::Stay => true,
        Step::Close => {
            ui.viewer = None;
            true
        }
        Step::Pass => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::text::strip_ansi;
    use cloak_reqwest::style::Colors;

    fn key(code: KeyCode, m: KeyModifiers) -> KeyEvent {
        KeyEvent::new(code, m)
    }

    fn view(n: usize) -> Viewer {
        Viewer::new(
            "Shell ls".into(),
            (1..=n).map(|i| format!("line {i}")).collect(),
        )
    }

    #[test]
    fn ctrl_o_and_esc_hide_it_other_keys_pass() {
        for k in [
            key(KeyCode::Char('o'), KeyModifiers::CONTROL),
            key(KeyCode::Esc, KeyModifiers::NONE),
        ] {
            assert_eq!(view(3).key(&k, 10), Step::Close);
        }
        assert_eq!(
            view(3).key(&key(KeyCode::Char('q'), KeyModifiers::NONE), 10),
            Step::Pass
        );
        assert_eq!(
            view(3).key(&key(KeyCode::Enter, KeyModifiers::NONE), 10),
            Step::Pass
        );
        // Short text: home/end stay the editor's.
        assert_eq!(
            view(3).key(&key(KeyCode::Home, KeyModifiers::NONE), 10),
            Step::Pass
        );
    }

    #[test]
    fn scrolls_in_place() {
        let pal = Palette::new(Colors::None, false);
        let mut v = view(30);
        let r = v.rows(&pal, 80, 8);
        assert_eq!(r.len(), 10);
        assert_eq!(strip_ansi(&r[0]), "⎿ Shell ls · all 30 lines");
        assert_eq!(r[1], "  line 1");
        assert!(strip_ansi(&r[9]).starts_with("1–8 of 30 · "));
        v.key(&key(KeyCode::PageDown, KeyModifiers::NONE), 8);
        assert_eq!(v.rows(&pal, 80, 8)[1], "  line 9");
        v.key(&key(KeyCode::End, KeyModifiers::NONE), 8);
        let r = v.rows(&pal, 80, 8);
        assert_eq!(r[8], "  line 30");
        assert!(strip_ansi(&r[9]).starts_with("23–30 of 30"));
        v.key(&key(KeyCode::Down, KeyModifiers::NONE), 8);
        assert_eq!(v.rows(&pal, 80, 8)[8], "  line 30");
        v.key(&key(KeyCode::Home, KeyModifiers::NONE), 8);
        v.key(&key(KeyCode::Up, KeyModifiers::NONE), 8);
        assert_eq!(v.rows(&pal, 80, 8)[1], "  line 1");
    }

    #[test]
    fn short_text_and_narrow_screens() {
        let pal = Palette::new(Colors::None, false);
        let r = view(2).rows(&pal, 80, 8);
        assert_eq!(r.len(), 4);
        assert_eq!(strip_ansi(&r[3]), "ctrl+o or esc hides it");
        let r = view(30).rows(&pal, 30, 8);
        assert_eq!(strip_ansi(&r[9]), "ctrl+o hides it");
        assert!(r.iter().all(|l| text::width(l) < 30));
    }
}
