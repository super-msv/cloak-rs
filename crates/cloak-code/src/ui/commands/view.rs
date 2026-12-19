//! Building blocks for the commands that show a report (`/status`,
//! `/doctor`, `/sandbox`, `/context`, `/audit`, `/taint`): headings,
//! `key  value` rows and checklist rows, wrapped to the width. Each report
//! is a pure function from its facts to rows, so tests render it with
//! made-up facts and no colours.

use crate::ui::text::{self, Span, St, paint};
use crate::ui::theme::Palette;

/// How a checklist row went.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mark {
    /// Fine.
    Ok,
    /// Works, but weaker than it could be, or in the clear.
    Warn,
    /// Broken, or refused.
    Fail,
    /// Just so you know.
    Info,
}

impl Mark {
    /// Its sign.
    pub fn sign(self) -> &'static str {
        match self {
            Mark::Ok => "✓",
            Mark::Warn => "!",
            Mark::Fail => "✗",
            Mark::Info => "·",
        }
    }

    /// Its look.
    pub fn st(self, pal: &Palette) -> St {
        match self {
            Mark::Ok => St::fg(pal.ok()),
            Mark::Warn => St::fg(pal.warn()),
            Mark::Fail => St::fg(pal.block()),
            Mark::Info => St::dim(),
        }
    }
}

/// A report being built: rows at most `w` columns wide.
pub struct Report<'a> {
    pal: &'a Palette,
    w: usize,
    key_w: usize,
    /// The rows so far.
    pub rows: Vec<String>,
}

impl<'a> Report<'a> {
    /// A report `w` columns wide, keys padded to `key_w`.
    pub fn new(pal: &'a Palette, w: usize, key_w: usize) -> Report<'a> {
        Report {
            pal,
            w: w.max(30),
            key_w,
            rows: Vec::new(),
        }
    }

    /// The width.
    pub fn width(&self) -> usize {
        self.w
    }

    /// A bold heading (with a blank row before it, unless it's first).
    pub fn heading(&mut self, t: &str) {
        if !self.rows.is_empty() {
            self.rows.push(String::new());
        }
        self.rows.push(text::bold(t, self.pal));
    }

    /// A blank row.
    pub fn gap(&mut self) {
        self.rows.push(String::new());
    }

    /// A ready-made row.
    pub fn raw(&mut self, row: String) {
        self.rows.push(row);
    }

    /// Text wrapped to the width, in a style, after `indent` spaces.
    pub fn para(&mut self, t: &str, st: St, indent: usize) {
        let pad = " ".repeat(indent);
        self.rows.extend(text::wrap(
            &[Span::new(t, st)],
            self.w,
            &[Span::plain(pad.clone())],
            &[Span::plain(pad)],
            self.pal,
        ));
    }

    /// Spans wrapped to the width (rows after the first indented by
    /// `indent`).
    pub fn spans(&mut self, spans: &[Span], indent: usize) {
        self.rows.extend(text::wrap(
            spans,
            self.w,
            &[],
            &[Span::plain(" ".repeat(indent))],
            self.pal,
        ));
    }

    /// `key  value`, the key dim and padded, the value wrapped under
    /// itself.
    pub fn kv(&mut self, key: &str, value: &str, st: St) {
        let lead = format!("{} ", text::pad(key, self.key_w));
        let hang = " ".repeat(self.key_w + 1);
        self.rows.extend(text::wrap(
            &[Span::new(value, st)],
            self.w,
            &[Span::new(lead, St::dim())],
            &[Span::plain(hang)],
            self.pal,
        ));
    }

    /// A checklist row: its sign, the text, and (dim, under it) what to
    /// do about it.
    pub fn check(&mut self, mark: Mark, t: &str, fix: Option<&str>) {
        let st = match mark {
            Mark::Ok | Mark::Info => St::PLAIN,
            m => m.st(self.pal),
        };
        self.rows.extend(text::wrap(
            &[Span::new(t, st)],
            self.w,
            &[Span::new(format!("{} ", mark.sign()), mark.st(self.pal))],
            &[Span::plain("  ")],
            self.pal,
        ));
        if let Some(f) = fix {
            self.rows.extend(text::wrap(
                &[Span::new(f, St::dim())],
                self.w,
                &[Span::new("  → ", St::dim())],
                &[Span::plain("    ")],
                self.pal,
            ));
        }
    }

    /// The rows.
    pub fn done(self) -> Vec<String> {
        self.rows
    }
}

/// `~/x` for a path under the home folder `home`.
pub fn tilde(path: &str, home: &str) -> String {
    match path.strip_prefix(home) {
        Some(rest) if !home.is_empty() && (rest.is_empty() || rest.starts_with('/')) => {
            format!("~{rest}")
        }
        _ => path.to_string(),
    }
}

/// The colour for a route: the warning yellow when it's in the clear.
pub fn route_st(direct: bool, pal: &Palette) -> St {
    if direct {
        St::fg(pal.warn()).bold()
    } else {
        St::fg(pal.accent())
    }
}

/// A route painted: `direct` in yellow.
pub fn route(label: &str, direct: bool, pal: &Palette) -> String {
    paint(label, route_st(direct, pal), pal)
}

/// The rows as plain text (for tests and plain output).
#[cfg(test)]
pub fn plain(rows: &[String]) -> String {
    rows.iter()
        .map(|r| text::strip_ansi(r))
        .collect::<Vec<_>>()
        .join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use cloak_reqwest::style::Colors;

    #[test]
    fn rows_fit_and_wrap() {
        let pal = Palette::new(Colors::None, false);
        let mut r = Report::new(&pal, 40, 8);
        r.heading("Title");
        r.kv("key", &"word ".repeat(20), St::PLAIN);
        r.check(Mark::Fail, "broken", Some("do this to fix it, then that"));
        let rows = r.done();
        assert!(rows.iter().all(|l| text::width(l) <= 40), "{rows:#?}");
        assert_eq!(rows[0], "Title");
        assert!(rows[1].starts_with("key      word"));
        assert!(rows[2].starts_with("         word"));
        let t = plain(&rows);
        assert!(t.contains("✗ broken\n  → do this"));
        assert_eq!(tilde("/home/u/x", "/home/u"), "~/x");
        assert_eq!(tilde("/home/user2", "/home/u"), "/home/user2");
    }
}
