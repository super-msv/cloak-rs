//! Styled text for the terminal: spans that know their width, wrapped at
//! the terminal's width without splitting a styled run's escape codes,
//! and helpers that measure text with colour codes in it.

use crossterm::style::{Attribute, Color, ContentStyle, Stylize};
use unicode_width::{UnicodeWidthChar, UnicodeWidthStr};

use super::theme::Palette;

/// How a span looks.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct St {
    /// Foreground colour.
    pub fg: Option<(u8, u8, u8)>,
    /// Background colour (24-bit terminals only).
    pub bg: Option<(u8, u8, u8)>,
    /// Bold.
    pub bold: bool,
    /// Italic.
    pub italic: bool,
    /// Dim grey.
    pub dim: bool,
    /// Underlined.
    pub underline: bool,
    /// Struck through.
    pub strike: bool,
}

impl St {
    /// Plain.
    pub const PLAIN: St = St {
        fg: None,
        bg: None,
        bold: false,
        italic: false,
        dim: false,
        underline: false,
        strike: false,
    };

    /// In a colour.
    pub fn fg(c: (u8, u8, u8)) -> St {
        St {
            fg: Some(c),
            ..St::PLAIN
        }
    }

    /// Dim.
    pub fn dim() -> St {
        St {
            dim: true,
            ..St::PLAIN
        }
    }

    /// Bold too.
    pub fn bold(mut self) -> St {
        self.bold = true;
        self
    }

    /// Italic too.
    pub fn italic(mut self) -> St {
        self.italic = true;
        self
    }
}

/// A run of text in one style.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Span {
    /// The text (no newlines).
    pub text: String,
    /// Its look.
    pub st: St,
}

impl Span {
    /// A span. Its text is made safe to print: escape sequences, control
    /// characters and bidi controls are removed ([`cloak_reqwest::safe`]),
    /// so text from elsewhere can't style or move anything itself.
    pub fn new(text: impl Into<String>, st: St) -> Span {
        let mut text = text.into();
        if let std::borrow::Cow::Owned(t) = cloak_reqwest::safe::text(&text) {
            text = t;
        }
        Span { text, st }
    }

    /// Unstyled.
    pub fn plain(text: impl Into<String>) -> Span {
        Span::new(text, St::PLAIN)
    }
}

/// One styled piece as escape codes (or plain text without colours). The
/// text is made safe first, like a [`Span`]'s: any escape sequence in it
/// (even a colour) is dropped, so `text` is never styled text itself.
pub fn paint(text: &str, st: St, pal: &Palette) -> String {
    let text = &*cloak_reqwest::safe::text(text);
    if !pal.colored() || text.is_empty() || st == St::PLAIN {
        return text.to_string();
    }
    let mut cs = ContentStyle::new();
    if let Some(c) = st.fg.and_then(|c| pal.color(c)) {
        cs.foreground_color = Some(c);
    } else if st.dim {
        cs.foreground_color = Some(Color::DarkGrey);
    }
    if let Some(c) = st.bg.and_then(|c| pal.background(c)) {
        cs.background_color = Some(c);
    }
    if st.bold {
        cs.attributes.set(Attribute::Bold);
    }
    if st.italic {
        cs.attributes.set(Attribute::Italic);
    }
    if st.underline {
        cs.attributes.set(Attribute::Underlined);
    }
    if st.strike {
        cs.attributes.set(Attribute::CrossedOut);
    }
    cs.apply(text).to_string()
}

/// Spans as one line of escape codes.
pub fn render(spans: &[Span], pal: &Palette) -> String {
    spans.iter().map(|s| paint(&s.text, s.st, pal)).collect()
}

/// Drops escape codes (CSI sequences and OSC strings).
pub fn strip_ansi(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '\x1b' {
            out.push(c);
            continue;
        }
        match chars.peek() {
            Some('[') => {
                chars.next();
                for d in chars.by_ref() {
                    if ('\x40'..='\x7e').contains(&d) {
                        break;
                    }
                }
            }
            Some(']') => {
                chars.next();
                while let Some(d) = chars.next() {
                    if d == '\x07' {
                        break;
                    }
                    if d == '\x1b' && chars.peek() == Some(&'\\') {
                        chars.next();
                        break;
                    }
                }
            }
            _ => {
                chars.next();
            }
        }
    }
    out
}

/// Display width, escape codes left out.
pub fn width(s: &str) -> usize {
    if s.contains('\x1b') {
        strip_ansi(s).width()
    } else {
        s.width()
    }
}

/// How many rows a line takes at this terminal width.
pub fn rows(line: &str, cols: usize) -> usize {
    width(line).div_ceil(cols.max(1)).max(1)
}

/// The characters that draw as one cell group: a character with the
/// zero-width ones after it (accents, variation selectors), and emoji
/// joined with a zero-width joiner. Byte ranges into `s`.
pub fn clusters(s: &str) -> Vec<(usize, usize)> {
    let mut out: Vec<(usize, usize)> = Vec::new();
    let mut join = false;
    for (i, c) in s.char_indices() {
        let end = i + c.len_utf8();
        let zero = c.width().unwrap_or(0) == 0 && c != '\n' && c != '\t';
        match out.last_mut() {
            Some(last) if (zero || join) && last.1 == i => {
                last.1 = end;
            }
            _ => out.push((i, end)),
        }
        join = c == '\u{200d}';
    }
    out
}

/// A cluster's width: what the terminal is likely to draw.
pub fn cluster_width(c: &str) -> usize {
    if c == "\t" {
        return 4;
    }
    let w = c.width();
    // A ZWJ sequence draws as one emoji.
    if c.contains('\u{200d}') { w.min(2) } else { w }
}

/// Puts plain text on one row: a line break shows as ` ⏎ `, a tab as a
/// space, and other control characters are dropped. A raw line break in a
/// row the terminal draws breaks the layout (in raw mode it moves down
/// without going back to the left edge).
pub fn one_row(s: &str) -> std::borrow::Cow<'_, str> {
    if !s.chars().any(char::is_control) {
        return std::borrow::Cow::Borrowed(s);
    }
    let mut out = String::with_capacity(s.len() + 8);
    let mut chars = s.trim_end_matches(['\n', '\r']).chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\r' if chars.peek() == Some(&'\n') => {}
            '\n' | '\r' => out.push_str(" ⏎ "),
            '\t' => out.push(' '),
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
    std::borrow::Cow::Owned(out)
}

/// Cuts plain text to `max` columns, with `…` when it's cut. Always one
/// row: see [`one_row`].
pub fn truncate(s: &str, max: usize) -> String {
    let s = &*one_row(s);
    if s.width() <= max {
        return s.to_string();
    }
    let mut out = String::new();
    let mut w = 0;
    for (a, b) in clusters(s) {
        let c = &s[a..b];
        let cw = cluster_width(c);
        if w + cw + 1 > max {
            break;
        }
        out.push_str(c);
        w += cw;
    }
    out.push('…');
    out
}

/// Wraps spans to `cols` columns at spaces (long words are split), the
/// first row after `first`, the others after `rest`. Each row is ready
/// to print.
pub fn wrap(
    spans: &[Span],
    cols: usize,
    first: &[Span],
    rest: &[Span],
    pal: &Palette,
) -> Vec<String> {
    // Tokens: runs of spaces or of other characters, each a list of
    // styled pieces.
    let mut tokens: Vec<(bool, Vec<Span>)> = Vec::new();
    for sp in spans {
        for ch in sp.text.chars() {
            let space = ch == ' ';
            match tokens.last_mut() {
                Some((s, pieces)) if *s == space => match pieces.last_mut() {
                    Some(l) if l.st == sp.st => l.text.push(ch),
                    _ => pieces.push(Span::new(ch.to_string(), sp.st)),
                },
                _ => tokens.push((space, vec![Span::new(ch.to_string(), sp.st)])),
            }
        }
    }
    let span_w = |v: &[Span]| v.iter().map(|s| s.text.width()).sum::<usize>();
    let rest_w = span_w(rest);
    let mut rows: Vec<Vec<Span>> = vec![first.to_vec()];
    let mut w = span_w(first);
    let mut start = w;
    let push = |rows: &mut Vec<Vec<Span>>, sp: Span| {
        let row = rows.last_mut().unwrap();
        match row.last_mut() {
            Some(l) if l.st == sp.st => l.text.push_str(&sp.text),
            _ => row.push(sp),
        }
    };
    for (space, pieces) in tokens {
        let tw = span_w(&pieces);
        if space {
            if w > start {
                for p in pieces {
                    push(&mut rows, p);
                }
                w += tw;
            }
            continue;
        }
        if w + tw <= cols {
            for p in pieces {
                push(&mut rows, p);
            }
            w += tw;
            continue;
        }
        if w > start {
            // Over the edge: drop the spaces before it, start a row.
            trim_end(rows.last_mut().unwrap());
            rows.push(rest.to_vec());
            w = rest_w;
            start = w;
            if w + tw <= cols {
                for p in pieces {
                    push(&mut rows, p);
                }
                w += tw;
                continue;
            }
        }
        // Longer than a row: split it by character.
        for p in pieces {
            for (a, b) in clusters(&p.text) {
                let c = &p.text[a..b];
                let cw = cluster_width(c);
                if w + cw > cols && w > start {
                    rows.push(rest.to_vec());
                    w = rest_w;
                    start = w;
                }
                push(&mut rows, Span::new(c, p.st));
                w += cw;
            }
        }
    }
    rows.iter_mut()
        .map(|r| {
            trim_end(r);
            render(r, pal)
        })
        .collect()
}

fn trim_end(row: &mut Vec<Span>) {
    while let Some(l) = row.last_mut() {
        let t = l.text.trim_end_matches(' ').len();
        if t == 0 && !l.text.is_empty() && l.text.chars().all(|c| c == ' ') {
            row.pop();
        } else {
            l.text.truncate(t);
            break;
        }
    }
}

/// Pads plain text with spaces to `w` columns.
pub fn pad(s: &str, w: usize) -> String {
    let have = width(s);
    format!("{s}{}", " ".repeat(w.saturating_sub(have)))
}

/// Text in a colour, for one-off pieces.
pub fn tinted(text: &str, c: (u8, u8, u8), pal: &Palette) -> String {
    paint(text, St::fg(c), pal)
}

/// Bold text.
pub fn bold(text: &str, pal: &Palette) -> String {
    if pal.colored() {
        text.bold().to_string()
    } else {
        text.to_string()
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn rows_never_hold_a_line_break() {
        let cmd = "python3 -c \"\nimport sys\r\nprint(1)\n\"\t&& ls\n";
        assert_eq!(
            one_row(cmd),
            "python3 -c \" ⏎ import sys ⏎ print(1) ⏎ \" && ls"
        );
        let cut = truncate(cmd, 20);
        assert!(!cut.contains(['\n', '\r', '\t']), "{cut:?}");
        assert!(cut.width() <= 20, "{cut:?}");
        assert!(matches!(one_row("plain"), std::borrow::Cow::Borrowed(_)));
    }

    use super::*;
    use cloak_reqwest::style::Colors;

    fn p() -> Palette {
        Palette::new(Colors::None, false)
    }

    #[test]
    fn widths_and_clusters() {
        assert_eq!(width("\x1b[38;2;1;2;3mab\x1b[0m"), 2);
        assert_eq!(width("\x1b]8;;http://x\x1b\\link\x1b]8;;\x1b\\"), 4);
        assert_eq!(width("日本"), 4);
        assert_eq!(rows("abcdef", 3), 2);
        assert_eq!(rows("", 3), 1);
        // e + combining accent is one cluster; a ZWJ family is one.
        let s = "e\u{301}x";
        assert_eq!(clusters(s), vec![(0, 3), (3, 4)]);
        let fam = "👨\u{200d}👩\u{200d}👧";
        assert_eq!(clusters(fam).len(), 1);
        assert_eq!(cluster_width(fam), 2);
        assert_eq!(truncate("hello world", 6), "hello…");
        assert_eq!(truncate("日本語", 4), "日…");
    }

    #[test]
    fn wraps_words() {
        let spans = vec![Span::plain("the quick brown fox jumps over the lazy dog")];
        let out = wrap(&spans, 16, &[Span::plain("• ")], &[Span::plain("  ")], &p());
        assert_eq!(
            out,
            vec![
                "• the quick",
                "  brown fox",
                "  jumps over the",
                "  lazy dog"
            ]
        );
        let long = vec![Span::plain("aaaaaaaaaaaaaaaaaaaa b")];
        let out = wrap(&long, 8, &[], &[], &p());
        assert_eq!(out, vec!["aaaaaaaa", "aaaaaaaa", "aaaa b"]);
        assert!(out.iter().all(|l| width(l) <= 8));
    }

    #[test]
    fn styled_wrap_keeps_codes_per_row() {
        let pal = Palette::new(Colors::True, false);
        let spans = vec![Span::new("red words that wrap", St::fg((255, 0, 0)))];
        let out = wrap(&spans, 10, &[], &[], &pal);
        assert_eq!(out.len(), 2);
        for l in &out {
            assert!(l.starts_with("\x1b["), "{l:?}");
            assert!(l.ends_with("\x1b[39m"), "{l:?}");
        }
        assert_eq!(strip_ansi(&out[0]), "red words");
    }
}
