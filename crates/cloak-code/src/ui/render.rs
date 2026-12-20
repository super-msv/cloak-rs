//! The model's Markdown as terminal lines, as it streams. Finished lines go
//! to the scrollback; the line still being written is shown live below
//! them ([`Markdown::live`]) and replaced when it's done, so nothing
//! printed ever has to change. Headings, lists, quotes, tables, inline
//! code, bold, italics and links (shown as text, never opened) are styled;
//! prose wraps at the terminal's width; code blocks are highlighted with
//! syntect in cloak's colours and never re-wrapped.

use std::sync::OnceLock;

use syntect::easy::HighlightLines;
use syntect::highlighting::FontStyle;
use syntect::parsing::SyntaxSet;
use unicode_width::UnicodeWidthStr;

use super::text::{self, Span, St};
use super::theme::Palette;

fn syntaxes() -> &'static SyntaxSet {
    static S: OnceLock<SyntaxSet> = OnceLock::new();
    S.get_or_init(SyntaxSet::load_defaults_nonewlines)
}

/// An open code block.
struct Code {
    /// Its fence (```` ``` ```` or `~~~`, maybe longer).
    fence: String,
    hl: Option<HighlightLines<'static>>,
}

/// Streams Markdown in, gets terminal lines out.
pub struct Markdown {
    pal: Palette,
    /// The terminal's width.
    pub width: usize,
    /// Everything dim and italic (the model's reasoning).
    muted: bool,
    pending: String,
    code: Option<Code>,
    table: Vec<String>,
}

impl Markdown {
    /// A renderer for this palette.
    pub fn new(pal: Palette, width: usize) -> Markdown {
        Markdown {
            pal,
            width,
            muted: false,
            pending: String::new(),
            code: None,
            table: Vec::new(),
        }
    }

    /// One whose text is dim (for reasoning).
    pub fn muted(pal: Palette, width: usize) -> Markdown {
        Markdown {
            muted: true,
            ..Markdown::new(pal, width)
        }
    }

    /// Adds streamed text; returns the lines it finished, rendered. Escape
    /// sequences and control characters in it are dropped first
    /// ([`cloak_reqwest::safe::text`]).
    pub fn push(&mut self, text: &str) -> Vec<String> {
        self.pending.push_str(&cloak_reqwest::safe::text(text));
        let mut out = Vec::new();
        while let Some(i) = self.pending.find('\n') {
            let line: String = self.pending.drain(..=i).collect();
            out.extend(self.line(line.trim_end_matches(['\n', '\r'])));
        }
        out
    }

    /// The unfinished part (a half-written line, a table so far), as it
    /// would look now.
    pub fn live(&self) -> Vec<String> {
        let mut out = Vec::new();
        let partial_row = self.pending.trim_start().starts_with('|');
        if !self.table.is_empty() {
            let mut rows = self.table.clone();
            if partial_row && self.pending.trim_end().ends_with('|') {
                rows.push(self.pending.clone());
            }
            out.extend(table(&rows, self.width, &self.pal));
        }
        if self.pending.is_empty() || partial_row {
            return out;
        }
        if self.code.is_some() {
            out.push(format!(
                "  {}",
                text::paint(&self.pending, St::fg(self.pal.code()), &self.pal)
            ));
        } else if !self.pending.trim_start().starts_with("```")
            && !self.pending.trim_start().starts_with("~~~")
        {
            out.extend(self.prose(&self.pending));
        }
        out
    }

    /// The rest (at the end of a message).
    pub fn finish(&mut self) -> Vec<String> {
        let mut out = Vec::new();
        if !self.pending.is_empty() {
            let rest = std::mem::take(&mut self.pending);
            out.extend(self.line(&rest));
        }
        out.extend(self.end_table());
        self.code = None;
        out
    }

    /// Whether anything is unfinished.
    pub fn has_pending(&self) -> bool {
        !self.pending.is_empty() || !self.table.is_empty()
    }

    fn end_table(&mut self) -> Vec<String> {
        if self.table.is_empty() {
            return Vec::new();
        }
        let rows = std::mem::take(&mut self.table);
        table(&rows, self.width, &self.pal)
    }

    fn line(&mut self, line: &str) -> Vec<String> {
        let trimmed = line.trim_start();
        if let Some(code) = &mut self.code {
            if trimmed.starts_with(code.fence.as_str())
                && trimmed
                    .trim_start_matches(code.fence.chars().next().unwrap())
                    .trim()
                    .is_empty()
            {
                self.code = None;
                return Vec::new();
            }
            let body = line.replace('\t', "    ");
            let rendered = match &mut code.hl {
                Some(h) => match h.highlight_line(&body, syntaxes()) {
                    Ok(ranges) => {
                        let spans: Vec<Span> = ranges
                            .into_iter()
                            .map(|(s, t)| {
                                let f = s.foreground;
                                Span::new(
                                    t,
                                    St {
                                        fg: Some((f.r, f.g, f.b)),
                                        italic: s.font_style.contains(FontStyle::ITALIC),
                                        bold: s.font_style.contains(FontStyle::BOLD),
                                        ..St::PLAIN
                                    },
                                )
                            })
                            .collect();
                        text::render(&spans, &self.pal)
                    }
                    Err(_) => body.clone(),
                },
                None => text::paint(&body, St::fg(self.pal.code()), &self.pal),
            };
            return vec![format!("  {rendered}")];
        }
        let mut out = Vec::new();
        if trimmed.starts_with('|') && !self.muted {
            self.table.push(line.to_string());
            return out;
        }
        out.extend(self.end_table());
        for fence in ["```", "~~~"] {
            if trimmed.starts_with(fence) {
                let ch = fence.chars().next().unwrap();
                let n = trimmed.chars().take_while(|&c| c == ch).count();
                let lang = trimmed[n..].trim();
                let lang = lang.split_whitespace().next().unwrap_or("");
                let syntax = (!lang.is_empty())
                    .then(|| syntaxes().find_syntax_by_token(lang))
                    .flatten();
                let hl = match syntax {
                    Some(s) if self.pal.colored() && !self.muted => {
                        Some(HighlightLines::new(s, self.pal.syntax()))
                    }
                    _ => None,
                };
                self.code = Some(Code {
                    fence: ch.to_string().repeat(n),
                    hl,
                });
                if !lang.is_empty() {
                    out.push(text::paint(&format!("  {lang}"), St::dim(), &self.pal));
                }
                return out;
            }
        }
        out.extend(self.prose(line));
        out
    }

    fn base(&self) -> St {
        if self.muted {
            St::dim().italic()
        } else {
            St::PLAIN
        }
    }

    /// One line of prose: headings, lists, quotes, rules, paragraphs.
    fn prose(&self, line: &str) -> Vec<String> {
        let pal = &self.pal;
        let w = self.width.max(10);
        let base = self.base();
        let t = line.trim_start();
        let indent = line.len() - t.len();
        if t.is_empty() {
            return vec![String::new()];
        }
        // Headings.
        let hashes = t.chars().take_while(|&c| c == '#').count();
        if (1..=6).contains(&hashes) && t[hashes..].starts_with(' ') {
            let title = t[hashes..].trim().trim_end_matches('#').trim_end();
            let st = match (hashes, self.muted) {
                (_, true) => base.bold(),
                (1, _) => St::fg(cloak_reqwest::style::gradient_rgb(0.2)).bold(),
                (2, _) => St::fg(cloak_reqwest::style::gradient_rgb(0.7)).bold(),
                _ => St::PLAIN.bold(),
            };
            let spans = inline(title, st, pal);
            return text::wrap(&spans, w, &[], &[], pal);
        }
        // Rules.
        let compact: String = t.chars().filter(|c| !c.is_whitespace()).collect();
        if compact.len() >= 3
            && ["-", "*", "_"]
                .iter()
                .any(|m| compact.chars().all(|c| c.to_string() == *m))
        {
            return vec![text::paint(&"─".repeat(w.min(60)), St::dim(), pal)];
        }
        // Quotes.
        if let Some(q) = t.strip_prefix('>') {
            let q = q.strip_prefix(' ').unwrap_or(q);
            let bar = Span::new("│ ", St::dim());
            let spans = inline(q, St::dim().italic(), pal);
            let lead = Span::plain(" ".repeat(indent));
            return text::wrap(&spans, w, &[lead.clone(), bar.clone()], &[lead, bar], pal);
        }
        // Lists.
        if let Some((marker, rest)) = list_item(t) {
            let level = indent / 2;
            let pad = "  ".repeat(level);
            let (mark, mark_st, rest) = match marker {
                Marker::Bullet => {
                    let b = ["•", "◦", "▪"][level % 3];
                    let (task, rest) = task(rest);
                    match task {
                        Some(true) => ("✓".to_string(), St::fg(pal.ok()), rest),
                        Some(false) => ("□".to_string(), St::dim(), rest),
                        None => (b.to_string(), St::fg(pal.accent()), rest),
                    }
                }
                Marker::Number(n) => (n, St::fg(pal.accent()), rest),
            };
            let mark_st = if self.muted { base } else { mark_st };
            let mw = mark.width();
            let first = [
                Span::plain(pad.clone()),
                Span::new(mark, mark_st),
                Span::plain(" "),
            ];
            let rest_pad = [Span::plain(format!("{pad}{}", " ".repeat(mw + 1)))];
            return text::wrap(&inline(rest, base, pal), w, &first, &rest_pad, pal);
        }
        let lead = [Span::plain(" ".repeat(indent))];
        text::wrap(&inline(t, base, pal), w, &lead, &lead, pal)
    }
}

enum Marker {
    Bullet,
    Number(String),
}

/// `- x`, `* x`, `+ x`, `1. x`, `2) x`: the marker and the rest.
fn list_item(t: &str) -> Option<(Marker, &str)> {
    for b in ["- ", "* ", "+ "] {
        if let Some(rest) = t.strip_prefix(b) {
            return Some((Marker::Bullet, rest));
        }
    }
    let digits = t.chars().take_while(|c| c.is_ascii_digit()).count();
    if (1..=4).contains(&digits) {
        let after = &t[digits..];
        if after.starts_with(". ") || after.starts_with(") ") {
            return Some((Marker::Number(t[..digits + 1].to_string()), &after[2..]));
        }
    }
    None
}

/// `[ ] x` and `[x] x`: a task list's box.
fn task(rest: &str) -> (Option<bool>, &str) {
    if let Some(r) = rest.strip_prefix("[ ] ") {
        (Some(false), r)
    } else if let Some(r) = rest
        .strip_prefix("[x] ")
        .or_else(|| rest.strip_prefix("[X] "))
    {
        (Some(true), r)
    } else {
        (None, rest)
    }
}

/// Inline Markdown as spans: `code`, **bold**, *italic*, ~~struck~~,
/// `[links](url)` shown as their text and address, `\` escapes.
pub fn inline(text: &str, base: St, pal: &Palette) -> Vec<Span> {
    let mut out: Vec<Span> = Vec::new();
    let mut st = base;
    let mut buf = String::new();
    let chars: Vec<char> = text.chars().collect();
    let flush = |buf: &mut String, out: &mut Vec<Span>, st: St| {
        if !buf.is_empty() {
            out.push(Span::new(std::mem::take(buf), st));
        }
    };
    let find = |from: usize, pat: &[char]| -> Option<usize> {
        (from..chars.len().saturating_sub(pat.len() - 1)).find(|&j| chars[j..j + pat.len()] == *pat)
    };
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        let next = chars.get(i + 1).copied();
        let prev = if i == 0 { None } else { Some(chars[i - 1]) };
        match c {
            '\\' if next.is_some_and(|n| n.is_ascii_punctuation()) => {
                buf.push(next.unwrap());
                i += 2;
                continue;
            }
            '`' => {
                let n = chars[i..].iter().take_while(|&&c| c == '`').count();
                let fence: Vec<char> = vec!['`'; n];
                if let Some(j) = find(i + n, &fence) {
                    flush(&mut buf, &mut out, st);
                    let code: String = chars[i + n..j].iter().collect();
                    let code = if code.starts_with(' ') && code.ends_with(' ') && code.len() > 2 {
                        code[1..code.len() - 1].to_string()
                    } else {
                        code
                    };
                    let cs = if base.dim {
                        base
                    } else {
                        St {
                            fg: Some(pal.code()),
                            bold: st.bold,
                            ..St::PLAIN
                        }
                    };
                    out.push(Span::new(code, cs));
                    i = j + n;
                    continue;
                }
            }
            '*' | '_' if next == Some(c) => {
                let closing = st.bold;
                let opens = chars.get(i + 2).is_some_and(|n| !n.is_whitespace())
                    && find(i + 2, &[c, c]).is_some();
                if closing || opens {
                    flush(&mut buf, &mut out, st);
                    st.bold = !st.bold;
                    if !st.bold {
                        st.bold = base.bold;
                    }
                    i += 2;
                    continue;
                }
            }
            '*' | '_' => {
                // `_` only at a word's edge, so snake_case stays.
                let word_edge = c == '*'
                    || if st.italic {
                        !next.is_some_and(|n| n.is_alphanumeric())
                    } else {
                        !prev.is_some_and(|p| p.is_alphanumeric())
                    };
                let opens = !st.italic
                    && next.is_some_and(|n| !n.is_whitespace())
                    && find(i + 1, &[c]).is_some();
                if word_edge && (st.italic || opens) {
                    flush(&mut buf, &mut out, st);
                    st.italic = !st.italic;
                    if !st.italic {
                        st.italic = base.italic;
                    }
                    i += 1;
                    continue;
                }
            }
            '~' if next == Some('~') => {
                let opens = find(i + 2, &['~', '~']).is_some();
                if st.strike || opens {
                    flush(&mut buf, &mut out, st);
                    st.strike = !st.strike;
                    i += 2;
                    continue;
                }
            }
            '!' | '[' => {
                let img = c == '!';
                let open = if img { i + 1 } else { i };
                if chars.get(open) == Some(&'[')
                    && let Some(close) = find(open + 1, &[']', '('])
                    && let Some(end) = find(close + 2, &[')'])
                {
                    flush(&mut buf, &mut out, st);
                    let label: String = chars[open + 1..close].iter().collect();
                    let url: String = chars[close + 2..end].iter().collect();
                    let url = url.split_whitespace().next().unwrap_or("").to_string();
                    let ls = if base.dim {
                        base
                    } else {
                        St {
                            fg: Some(pal.link()),
                            underline: true,
                            bold: st.bold,
                            italic: st.italic,
                            ..St::PLAIN
                        }
                    };
                    if img {
                        out.push(Span::new(format!("[image: {label}]"), ls));
                    } else {
                        out.extend(inline(&label, ls, pal));
                    }
                    if !url.is_empty() && url != label {
                        out.push(Span::new(format!(" ({url})"), St::dim()));
                    }
                    i = end + 1;
                    continue;
                }
            }
            '<' => {
                if let Some(end) = find(i + 1, &['>']) {
                    let inner: String = chars[i + 1..end].iter().collect();
                    if (inner.starts_with("http://") || inner.starts_with("https://"))
                        && !inner.contains(' ')
                    {
                        flush(&mut buf, &mut out, st);
                        let ls = St {
                            fg: Some(pal.link()),
                            underline: true,
                            ..St::PLAIN
                        };
                        out.push(Span::new(inner, if base.dim { base } else { ls }));
                        i = end + 1;
                        continue;
                    }
                }
            }
            _ => {}
        }
        buf.push(c);
        i += 1;
    }
    flush(&mut buf, &mut out, st);
    out
}

/// Alignment of a table's column.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Align {
    Left,
    Center,
    Right,
}

fn cells(row: &str) -> Vec<String> {
    let t = row.trim();
    let t = t.strip_prefix('|').unwrap_or(t);
    let t = t.strip_suffix('|').unwrap_or(t);
    let mut out = vec![String::new()];
    let mut esc = false;
    let mut tick = false;
    for c in t.chars() {
        match c {
            '\\' if !esc => {
                esc = true;
                continue;
            }
            '`' => tick = !tick,
            '|' if !esc && !tick => {
                out.push(String::new());
                continue;
            }
            _ => {}
        }
        if esc && c != '|' {
            out.last_mut().unwrap().push('\\');
        }
        esc = false;
        out.last_mut().unwrap().push(c);
    }
    out.into_iter().map(|c| c.trim().to_string()).collect()
}

fn separator(cells: &[String]) -> Option<Vec<Align>> {
    cells
        .iter()
        .map(|c| {
            let inner = c.trim_matches(':');
            if !inner.is_empty() && inner.chars().all(|ch| ch == '-') {
                Some(match (c.starts_with(':'), c.ends_with(':')) {
                    (true, true) => Align::Center,
                    (false, true) => Align::Right,
                    _ => Align::Left,
                })
            } else {
                None
            }
        })
        .collect()
}

/// A Markdown table drawn with box lines, its columns fitted to `width`
/// (cells wrap when they must).
fn table(rows: &[String], width: usize, pal: &Palette) -> Vec<String> {
    let mut parsed: Vec<Vec<String>> = rows.iter().map(|r| cells(r)).collect();
    let mut aligns = Vec::new();
    let mut header = false;
    if parsed.len() >= 2
        && let Some(a) = separator(&parsed[1])
    {
        aligns = a;
        parsed.remove(1);
        header = true;
    }
    let n = parsed.iter().map(Vec::len).max().unwrap_or(0);
    if n == 0 {
        return Vec::new();
    }
    for r in &mut parsed {
        r.resize(n, String::new());
    }
    aligns.resize(n, Align::Left);
    let spans: Vec<Vec<Vec<Span>>> = parsed
        .iter()
        .enumerate()
        .map(|(ri, r)| {
            r.iter()
                .map(|c| {
                    let st = if header && ri == 0 {
                        St::PLAIN.bold()
                    } else {
                        St::PLAIN
                    };
                    inline(c, st, pal)
                })
                .collect()
        })
        .collect();
    let cell_w = |c: &[Span]| c.iter().map(|s| s.text.width()).sum::<usize>();
    let mut widths: Vec<usize> = (0..n)
        .map(|i| {
            spans
                .iter()
                .map(|r| cell_w(&r[i]))
                .max()
                .unwrap_or(0)
                .max(1)
        })
        .collect();
    let avail = width.saturating_sub(3 * n + 1).max(n * 3);
    while widths.iter().sum::<usize>() > avail {
        let (i, &m) = widths.iter().enumerate().max_by_key(|(_, w)| **w).unwrap();
        if m <= 3 {
            break;
        }
        widths[i] -= 1;
    }
    let dim = |s: &str| text::paint(s, St::dim(), pal);
    let rule = |l: &str, m: &str, r: &str| {
        let parts: Vec<String> = widths.iter().map(|w| "─".repeat(w + 2)).collect();
        dim(&format!("{l}{}{r}", parts.join(m)))
    };
    let mut out = vec![rule("┌", "┬", "┐")];
    for (ri, row) in spans.iter().enumerate() {
        let wrapped: Vec<Vec<String>> = row
            .iter()
            .enumerate()
            .map(|(i, c)| text::wrap(c, widths[i], &[], &[], pal))
            .collect();
        let height = wrapped.iter().map(Vec::len).max().unwrap_or(1);
        for line in 0..height {
            let mut s = dim("│");
            for (i, w) in wrapped.iter().enumerate() {
                let cell = w.get(line).cloned().unwrap_or_default();
                let gap = widths[i].saturating_sub(text::width(&cell));
                let (l, r) = match aligns[i] {
                    Align::Left => (0, gap),
                    Align::Right => (gap, 0),
                    Align::Center => (gap / 2, gap - gap / 2),
                };
                s.push_str(&format!(" {}{cell}{} ", " ".repeat(l), " ".repeat(r)));
                s.push_str(&dim("│"));
            }
            out.push(s);
        }
        if header && ri == 0 && spans.len() > 1 {
            out.push(rule("├", "┼", "┤"));
        }
    }
    out.push(rule("└", "┴", "┘"));
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use cloak_reqwest::style::Colors;

    fn plain() -> Palette {
        Palette::new(Colors::None, false)
    }

    fn md(src: &str, width: usize) -> Vec<String> {
        let mut m = Markdown::new(plain(), width);
        let mut out = m.push(src);
        out.extend(m.finish());
        out
    }

    #[test]
    fn blocks() {
        let out = md(
            "# Title\n\nSome *text* with `code`, **bold** and a [link](https://example.com).\n\n- one\n  - nested\n1. first\n- [ ] todo\n- [x] done\n> quoted\n---\n",
            80,
        );
        assert_eq!(
            out,
            vec![
                "Title",
                "",
                "Some text with code, bold and a link (https://example.com).",
                "",
                "• one",
                "  ◦ nested",
                "1. first",
                "□ todo",
                "✓ done",
                "│ quoted",
                &"─".repeat(60),
            ]
        );
    }

    #[test]
    fn wraps_prose_but_not_code() {
        let out = md(
            "- a list item that is long enough to wrap around\n```rust\nlet a_very_long_line_of_code = \"that must not wrap at all, ever\";\n```\n",
            24,
        );
        assert_eq!(
            out,
            vec![
                "• a list item that is",
                "  long enough to wrap",
                "  around",
                "  rust",
                "  let a_very_long_line_of_code = \"that must not wrap at all, ever\";",
            ]
        );
    }

    #[test]
    fn streams_by_line_with_a_live_tail() {
        let mut m = Markdown::new(plain(), 80);
        assert!(m.push("Hello **wor").is_empty());
        assert_eq!(m.live(), vec!["Hello **wor"]);
        assert_eq!(m.push("ld** and\nmore"), vec!["Hello world and"]);
        assert_eq!(m.live(), vec!["more"]);
        assert_eq!(m.finish(), vec!["more"]);
        assert!(!m.has_pending());
    }

    #[test]
    fn tables() {
        let out = md(
            "| Name | Size |\n|:-----|-----:|\n| a.rs | 10 |\n| `b|c` | 2000 |\nafter\n",
            80,
        );
        assert_eq!(
            out,
            vec![
                "┌──────┬──────┐",
                "│ Name │ Size │",
                "├──────┼──────┤",
                "│ a.rs │   10 │",
                "│ b|c  │ 2000 │",
                "└──────┴──────┘",
                "after",
            ]
        );
        // Too wide: cells wrap inside their columns.
        let out = md("| a | b |\n|---|---|\n| one two three four | x |\n", 16);
        assert!(out.iter().all(|l| text::width(l) <= 16), "{out:#?}");
        // While streaming, the table so far is shown live.
        let mut m = Markdown::new(plain(), 80);
        m.push("| a | b |\n|---|---|\n| 1 |");
        assert_eq!(m.live().len(), 5);
    }

    #[test]
    fn inline_edges() {
        let s = |t: &str| text::render(&inline(t, St::PLAIN, &plain()), &plain());
        assert_eq!(s("snake_case_name stays"), "snake_case_name stays");
        assert_eq!(s("2 * 3 * 4"), "2 * 3 * 4");
        assert_eq!(s("a `b"), "a `b");
        assert_eq!(s("``a ` b``"), "a ` b");
        assert_eq!(s(r"\*not italic\*"), "*not italic*");
        assert_eq!(s("~~gone~~"), "gone");
        assert_eq!(s("see <https://x.org>"), "see https://x.org");
        assert_eq!(s("![logo](a.png)"), "[image: logo] (a.png)");
        // Never a terminal hyperlink: the address is text.
        let c = Palette::new(Colors::True, false);
        let r = text::render(&inline("[x](https://e.com)", St::PLAIN, &c), &c);
        assert!(!r.contains("\x1b]8;"), "{r:?}");
    }

    #[test]
    fn coloured_code() {
        let mut m = Markdown::new(Palette::new(Colors::True, false), 80);
        let out = m.push("```rust\nlet x = 1;\n```\n");
        assert_eq!(out.len(), 2);
        assert!(out[1].contains("\x1b[38;2;"), "{:?}", out[1]);
        let mut m = Markdown::muted(Palette::new(Colors::True, false), 80);
        let out = m.push("thinking **hard**\n");
        assert!(out[0].contains("\x1b[3"), "{:?}", out[0]);
    }
}
