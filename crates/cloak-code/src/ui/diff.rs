//! Unified diffs (from edits and writes) for the terminal: line numbers,
//! added lines green and removed ones red (with a faint background on
//! 24-bit terminals), unchanged lines far from a change collapsed to `⋮`,
//! and long diffs cut with a count of what's left.

use super::text::{self, St};
use super::theme::Palette;

/// Lines added and removed.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stats {
    /// Added.
    pub added: usize,
    /// Removed.
    pub removed: usize,
}

impl Stats {
    /// `+3 −1`, coloured.
    pub fn label(&self, pal: &Palette) -> String {
        let mut v = Vec::new();
        if self.added > 0 {
            v.push(text::tinted(&format!("+{}", self.added), pal.ok(), pal));
        }
        if self.removed > 0 {
            v.push(text::tinted(
                &format!("−{}", self.removed),
                pal.block(),
                pal,
            ));
        }
        v.join(" ")
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Kind {
    Same,
    Added,
    Removed,
    Gap,
}

/// Counts what a diff adds and removes.
pub fn stats(diff: &str) -> Stats {
    let mut s = Stats::default();
    for l in diff.lines() {
        if l.starts_with("+++") || l.starts_with("---") {
            continue;
        }
        if l.starts_with('+') {
            s.added += 1;
        } else if l.starts_with('-') {
            s.removed += 1;
        }
    }
    s
}

/// The numbers in `@@ -a,b +c,d @@`.
fn hunk(l: &str) -> Option<(usize, usize)> {
    let mut parts = l.split_whitespace().skip(1);
    let old = parts.next()?.strip_prefix('-')?;
    let new = parts.next()?.strip_prefix('+')?;
    let first = |s: &str| s.split(',').next()?.parse::<usize>().ok();
    Some((first(old)?, first(new)?))
}

/// How many unchanged lines to keep next to a change.
const CONTEXT: usize = 2;

/// The diff's lines, at most `max` of them (`0`: all), each at most
/// `width` columns.
pub fn render(diff: &str, pal: &Palette, width: usize, max: usize) -> Vec<String> {
    // (kind, line number, text)
    let mut rows: Vec<(Kind, usize, String)> = Vec::new();
    let (mut old, mut new) = (0usize, 0usize);
    let mut hunk_rows: Vec<(Kind, usize, String)> = Vec::new();
    let flush = |hunk_rows: &mut Vec<(Kind, usize, String)>, rows: &mut Vec<_>| {
        if hunk_rows.is_empty() {
            return;
        }
        let near = |i: usize| {
            let lo = i.saturating_sub(CONTEXT);
            let hi = (i + CONTEXT).min(hunk_rows.len() - 1);
            (lo..=hi).any(|j| hunk_rows[j].0 != Kind::Same)
        };
        if !rows.is_empty() {
            rows.push((Kind::Gap, 0, String::new()));
        }
        let mut hidden = false;
        for (i, r) in hunk_rows.iter().enumerate() {
            if r.0 == Kind::Same && !near(i) {
                hidden = true;
                continue;
            }
            if hidden
                && rows
                    .last()
                    .is_some_and(|l: &(Kind, usize, String)| l.0 != Kind::Gap)
            {
                rows.push((Kind::Gap, 0, String::new()));
            }
            hidden = false;
            rows.push(r.clone());
        }
        hunk_rows.clear();
    };
    for l in diff.lines() {
        if l.starts_with("+++ ") || l.starts_with("--- ") || l.starts_with("diff ") {
            continue;
        }
        if l.starts_with("@@") {
            flush(&mut hunk_rows, &mut rows);
            if let Some((o, n)) = hunk(l) {
                (old, new) = (o, n);
            }
            continue;
        }
        let body = l.get(1..).unwrap_or("").replace('\t', "    ");
        match l.chars().next() {
            Some('+') => {
                hunk_rows.push((Kind::Added, new, body));
                new += 1;
            }
            Some('-') => {
                hunk_rows.push((Kind::Removed, old, body));
                old += 1;
            }
            Some('\\') => {}
            _ => {
                hunk_rows.push((Kind::Same, new, body));
                old += 1;
                new += 1;
            }
        }
    }
    flush(&mut hunk_rows, &mut rows);
    let nw = rows
        .iter()
        .map(|r| r.1)
        .max()
        .unwrap_or(1)
        .to_string()
        .len();
    let total = rows.len();
    let shown = if max > 0 && total > max {
        max - 1
    } else {
        total
    };
    let mut out: Vec<String> = rows
        .iter()
        .take(shown)
        .map(|(kind, n, body)| {
            let num = format!("{n:>nw$}");
            let room = width.saturating_sub(nw + 3).max(4);
            let body = text::truncate(body, room);
            match kind {
                Kind::Gap => text::paint(&format!("{:>nw$}", "⋮"), St::dim(), pal),
                Kind::Same => text::paint(&format!("{num}   {body}"), St::dim(), pal),
                Kind::Added | Kind::Removed => {
                    let (sign, fg, bg) = if *kind == Kind::Added {
                        ("+", pal.ok(), pal.added_bg())
                    } else {
                        ("-", pal.block(), pal.removed_bg())
                    };
                    let mut line = format!(" {sign} {body}");
                    // A background runs to the edge.
                    if pal.background(bg).is_some() {
                        line = text::pad(&line, room + 2);
                    }
                    let st = St {
                        fg: Some(fg),
                        bg: Some(bg),
                        ..St::PLAIN
                    };
                    format!(
                        "{}{}",
                        text::paint(&num, St::dim(), pal),
                        text::paint(&line, st, pal)
                    )
                }
            }
        })
        .collect();
    if shown < total {
        out.push(text::paint(
            &format!("… {} more lines (ctrl+o shows all)", total - shown),
            St::dim(),
            pal,
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use cloak_reqwest::style::Colors;

    fn plain() -> Palette {
        Palette::new(Colors::None, false)
    }

    #[test]
    fn numbers_and_colours() {
        let before = "a\nb\nc\nd\ne\nf\ng\nh\ni\nj\n";
        let after = "a\nb\nc\nd\nE\nf\ng\nh\ni\nj\nk\n";
        let d = crate::tools::fs::diff("x.txt", before, after);
        assert_eq!(
            stats(&d),
            Stats {
                added: 2,
                removed: 1
            }
        );
        let out = render(&d, &plain(), 80, 0);
        assert_eq!(
            out,
            vec![
                " 3   c", " 4   d", " 5 - e", " 5 + E", " 6   f", " 7   g", " ⋮", " 9   i",
                "10   j", "11 + k",
            ]
        );
        let c = Palette::new(Colors::True, false);
        let coloured = render(&d, &c, 80, 0);
        assert!(coloured[3].contains("\x1b[48;2;"), "{:?}", coloured[3]);
        assert_eq!(text::strip_ansi(&coloured[3]).trim_end(), " 5 + E");
    }

    #[test]
    fn truncates_with_a_count() {
        let after: String = (0..100).map(|i| format!("line {i}\n")).collect();
        let d = crate::tools::fs::diff("new.txt", "", &after);
        let out = render(&d, &plain(), 80, 10);
        assert_eq!(out.len(), 10);
        assert_eq!(out[0], "  1 + line 0");
        assert_eq!(out[9], "… 91 more lines (ctrl+o shows all)");
        // Long lines are cut, not wrapped.
        let d = crate::tools::fs::diff("w.txt", "", &format!("{}\n", "x".repeat(200)));
        let out = render(&d, &plain(), 40, 0);
        assert!(text::width(&out[0]) <= 40, "{}", out[0]);
    }

    #[test]
    fn label() {
        assert_eq!(
            Stats {
                added: 3,
                removed: 1
            }
            .label(&plain()),
            "+3 −1"
        );
    }
}
