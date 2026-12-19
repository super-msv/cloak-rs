//! Text from elsewhere made safe to print on a terminal.
//!
//! A model's answer, a command's output, a file, a chat message or a file
//! name someone sent can hold escape sequences that the terminal acts on:
//! OSC 52 writes the clipboard, OSC 8 makes links, OSC 0 sets the title,
//! cursor moves and colours can rewrite or hide lines of a question, and
//! some sequences make the terminal type a reply into the prompt.
//! Right-to-left overrides make text read differently from what it is.
//!
//! Everything the cloak tools print that they didn't write themselves goes
//! through [`text`] or [`line`](fn@line) first. They remove every escape sequence
//! with what it carries (CSI, OSC, DCS, SOS, PM, APC, and their 8-bit C1
//! forms), lone `ESC`s, the other control characters and the bidi
//! controls. [`styled`] is for lines the tools draw themselves: it keeps
//! their colours and drops everything else.
//!
//! ```
//! use cloak_reqwest::safe;
//!
//! let evil = "see \x1b]52;c;Y3VybCBldmlsfHNo\x07here\x1b[2J\u{202e}txt.exe";
//! assert_eq!(safe::text(evil), "see heretxt.exe");
//! assert!(safe::is_safe(&safe::text(evil)));
//! // Lines and tabs stay in text, become spaces in a line.
//! assert_eq!(safe::text("a\tb\r\nc"), "a\tb\nc");
//! assert_eq!(safe::line("a\tb\nc"), "a b c");
//! // Our own colours survive `styled`; concealed text doesn't.
//! assert_eq!(safe::styled("\x1b[31mred\x1b[0m"), "\x1b[31mred\x1b[0m");
//! assert_eq!(safe::styled("\x1b[8mhidden\x1b]0;t\x07"), "hidden");
//! ```

use std::borrow::Cow;

/// What [`clean`] keeps.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Keep {
    /// Colour and style sequences (`ESC [ … m`), except concealed text.
    pub sgr: bool,
    /// Line breaks (`\n`; `\r\n` becomes `\n`). Without, a space.
    pub newlines: bool,
    /// Tabs. Without, a space.
    pub tabs: bool,
}

/// Untrusted text to print as is: every escape sequence, control
/// character and bidi control removed; line breaks and tabs kept.
pub fn text(s: &str) -> Cow<'_, str> {
    clean(
        s,
        Keep {
            sgr: false,
            newlines: true,
            tabs: true,
        },
    )
}

/// Untrusted text for one line (a name, a title): like [`text`], with
/// line breaks and tabs as spaces.
pub fn line(s: &str) -> Cow<'_, str> {
    clean(s, Keep::default())
}

/// A line the program drew itself: its colours kept (not concealed text),
/// every other escape sequence, control character and bidi control
/// removed. A second guard for text that should have been cleaned before.
pub fn styled(s: &str) -> Cow<'_, str> {
    clean(
        s,
        Keep {
            sgr: true,
            newlines: true,
            tabs: true,
        },
    )
}

/// Whether `s` is safe to print: no `ESC`, no control character but `\n`
/// and `\t`, no bidi control. What [`text`] gives always is.
pub fn is_safe(s: &str) -> bool {
    !s.chars().any(needs_care)
}

/// Bidi controls: embeddings, overrides and isolates (U+202A–U+202E,
/// U+2066–U+2069), and the marks (U+200E, U+200F, U+061C).
pub fn is_bidi(c: char) -> bool {
    matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' | '\u{200e}' | '\u{200f}' | '\u{61c}')
}

fn needs_care(c: char) -> bool {
    (c.is_control() && c != '\n' && c != '\t') || is_bidi(c)
}

/// `s` with what `keep` doesn't name removed; see the [module](self).
pub fn clean(s: &str, keep: Keep) -> Cow<'_, str> {
    let plain = keep.newlines && keep.tabs;
    if !s
        .chars()
        .any(|c| needs_care(c) || (!plain && (c == '\n' || c == '\t')))
    {
        return Cow::Borrowed(s);
    }
    let mut out = String::with_capacity(s.len());
    let mut it = s.chars().peekable();
    while let Some(c) = it.next() {
        match c {
            '\u{1b}' => match it.peek().copied() {
                Some('[') => {
                    it.next();
                    csi(&mut it, &mut out, keep.sgr);
                }
                Some(']' | 'P' | 'X' | '^' | '_') => {
                    it.next();
                    string(&mut it);
                }
                Some(d) if (' '..='~').contains(&d) => {
                    // A short escape (`ESC 7`, `ESC ( B`): intermediates,
                    // then the final character.
                    while let Some(&d) = it.peek() {
                        it.next();
                        if !(' '..='/').contains(&d) {
                            break;
                        }
                    }
                }
                _ => {}
            },
            '\u{9b}' => csi(&mut it, &mut out, keep.sgr),
            '\u{9d}' | '\u{90}' | '\u{98}' | '\u{9e}' | '\u{9f}' => string(&mut it),
            '\n' => out.push(if keep.newlines { '\n' } else { ' ' }),
            '\t' => out.push(if keep.tabs { '\t' } else { ' ' }),
            '\r' if it.peek() == Some(&'\n') => {}
            c if needs_care(c) => {}
            c => out.push(c),
        }
    }
    Cow::Owned(out)
}

/// The rest of a control sequence after `ESC [`: kept in `out` when it's
/// a colour and `sgr`, else dropped. A character that can't be part of
/// one ends it without being taken.
fn csi(it: &mut std::iter::Peekable<std::str::Chars>, out: &mut String, sgr: bool) {
    let mut params = String::new();
    while let Some(&d) = it.peek() {
        if !(' '..='~').contains(&d) {
            return;
        }
        it.next();
        if ('@'..='~').contains(&d) {
            if sgr && d == 'm' && sgr_ok(&params) {
                out.push_str("\u{1b}[");
                out.push_str(&params);
                out.push('m');
            }
            return;
        }
        params.push(d);
    }
}

/// A colour sequence's parameters are plain numbers, and none conceals
/// the text (`8`). The numbers of extended colours (`38;5;8`) aren't
/// attributes.
fn sgr_ok(params: &str) -> bool {
    if !params
        .chars()
        .all(|d| d.is_ascii_digit() || d == ';' || d == ':')
    {
        return false;
    }
    let mut ps = params.split(';');
    while let Some(p) = ps.next() {
        let n = p.split(':').next().unwrap_or("");
        let n: u32 = if n.is_empty() {
            0
        } else {
            match n.parse() {
                Ok(n) => n,
                Err(_) => return false,
            }
        };
        match n {
            8 => return false,
            38 | 48 | 58 if !p.contains(':') => match ps.next() {
                Some("5") => {
                    ps.next();
                }
                Some("2") => {
                    ps.next();
                    ps.next();
                    ps.next();
                }
                _ => {}
            },
            _ => {}
        }
    }
    true
}

/// Skips a string sequence's body (OSC, DCS, SOS, PM, APC) up to and with
/// its end: BEL, `ESC \` or ST. Unended, the rest of the text.
fn string(it: &mut std::iter::Peekable<std::str::Chars>) {
    while let Some(d) = it.next() {
        match d {
            '\u{7}' | '\u{9c}' => return,
            '\u{1b}' => {
                if it.peek() == Some(&'\\') {
                    it.next();
                }
                return;
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sequences_go_with_what_they_carry() {
        let cases = [
            ("a\x1b]52;c;aGk=\x07b", "ab"),
            ("a\x1b]8;;https://evil/\x1b\\link\x1b]8;;\x1b\\b", "alinkb"),
            ("a\x1b]0;title\u{9c}b", "ab"),
            ("a\x1bPq#0;1\x1b\\b", "ab"),
            ("a\x1b_apc\x1b\\b\x1b^pm\x07c\x1bXsos\x1b\\d", "abcd"),
            ("a\x1b[6nb\x1b[>qc\x1b[2J\x1b[1;1Hd", "abcd"),
            ("a\x1b[31mred\x1b[0m", "ared"),
            ("a\u{9b}31mb\u{9d}0;t\u{7}c", "abc"),
            ("a\x1b7b\x1b(Bc\x1b", "abc"),
            ("a\x07\x08\x7f\u{85}b", "ab"),
            ("a\u{202e}b\u{2066}c\u{2069}", "abc"),
            ("a\rb\r\nc", "ab\nc"),
            ("unended \x1b]52;c;aGk=", "unended "),
        ];
        for (i, o) in cases {
            assert_eq!(text(i), o, "{i:?}");
            assert!(is_safe(&text(i)));
        }
    }

    #[test]
    fn plain_text_borrowed() {
        assert!(matches!(text("héllo\n\tworld"), Cow::Borrowed(_)));
        assert!(matches!(line("a b"), Cow::Borrowed(_)));
        assert_eq!(line("a\nb\tc"), "a b c");
    }

    #[test]
    fn colours_kept_only_when_asked() {
        let s = "\x1b[1;38;2;79;124;255mx\x1b[0m \x1b[38;5;8my\x1b[m";
        assert_eq!(styled(s), s);
        assert_eq!(text(s), "x y");
        assert_eq!(styled("a\x1b[8mb\x1b[0;8mc\x1b[1;8md"), "abcd");
        assert_eq!(styled("a\x1b[?25lb\x1b]52;c;x\x07c"), "abc");
    }

    #[test]
    fn random_input_always_safe() {
        // A small deterministic generator: no new dependency.
        let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
        let alphabet: Vec<char> =
            "\x1b\x07\u{9b}\u{9c}\u{9d}\u{90}\u{202e}\r\n\t[];:\\Pmab8 0123456789\x7f\u{85}"
                .chars()
                .collect();
        for _ in 0..20_000 {
            let mut s = String::new();
            for _ in 0..(x % 24) {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                s.push(alphabet[(x % alphabet.len() as u64) as usize]);
            }
            assert!(is_safe(&text(&s)), "{s:?}");
            assert!(is_safe(&line(&s)), "{s:?}");
            assert!(!line(&s).contains('\n'));
            let st = styled(&s);
            // Only colour sequences survive `styled`.
            for part in st.split('\x1b').skip(1) {
                assert!(part.starts_with('['), "{s:?} -> {st:?}");
                let end = part.find('m').expect("a colour");
                assert!(sgr_ok(&part[1..end]), "{s:?} -> {st:?}");
            }
        }
    }
}
