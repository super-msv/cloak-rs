//! `/copy`: the last answer to the clipboard, through the terminal
//! (OSC 52), credentials redacted. Never through a clipboard program
//! (xclip, wl-copy, pbcopy): nothing else is started, and nothing but
//! the terminal sees the text. Where the terminal can't take it (not a
//! terminal, `TERM=dumb`, one known not to, or too long), it says so and
//! how else to get the text.

use super::{Command, Cx, Flow};
use crate::model::Role;
use crate::ui::text::{St, paint};

/// `/copy`.
pub const COPY: Command = Command {
    name: "copy",
    aliases: &[],
    help: "copy the last answer to the clipboard (through the terminal)",
    args: None,
    run: |cx, _| Box::pin(run(cx)),
};

/// The most text sent: terminals drop longer OSC 52 sequences (many cap
/// them around 100 kB of base64).
pub const MAX_BYTES: usize = 74_000;

/// Base64 (standard, padded).
pub fn base64(bytes: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for c in bytes.chunks(3) {
        let n = (u32::from(c[0]) << 16)
            | (u32::from(*c.get(1).unwrap_or(&0)) << 8)
            | u32::from(*c.get(2).unwrap_or(&0));
        for i in 0..4 {
            if i <= c.len() {
                out.push(T[(n >> (18 - 6 * i) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// Why this terminal can't take the clipboard, if it can't. `term`,
/// `program`: `$TERM`, `$TERM_PROGRAM`; `tty`: output is a terminal.
pub fn unsupported(tty: bool, term: &str, program: &str) -> Option<&'static str> {
    if !tty {
        return Some("the output isn't a terminal");
    }
    if term == "dumb" || term.is_empty() {
        return Some("this terminal (TERM=dumb) can't take it");
    }
    if term == "linux" {
        return Some("the Linux console can't take it");
    }
    if program == "Apple_Terminal" {
        return Some("Terminal.app doesn't let programs set the clipboard");
    }
    None
}

/// The OSC 52 sequence that puts `text` on the clipboard, wrapped for
/// tmux or screen when inside one.
pub fn osc52(text: &str, tmux: bool, screen: bool) -> String {
    let seq = format!("\x1b]52;c;{}\x07", base64(text.as_bytes()));
    if tmux {
        format!("\x1bPtmux;{}\x1b\\", seq.replace('\x1b', "\x1b\x1b"))
    } else if screen {
        format!("\x1bP{seq}\x1b\\")
    } else {
        seq
    }
}

/// Why this terminal can't take the clipboard now, if it can't.
pub fn refused() -> Option<&'static str> {
    let env = |k: &str| std::env::var(k).unwrap_or_default();
    let tty = std::io::IsTerminal::is_terminal(&std::io::stdout());
    unsupported(tty, &env("TERM"), &env("TERM_PROGRAM"))
}

/// Puts `text` on the clipboard through the terminal (check
/// [`refused`] and [`MAX_BYTES`] first).
pub fn put(ui: &mut crate::ui::state::Ui, text: &str) {
    let env = |k: &str| std::env::var(k).unwrap_or_default();
    let seq = osc52(
        text,
        !env("TMUX").is_empty(),
        env("TERM").starts_with("screen") && env("TMUX").is_empty(),
    );
    ui.screen.write_raw(seq.as_bytes());
}

async fn run(cx: Cx<'_>) -> Flow {
    let Cx { app, ui, .. } = cx;
    let Some(answer) = app
        .agent
        .session
        .messages
        .iter()
        .rev()
        .find(|m| m.role == Role::Assistant && !m.text().trim().is_empty())
        .map(|m| m.text())
    else {
        ui.error("there's no answer to copy yet");
        return Flow::Continue;
    };
    let scrub = super::export::scrubber(app);
    let text = scrub(answer.trim());
    let pal = ui.pal;
    if let Some(why) = refused() {
        ui.say(vec![
            format!("Couldn't copy: {why}."),
            paint(
                "Select the answer in the scrollback instead, or /export saves the conversation \
                 to a file.",
                St::dim(),
                &pal,
            ),
        ]);
        return Flow::Continue;
    }
    if text.len() > MAX_BYTES {
        ui.say(vec![format!(
            "The answer is too long for the terminal's clipboard ({} kB, at most {} kB): /export \
             saves it to a file.",
            text.len() / 1000,
            MAX_BYTES / 1000
        )]);
        return Flow::Continue;
    }
    put(ui, &text);
    let lines = text.lines().count().max(1);
    ui.say(vec![
        format!(
            "{} Copied the last answer ({lines} line{}, {} characters) through the terminal.",
            paint("✓", St::fg(pal.ok()), &pal),
            if lines == 1 { "" } else { "s" },
            text.chars().count()
        ),
        paint(
            "Not there? The terminal doesn't allow it (OSC 52): turn it on in its settings.",
            St::dim(),
            &pal,
        ),
    ]);
    Flow::Continue
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_matches() {
        assert_eq!(base64(b""), "");
        assert_eq!(base64(b"f"), "Zg==");
        assert_eq!(base64(b"fo"), "Zm8=");
        assert_eq!(base64(b"foo"), "Zm9v");
        assert_eq!(base64(b"hello, world"), "aGVsbG8sIHdvcmxk");
        assert_eq!(base64("é".as_bytes()), "w6k=");
    }

    #[test]
    fn sequences() {
        assert_eq!(osc52("hi", false, false), "\x1b]52;c;aGk=\x07");
        assert_eq!(
            osc52("hi", true, false),
            "\x1bPtmux;\x1b\x1b]52;c;aGk=\x07\x1b\\"
        );
        assert_eq!(osc52("hi", false, true), "\x1bP\x1b]52;c;aGk=\x07\x1b\\");
    }

    #[test]
    fn where_it_cant() {
        assert!(unsupported(false, "xterm-256color", "").is_some());
        assert!(unsupported(true, "dumb", "").is_some());
        assert!(unsupported(true, "xterm", "Apple_Terminal").is_some());
        assert!(unsupported(true, "xterm-kitty", "").is_none());
    }
}
