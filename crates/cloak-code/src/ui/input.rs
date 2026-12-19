//! Where input comes from: terminal events (keys, pastes, resizes), or
//! whole lines on a dumb terminal.

use std::sync::Mutex;
use std::time::{Duration, Instant};

use base64::Engine;
use crossterm::event::{Event, EventStream, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use futures_util::StreamExt;
use tokio::io::{AsyncBufReadExt, BufReader, Lines, Stdin};

/// When the terminal was asked for its clipboard (OSC 52), while its
/// answer is awaited.
static CLIPBOARD: Mutex<Option<Instant>> = Mutex::new(None);
/// How long a terminal has to answer.
const CLIPBOARD_WAIT: Duration = Duration::from_millis(1500);

/// Asks the terminal for its clipboard's text (OSC 52; terminals that
/// don't share it never answer). The answer comes back from
/// [`Keys::next`] as a paste, or [`In::NoClipboard`]. Nothing else (no
/// clipboard program or daemon) is asked.
pub fn ask_clipboard(out: &mut super::term::Screen) {
    *CLIPBOARD.lock().unwrap() = Some(Instant::now());
    out.write_raw(b"\x1b]52;c;?\x07");
}

/// Takes a focus event (true) for notifications; others aren't.
fn focus(e: &Event) -> bool {
    match e {
        Event::FocusGained => super::notify::set_focus(true),
        Event::FocusLost => super::notify::set_focus(false),
        _ => return false,
    }
    true
}

/// The clipboard's text in an OSC 52 answer's body (`52;c;BASE64`).
fn clipboard_text(body: &str) -> Option<String> {
    let b64 = body.strip_prefix("52;")?.split_once(';')?.1;
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(b64.trim())
        .ok()?;
    String::from_utf8(bytes).ok().filter(|t| !t.is_empty())
}

/// Where keys come from: the terminal, or lines on a dumb terminal.
pub enum Keys {
    /// The terminal, in raw mode.
    Term(EventStream),
    /// Lines from stdin.
    Lines(Lines<BufReader<Stdin>>),
    /// Nothing, ever (tests: nobody at the keyboard).
    #[cfg(test)]
    Idle,
}

/// One input.
pub enum In {
    /// A terminal event.
    Ev(Event),
    /// A line (dumb terminal).
    Line(String),
    /// Ctrl+C as a signal (dumb terminal).
    CtrlC,
    /// The input ended.
    Eof,
    /// The terminal didn't share its clipboard (ctrl+v).
    NoClipboard,
}

impl Keys {
    /// Keys from the terminal (`fancy`), else lines from stdin.
    pub fn new(fancy: bool) -> Keys {
        if fancy {
            Keys::Term(EventStream::new())
        } else {
            Keys::Lines(BufReader::new(tokio::io::stdin()).lines())
        }
    }

    /// The next input.
    pub async fn next(&mut self) -> In {
        match self {
            // SIGTERM or SIGHUP ends the input, so the session saves and
            // leaves (and the terminal is put back).
            Keys::Term(s) => {
                let asked = *CLIPBOARD.lock().unwrap();
                let Some(at) = asked else {
                    loop {
                        let e = tokio::select! {
                            e = s.next() => match e {
                                Some(Ok(e)) => e,
                                _ => return In::Eof,
                            },
                            _ = super::term::quitting() => return In::Eof,
                        };
                        if !focus(&e) {
                            return In::Ev(e);
                        }
                    }
                };
                // Awaiting the clipboard: the answer comes in as keys
                // (alt+], the body, then BEL or alt+\\).
                let deadline = tokio::time::Instant::from_std(at + CLIPBOARD_WAIT);
                let mut body: Option<String> = None;
                loop {
                    let e = tokio::select! {
                        e = s.next() => e,
                        _ = tokio::time::sleep_until(deadline), if body.is_none() => {
                            *CLIPBOARD.lock().unwrap() = None;
                            return In::NoClipboard;
                        }
                        _ = super::term::quitting() => return In::Eof,
                    };
                    let Some(Ok(e)) = e else {
                        return In::Eof;
                    };
                    if focus(&e) {
                        continue;
                    }
                    let key = match &e {
                        Event::Key(k) if k.kind != KeyEventKind::Release => *k,
                        Event::Key(_) => continue,
                        _ if body.is_some() => continue,
                        _ => return In::Ev(e),
                    };
                    match (&mut body, key) {
                        (
                            None,
                            KeyEvent {
                                code: KeyCode::Char(']'),
                                modifiers: KeyModifiers::ALT,
                                ..
                            },
                        ) => body = Some(String::new()),
                        (None, _) => return In::Ev(e),
                        (Some(b), k) => match k.code {
                            KeyCode::Char('g') if k.modifiers.contains(KeyModifiers::CONTROL) => {
                                *CLIPBOARD.lock().unwrap() = None;
                                return match clipboard_text(b) {
                                    Some(t) => In::Ev(Event::Paste(t)),
                                    None => In::NoClipboard,
                                };
                            }
                            KeyCode::Char('\\') if k.modifiers.contains(KeyModifiers::ALT) => {
                                *CLIPBOARD.lock().unwrap() = None;
                                return match clipboard_text(b) {
                                    Some(t) => In::Ev(Event::Paste(t)),
                                    None => In::NoClipboard,
                                };
                            }
                            KeyCode::Char(c) => b.push(c),
                            _ => {}
                        },
                    }
                }
            }
            Keys::Lines(l) => {
                tokio::select! {
                    line = l.next_line() => match line {
                        Ok(Some(s)) => In::Line(s),
                        _ => In::Eof,
                    },
                    // In raw mode ctrl+c is a key; with lines it's a signal.
                    _ = tokio::signal::ctrl_c() => In::CtrlC,
                }
            }
            #[cfg(test)]
            Keys::Idle => std::future::pending().await,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clipboard_answers() {
        assert_eq!(
            clipboard_text("52;c;L3RtcC9zaG90LnBuZw=="),
            Some("/tmp/shot.png".into())
        );
        assert_eq!(clipboard_text("52;c;"), None);
        assert_eq!(clipboard_text("52;c;!!"), None);
        assert_eq!(clipboard_text("8;;x"), None);
    }
}
