//! Notifications: when a turn ends, or a question waits, and you aren't
//! looking at the terminal, it says so: the terminal's bell, its own
//! notification (OSC 9 or OSC 777), or the system's (`notify-send`,
//! `osascript`, a Windows toast) if `[notify] method = "system"`.
//!
//! Whether you're looking: terminals that report focus say so (focus
//! events, turned on with the raw mode); elsewhere a turn notifies once
//! it has run `[notify] after` seconds (30).
//!
//! What it says is generic: "cloak code: done", "cloak code: needs your
//! answer". Desktop notifications are logged by the system and shown on
//! lock screens, so the prompt, the answer, file names and the question
//! stay out of them unless `[notify] detail = true`. `Notification`
//! hooks fire as well.

use std::io::IsTerminal;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU8, Ordering};
use std::time::Duration;

use crate::config::NotifyConfig;

use super::state::Ui;

/// Whether the terminal has the focus: 0 unknown (no focus events yet),
/// 1 yes, 2 no.
static FOCUS: AtomicU8 = AtomicU8::new(0);

/// The settings, from `[notify]` (set when the session starts).
static SETTINGS: Mutex<Option<NotifyConfig>> = Mutex::new(None);

/// Takes `[notify]`.
pub fn configure(c: &NotifyConfig) {
    *SETTINGS.lock().unwrap() = Some(c.clone());
}

fn settings() -> NotifyConfig {
    #[cfg(test)]
    if let Some((_, c)) = TEST.with(|t| t.borrow().clone()) {
        return c;
    }
    SETTINGS.lock().unwrap().clone().unwrap_or_default()
}

// Tests set focus and settings for their own thread only: the others,
// running at once, see none.
#[cfg(test)]
thread_local! {
    static TEST: std::cell::RefCell<Option<(Option<bool>, NotifyConfig)>> =
        const { std::cell::RefCell::new(None) };
}

/// For tests: this thread's focus and settings.
#[cfg(test)]
pub fn test_set(focus: Option<bool>, c: NotifyConfig) {
    TEST.with(|t| *t.borrow_mut() = Some((focus, c)));
}

/// The terminal said it gained (true) or lost the focus.
pub fn set_focus(focused: bool) {
    FOCUS.store(if focused { 1 } else { 2 }, Ordering::Relaxed);
}

/// Whether the terminal has the focus, if it said.
pub fn focus() -> Option<bool> {
    #[cfg(test)]
    if let Some((f, _)) = TEST.with(|t| t.borrow().clone()) {
        return f;
    }
    match FOCUS.load(Ordering::Relaxed) {
        1 => Some(true),
        2 => Some(false),
        _ => None,
    }
}

/// How a notification is given.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Method {
    /// The bell (`BEL`): most terminals flash or mark the tab.
    Bell,
    /// OSC 9 (iTerm2, WezTerm, Ghostty, kitty, Windows Terminal).
    Osc9,
    /// OSC 777 (foot, rxvt-unicode, Ghostty, WezTerm).
    Osc777,
    /// The system's: `notify-send`, `osascript` or a Windows toast.
    System,
    /// None.
    Off,
}

impl Method {
    /// From `[notify] method`, the terminal found in `env` for `auto`.
    pub fn resolve(setting: &str, env: &dyn Fn(&str) -> Option<String>) -> Method {
        match setting.trim().to_ascii_lowercase().as_str() {
            "off" | "none" | "false" => Method::Off,
            "bell" => Method::Bell,
            "system" => Method::System,
            "osc" | "osc9" => match auto(env) {
                Method::Osc777 => Method::Osc777,
                _ => Method::Osc9,
            },
            "osc777" => Method::Osc777,
            _ => auto(env),
        }
    }
}

/// The terminal's own notification where it has one, else the bell.
fn auto(env: &dyn Fn(&str) -> Option<String>) -> Method {
    let program = env("TERM_PROGRAM").unwrap_or_default();
    let term = env("TERM").unwrap_or_default();
    if matches!(program.as_str(), "iTerm.app" | "WezTerm" | "ghostty")
        || term == "xterm-kitty"
        || term == "xterm-ghostty"
        || env("WT_SESSION").is_some()
    {
        Method::Osc9
    } else if term.starts_with("foot") || term.starts_with("rxvt-unicode") {
        Method::Osc777
    } else {
        Method::Bell
    }
}

/// What it's about.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum What {
    /// A turn ended; the start of the answer.
    Done(String),
    /// A question waits; what it asks.
    Question(String),
}

/// The notification's title and text. Generic unless `detail`: never the
/// prompt, the answer, a file or the question.
pub fn content(what: &What, detail: bool) -> (String, String) {
    let (body, more) = match what {
        What::Done(a) => ("done", a),
        What::Question(q) => ("needs your answer", q),
    };
    let more = clean(more, 100);
    let body = if detail && !more.is_empty() {
        format!("{body}: {more}")
    } else {
        body.to_string()
    };
    ("cloak code".into(), body)
}

/// One line, no control characters (they could end the escape sequence
/// and write to the terminal), at most `n` characters.
pub fn clean(s: &str, n: usize) -> String {
    // Whole escape sequences and bidi controls out first (the shared
    // filter), then anything else that isn't text.
    let one: String = cloak_reqwest::safe::line(s)
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .filter(|c| !c.is_control() && !('\u{80}'..='\u{9f}').contains(c))
        .collect();
    if one.chars().count() > n {
        one.chars().take(n.saturating_sub(1)).collect::<String>() + "…"
    } else {
        one
    }
}

/// What to write to the terminal for `method` (nothing for the system's
/// or none). In tmux, wrapped so it reaches the terminal.
pub fn sequence(method: Method, title: &str, body: &str, tmux: bool) -> Vec<u8> {
    let s = match method {
        Method::Bell => return b"\x07".to_vec(),
        Method::Osc9 => format!("\x1b]9;{title}: {body}\x07"),
        Method::Osc777 => format!(
            "\x1b]777;notify;{};{}\x07",
            title.replace(';', ","),
            body.replace(';', ",")
        ),
        Method::System | Method::Off => return Vec::new(),
    };
    if tmux {
        format!("\x1bPtmux;{}\x1b\\", s.replace('\x1b', "\x1b\x1b")).into_bytes()
    } else {
        s.into_bytes()
    }
}

/// Whether to notify: the terminal isn't in front, or (when it can't
/// say) the turn has run at least `after`.
pub fn due(focus: Option<bool>, running: Duration, after: Duration) -> bool {
    match focus {
        Some(f) => !f,
        None => running >= after,
    }
}

/// The system's notification, as a command: the text goes in the
/// environment, never in the script.
fn system_command(title: &str, body: &str) -> Option<std::process::Command> {
    let mut c = if cfg!(target_os = "macos") {
        let mut c = std::process::Command::new("osascript");
        c.arg("-e").arg(
            "display notification (system attribute \"CLOAK_NOTE_BODY\") with title \
             (system attribute \"CLOAK_NOTE_TITLE\")",
        );
        c
    } else if cfg!(windows) {
        let mut c = std::process::Command::new("powershell");
        c.args(["-NoProfile", "-NonInteractive", "-Command"]).arg(
            "[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, \
             ContentType = WindowsRuntime] > $null; \
             $t = [Windows.UI.Notifications.ToastNotificationManager]::GetTemplateContent(\
             [Windows.UI.Notifications.ToastTemplateType]::ToastText02); \
             $x = $t.GetElementsByTagName('text'); \
             $x.Item(0).AppendChild($t.CreateTextNode($env:CLOAK_NOTE_TITLE)) > $null; \
             $x.Item(1).AppendChild($t.CreateTextNode($env:CLOAK_NOTE_BODY)) > $null; \
             [Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier(\
             'cloak code').Show([Windows.UI.Notifications.ToastNotification]::new($t))",
        );
        c
    } else {
        let mut c = std::process::Command::new("notify-send");
        c.args(["--app-name=cloak-code", "--", title, body]);
        c
    };
    c.env("CLOAK_NOTE_TITLE", title)
        .env("CLOAK_NOTE_BODY", body)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    Some(c)
}

/// Notifies about `what` if it's due, by the configured method, and
/// fires the `Notification` hooks (`kind`: `idle_prompt`,
/// `elicitation_dialog`; none when the tool host fired them already).
/// Returns what was shown, for tests.
pub fn notify(ui: &mut Ui, what: What, hook: Option<&str>) -> Option<(String, String)> {
    let s = settings();
    let running = ui.stats.turn_start.map(|t| t.elapsed()).unwrap_or_default();
    if !due(focus(), running, Duration::from_secs(s.after)) {
        return None;
    }
    let (title, body) = content(&what, s.detail);
    if let Some(kind) = hook {
        ui.host.notify(kind, &format!("{title}: {body}"));
    }
    let env = |k: &str| std::env::var(k).ok();
    match Method::resolve(&s.method, &env) {
        Method::Off => {}
        Method::System => {
            if let Some(mut c) = system_command(&title, &body) {
                // A missing program is no error worth showing.
                let _ = c.spawn();
            }
        }
        m => {
            if ui.screen.fancy || std::io::stdout().is_terminal() || cfg!(test) {
                let seq = sequence(m, &title, &body, env("TMUX").is_some());
                ui.screen.write_raw(&seq);
            }
        }
    }
    Some((title, body))
}

/// For a background session, which has no terminal of its own: the
/// system's notification (a question waits, a turn ended), unless
/// `[notify] method = "off"`. As generic as ever. Returns what was
/// shown.
pub fn background(c: &NotifyConfig, what: What) -> Option<(String, String)> {
    if Method::resolve(&c.method, &|_| None) == Method::Off {
        return None;
    }
    let (title, body) = content(&what, c.detail);
    if let Some(mut cmd) = system_command(&title, &body)
        && let Ok(mut child) = cmd.spawn()
    {
        std::thread::spawn(move || child.wait());
    }
    Some((title, body))
}

/// A turn ended: notify with the start of the answer (shown only with
/// `detail`).
pub fn turn_done(ui: &mut Ui, answer: &str) {
    notify(ui, What::Done(answer.to_string()), Some("idle_prompt"));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn content_is_generic_unless_asked() {
        let secret_prompt = "deploy the key sk-planted-123 to prod.example.com";
        let (t, b) = content(&What::Done(secret_prompt.into()), false);
        assert_eq!((t.as_str(), b.as_str()), ("cloak code", "done"));
        let (_, b) = content(&What::Question("Run rm -rf build/?".into()), false);
        assert_eq!(b, "needs your answer");
        for what in [
            What::Done(secret_prompt.into()),
            What::Question(secret_prompt.into()),
        ] {
            let (t, b) = content(&what, false);
            for w in ["sk-planted", "prod.example.com", "deploy"] {
                assert!(!t.contains(w) && !b.contains(w), "{w} in {t}: {b}");
            }
            let seq = sequence(Method::Osc9, &t, &b, false);
            assert!(!String::from_utf8_lossy(&seq).contains("planted"));
        }
        // With detail on, it says what it's about.
        let (_, b) = content(&What::Done(secret_prompt.into()), true);
        assert!(b.starts_with("done: deploy the key"));
    }

    #[test]
    fn detail_cannot_break_out_of_the_sequence() {
        let (t, b) = content(
            &What::Question("a\x07\x1b]52;c;evil\x1b\\b\u{9b}c".into()),
            true,
        );
        let seq = sequence(Method::Osc9, &t, &b, false);
        // One BEL, at the end; one ESC, at the start.
        assert_eq!(seq.iter().filter(|&&c| c == 0x07).count(), 1);
        assert_eq!(seq.iter().filter(|&&c| c == 0x1b).count(), 1);
        assert_eq!(*seq.last().unwrap(), 0x07);
        assert_eq!(clean("x".repeat(200).as_str(), 10).chars().count(), 10);
        // The sequence goes whole (not just its ESC), and bidi controls
        // can't turn the text around.
        assert_eq!(clean("a\x1b]52;c;evil\x07b \u{202e}cba", 80), "ab cba");
    }

    #[test]
    fn sequences() {
        assert_eq!(sequence(Method::Bell, "t", "b", false), b"\x07");
        assert_eq!(
            sequence(Method::Osc9, "cloak code", "done", false),
            b"\x1b]9;cloak code: done\x07"
        );
        assert_eq!(
            sequence(Method::Osc777, "cloak code", "a;b", false),
            b"\x1b]777;notify;cloak code;a,b\x07"
        );
        assert_eq!(
            sequence(Method::Osc9, "t", "b", true),
            b"\x1bPtmux;\x1b\x1b]9;t: b\x07\x1b\\"
        );
        assert!(sequence(Method::System, "t", "b", false).is_empty());
        assert!(sequence(Method::Off, "t", "b", false).is_empty());
    }

    #[test]
    fn methods() {
        let env = |pairs: &'static [(&'static str, &'static str)]| {
            move |k: &str| {
                pairs
                    .iter()
                    .find(|(n, _)| *n == k)
                    .map(|(_, v)| v.to_string())
            }
        };
        let none = env(&[]);
        assert_eq!(Method::resolve("auto", &none), Method::Bell);
        assert_eq!(Method::resolve("off", &none), Method::Off);
        assert_eq!(Method::resolve("system", &none), Method::System);
        assert_eq!(Method::resolve("osc", &none), Method::Osc9);
        let iterm = env(&[("TERM_PROGRAM", "iTerm.app")]);
        assert_eq!(Method::resolve("auto", &iterm), Method::Osc9);
        let foot = env(&[("TERM", "foot")]);
        assert_eq!(Method::resolve("auto", &foot), Method::Osc777);
        assert_eq!(Method::resolve("osc", &foot), Method::Osc777);
    }

    fn new_ui() -> (Ui, super::super::term::Captured, tempfile::TempDir) {
        use crate::permissions::{Mode, Rules};
        let dir = tempfile::tempdir().unwrap();
        let host = crate::agent::ToolHost::new(
            crate::tools::Registry::builtin(),
            crate::tools::testing::context(dir.path()),
            Rules::default(),
            Mode::Ask,
            true,
        );
        let (ui, out) = Ui::for_test(host, true);
        (ui, out, dir)
    }

    /// Through the UI: what reaches the terminal holds no prompt or
    /// answer text unless `detail` is on, and nothing while you look.
    #[test]
    fn the_terminal_gets_no_prompt_text() {
        let answer = "Deployed sk-planted-9 to prod.example.com as you asked";
        let osc = |detail| NotifyConfig {
            method: "osc".into(),
            detail,
            after: 30,
        };
        let (mut ui, out, _d) = new_ui();
        test_set(Some(true), osc(false));
        turn_done(&mut ui, answer);
        assert_eq!(out.text(), "", "notified while looking");
        test_set(Some(false), osc(false));
        turn_done(&mut ui, answer);
        assert_eq!(out.text(), "\x1b]9;cloak code: done\x07");
        let (mut ui, out, _d) = new_ui();
        notify(
            &mut ui,
            What::Question("Run deploy.sh --key sk-planted-9".into()),
            None,
        );
        assert_eq!(out.text(), "\x1b]9;cloak code: needs your answer\x07");
        // Detail on: it says.
        let (mut ui, out, _d) = new_ui();
        test_set(Some(false), osc(true));
        turn_done(&mut ui, answer);
        assert!(out.text().contains("done: Deployed sk-planted-9"));
        // Unknown focus: only a turn that ran long enough.
        let (mut ui, out, _d) = new_ui();
        test_set(None, osc(false));
        ui.stats.turn_start = Some(std::time::Instant::now());
        turn_done(&mut ui, answer);
        assert_eq!(out.text(), "");
        ui.stats.turn_start = Some(std::time::Instant::now() - Duration::from_secs(31));
        turn_done(&mut ui, answer);
        assert_eq!(out.text(), "\x1b]9;cloak code: done\x07");
        // Off: nothing.
        let (mut ui, out, _d) = new_ui();
        test_set(
            Some(false),
            NotifyConfig {
                method: "off".into(),
                ..osc(true)
            },
        );
        turn_done(&mut ui, answer);
        assert_eq!(out.text(), "");
    }

    #[test]
    fn when() {
        let s = Duration::from_secs;
        assert!(due(Some(false), s(0), s(30)));
        assert!(!due(Some(true), s(500), s(30)));
        assert!(!due(None, s(5), s(30)));
        assert!(due(None, s(30), s(30)));
    }
}
