//! `cloak-vpn monitor`: a live view of every connection and blocked lookup.

use std::collections::VecDeque;
use std::io::{self, IsTerminal, Write};
use std::path::Path;
use std::time::Duration;

use cloak_reqwest::style;
use crossterm::event::{self, Event as Key, KeyCode, KeyEventKind, KeyModifiers};
use crossterm::style::{Attribute, Color, Print, ResetColor, SetAttribute, SetForegroundColor};
use crossterm::terminal::{self, Clear, ClearType};
use crossterm::{cursor, execute, queue};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::sync::mpsc;

use crate::control::{self, Event, Request};

const ART: &[&str] = &[
    "      ▄▄████▄▄      ",
    "    ▄██▀    ▀██▄    ",
    "   ██▀  ▄▄▄▄  ▀██   ",
    "  ██   █▀  ▀█   ██  ",
    "  ██   ▀▄▄▄▄▀   ██  ",
    "  ▀██▄        ▄██▀  ",
    "    ▀▀██▄▄▄▄██▀▀    ",
    "     c l o a k      ",
];

const KEEP: usize = 5000;

fn gradient(i: usize, n: usize) -> Color {
    let t = if n <= 1 {
        0.0
    } else {
        i as f32 / (n - 1) as f32
    };
    rgb(style::gradient_rgb(t))
}

fn rgb((r, g, b): (u8, u8, u8)) -> Color {
    Color::Rgb { r, g, b }
}

/// grep-like filtering: an event is shown when it matches any pattern (or
/// there are none) and no `!pattern`. Patterns without `*` match anywhere.
#[derive(Default, Clone)]
pub struct Patterns {
    want: Vec<String>,
    not: Vec<String>,
}

impl Patterns {
    pub fn new(patterns: &[String]) -> Patterns {
        let mut p = Patterns::default();
        for pat in patterns.iter().flat_map(|s| s.split_whitespace()) {
            let pat = pat.to_lowercase();
            let (negated, pat) = match pat.strip_prefix('!') {
                Some(rest) => (true, rest.to_string()),
                None => (false, pat),
            };
            if pat.is_empty() {
                continue;
            }
            // Unanchored, like grep.
            let pat = format!("*{pat}*");
            if negated {
                p.not.push(pat);
            } else {
                p.want.push(pat);
            }
        }
        p
    }

    pub fn matches(&self, line: &str) -> bool {
        let line = line.to_lowercase();
        (self.want.is_empty()
            || self
                .want
                .iter()
                .any(|p| cloak_policy::rules::glob(p, &line)))
            && !self.not.iter().any(|p| cloak_policy::rules::glob(p, &line))
    }
}

#[cfg(windows)]
fn local_time(ms: u64) -> String {
    use windows_sys::Win32::Foundation::{FILETIME, SYSTEMTIME};
    use windows_sys::Win32::System::Time::{FileTimeToSystemTime, SystemTimeToTzSpecificLocalTime};
    // FILETIME counts 100 ns steps since 1601.
    let ticks = (ms + 11_644_473_600_000) * 10_000;
    let ft = FILETIME {
        dwLowDateTime: ticks as u32,
        dwHighDateTime: (ticks >> 32) as u32,
    };
    // SAFETY: zeroed SYSTEMTIMEs are valid; the calls fill them.
    let (mut utc, mut local): (SYSTEMTIME, SYSTEMTIME) =
        unsafe { (std::mem::zeroed(), std::mem::zeroed()) };
    unsafe {
        FileTimeToSystemTime(&ft, &mut utc);
        SystemTimeToTzSpecificLocalTime(std::ptr::null(), &utc, &mut local);
    }
    format!(
        "{:02}:{:02}:{:02}",
        local.wHour, local.wMinute, local.wSecond
    )
}

#[cfg(unix)]
fn local_time(ms: u64) -> String {
    let t = (ms / 1000) as libc::time_t;
    // SAFETY: localtime_r fills the struct we pass.
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    unsafe { libc::localtime_r(&t, &mut tm) };
    format!("{:02}:{:02}:{:02}", tm.tm_hour, tm.tm_min, tm.tm_sec)
}

/// The text an event is shown (and filtered) as.
pub fn line(e: &Event) -> String {
    let what = match e.kind.as_str() {
        "dns-block" => "BLOCKED",
        "block" => "BLOCKED",
        "error" => "FAILED",
        _ if e.route == "direct" => "direct",
        _ => "vpn",
    };
    let dest = if e.port == 0 {
        e.host.clone()
    } else {
        format!("{}:{}", e.host, e.port)
    };
    let program = match (&e.program, e.kind.as_str()) {
        (Some(p), _) => p.clone(),
        (None, "dns-block") => "(lookup)".into(),
        (None, _) => "-".into(),
    };
    let mut detail = match (&e.via, &e.country) {
        (Some(v), Some(c)) => format!("{} via {v} [{}]", e.route, c.to_uppercase()),
        (Some(v), None) => format!("{} via {v}", e.route),
        _ => e.reason.clone(),
    };
    if let Some(err) = &e.error {
        detail = format!("{detail}: {err}");
    } else if e.via.is_some() && e.reason != "default" {
        detail = format!("{detail} ({})", e.reason);
    }
    format!(
        "{}  {:<7}  {:<16}  {:<44}  {}",
        local_time(e.time),
        what,
        trunc(&program, 16),
        trunc(&dest, 44),
        detail
    )
}

fn trunc(s: &str, n: usize) -> String {
    if s.chars().count() <= n {
        s.to_string()
    } else {
        let mut t: String = s.chars().take(n - 1).collect();
        t.push('…');
        t
    }
}

/// A status line in coloured parts: warnings in yellow, and on the apps
/// line each app by where it goes (direct in yellow, blocked in red).
pub fn status_parts(s: &str) -> Vec<(String, Color)> {
    if let Some(apps) = s.strip_prefix("apps: ") {
        let mut parts = vec![("apps: ".to_string(), Color::Grey)];
        for (i, app) in apps.split(", ").enumerate() {
            if i > 0 {
                parts.push((", ".into(), Color::Grey));
            }
            let color = if app.ends_with("→ DIRECT") {
                rgb(style::WARNING)
            } else if app.ends_with("→ blocked") {
                rgb(style::BLOCK)
            } else {
                rgb(style::NORMAL)
            };
            parts.push((app.to_string(), color));
        }
        return parts;
    }
    let color = if s.contains("PAUSED") || s.contains("NOT CONNECTED") {
        rgb(style::WARNING)
    } else {
        Color::Grey
    };
    vec![(s.to_string(), color)]
}

fn color(e: &Event) -> Color {
    match e.kind.as_str() {
        "dns-block" | "block" => rgb(style::BLOCK),
        "error" => rgb(style::ERROR),
        _ if e.route == "direct" => rgb(style::WARNING),
        _ => rgb(style::NORMAL),
    }
}

/// Streams the daemon's events (after up to `history` recent ones) into
/// `tx`, until the daemon or the receiver goes.
pub async fn stream(runtime_dir: &Path, history: usize, tx: mpsc::Sender<Event>) -> io::Result<()> {
    let s = control::connect(runtime_dir).await?;
    let (r, mut w) = tokio::io::split(s);
    let mut req = serde_json::to_string(&Request::Monitor { history }).expect("serializable");
    req.push('\n');
    w.write_all(req.as_bytes()).await?;
    let mut lines = BufReader::new(r).lines();
    while let Some(l) = lines.next_line().await? {
        if let Ok(e) = serde_json::from_str::<Event>(&l)
            && tx.send(e).await.is_err()
        {
            break;
        }
    }
    Ok(())
}

pub async fn run(runtime_dir: &Path, patterns: Vec<String>, json: bool) -> Result<(), String> {
    // Check the daemon is there before taking over the screen.
    control::connect(runtime_dir)
        .await
        .map_err(|e| e.to_string())?;
    let patterns = Patterns::new(&patterns);
    let (tx, mut rx) = mpsc::channel(4096);
    let dir = runtime_dir.to_path_buf();
    let interactive = !json && io::stdout().is_terminal();
    let history = if interactive { KEEP } else { 0 };
    let reader = tokio::spawn(async move { stream(&dir, history, tx).await });

    if !interactive {
        let mut out = io::stdout().lock();
        while let Some(e) = rx.recv().await {
            let text = line(&e);
            if patterns.matches(&text) {
                let shown = if json {
                    serde_json::to_string(&e).expect("serializable")
                } else {
                    text
                };
                if writeln!(out, "{shown}").and_then(|_| out.flush()).is_err() {
                    break; // e.g. `| head`
                }
            }
        }
        return reader
            .await
            .map_err(|e| e.to_string())?
            .map_err(|e| e.to_string());
    }

    let mut ui = Ui {
        events: VecDeque::new(),
        patterns,
        filter_text: String::new(),
        editing: false,
        status: Vec::new(),
        paused_view: false,
        runtime_dir: runtime_dir.to_path_buf(),
    };
    ui.filter_text = ui.patterns_text();

    let (key_tx, mut key_rx) = mpsc::channel(64);
    std::thread::spawn(move || {
        loop {
            if event::poll(Duration::from_millis(200)).unwrap_or(false) {
                match event::read() {
                    Ok(k) => {
                        if key_tx.blocking_send(k).is_err() {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            } else if key_tx.is_closed() {
                break;
            }
        }
    });

    terminal::enable_raw_mode().map_err(|e| e.to_string())?;
    let mut out = io::stdout();
    let _ = execute!(out, terminal::EnterAlternateScreen, cursor::Hide);
    let result = ui.main_loop(&mut rx, &mut key_rx).await;
    let _ = execute!(out, cursor::Show, terminal::LeaveAlternateScreen);
    let _ = terminal::disable_raw_mode();
    reader.abort();
    result
}

struct Ui {
    events: VecDeque<Event>,
    patterns: Patterns,
    filter_text: String,
    editing: bool,
    status: Vec<String>,
    paused_view: bool,
    runtime_dir: std::path::PathBuf,
}

impl Ui {
    fn patterns_text(&self) -> String {
        let bare = |p: &String| p[1..p.len() - 1].to_string();
        let mut v: Vec<String> = self.patterns.want.iter().map(bare).collect();
        v.extend(self.patterns.not.iter().map(|p| format!("!{}", bare(p))));
        v.join(" ")
    }

    async fn refresh_status(&mut self) {
        self.status = match control::request(&self.runtime_dir, &Request::Status).await {
            Ok(r) => r.text.lines().map(str::to_string).collect(),
            Err(e) => vec![format!("cloak-vpn: {e}")],
        };
    }

    async fn main_loop(
        &mut self,
        rx: &mut mpsc::Receiver<Event>,
        keys: &mut mpsc::Receiver<Key>,
    ) -> Result<(), String> {
        let mut tick = tokio::time::interval(Duration::from_secs(2));
        let mut dirty = true;
        let mut redraw = tokio::time::interval(Duration::from_millis(100));
        loop {
            tokio::select! {
                e = rx.recv() => match e {
                    Some(e) => {
                        if self.events.len() == KEEP {
                            self.events.pop_front();
                        }
                        self.events.push_back(e);
                        dirty |= !self.paused_view;
                    }
                    None => {
                        self.status.insert(0, "the daemon stopped".into());
                        dirty = true;
                        // Keep showing what we have until the user quits.
                        std::future::pending::<()>().await;
                    }
                },
                _ = tick.tick() => {
                    self.refresh_status().await;
                    dirty = true;
                }
                k = keys.recv() => {
                    let Some(Key::Key(k)) = k else {
                        dirty = true; // resize and others
                        continue;
                    };
                    if k.kind != KeyEventKind::Press {
                        continue;
                    }
                    if self.editing {
                        match k.code {
                            KeyCode::Enter | KeyCode::Esc => self.editing = false,
                            KeyCode::Backspace => { self.filter_text.pop(); }
                            KeyCode::Char(c) => self.filter_text.push(c),
                            _ => {}
                        }
                        self.patterns = Patterns::new(std::slice::from_ref(&self.filter_text));
                    } else {
                        match k.code {
                            KeyCode::Char('q') | KeyCode::Esc => return Ok(()),
                            KeyCode::Char('c') if k.modifiers.contains(KeyModifiers::CONTROL) => return Ok(()),
                            KeyCode::Char('/') => self.editing = true,
                            KeyCode::Char('c') => self.events.clear(),
                            KeyCode::Char(' ') => self.paused_view = !self.paused_view,
                            _ => {}
                        }
                    }
                    dirty = true;
                }
                _ = redraw.tick() => {
                    if dirty {
                        dirty = false;
                        self.draw().map_err(|e| e.to_string())?;
                    }
                }
            }
        }
    }

    fn draw(&self) -> io::Result<()> {
        let (w, h) = terminal::size()?;
        let (w, h) = (w as usize, h as usize);
        let mut out = io::stdout().lock();
        queue!(out, cursor::MoveTo(0, 0), Clear(ClearType::All))?;

        // Header: status on the left, the cloak on the right.
        let art_w = ART[0].chars().count();
        let show_art = w >= 70 + art_w && h >= 16;
        let header_h = ART.len().max(self.status.len() + 2);
        queue!(
            out,
            cursor::MoveTo(1, 0),
            SetAttribute(Attribute::Bold),
            SetForegroundColor(gradient(0, 2)),
            Print("cloak-vpn"),
            SetForegroundColor(gradient(1, 2)),
            Print(" monitor"),
            SetAttribute(Attribute::Reset),
            ResetColor
        )?;
        let text_w = if show_art { w - art_w - 2 } else { w - 1 };
        for (i, s) in self.status.iter().enumerate() {
            if i + 2 >= header_h {
                break;
            }
            queue!(out, cursor::MoveTo(1, (i + 2) as u16))?;
            let mut room = text_w.max(2);
            for (part, color) in status_parts(s) {
                if room == 0 {
                    break;
                }
                let part = trunc(&part, room);
                room = room.saturating_sub(part.chars().count());
                queue!(out, SetForegroundColor(color), Print(part))?;
            }
            queue!(out, ResetColor)?;
        }
        if show_art {
            for (i, l) in ART.iter().enumerate() {
                queue!(
                    out,
                    cursor::MoveTo((w - art_w - 1) as u16, i as u16),
                    SetForegroundColor(gradient(i, ART.len())),
                    Print(l)
                )?;
            }
            queue!(out, ResetColor)?;
        }

        // The list.
        let top = header_h + 1;
        let footer = h.saturating_sub(1);
        let rows = footer.saturating_sub(top + 1);
        queue!(
            out,
            cursor::MoveTo(0, top as u16),
            SetAttribute(Attribute::Bold),
            SetForegroundColor(gradient(0, 2)),
            Print(trunc(
                &format!(
                    "{:<8}  {:<7}  {:<16}  {:<44}  {}",
                    "TIME", "WHAT", "PROGRAM", "DESTINATION", "ROUTE"
                ),
                w
            )),
            SetAttribute(Attribute::Reset),
            ResetColor
        )?;
        let shown: Vec<&Event> = self
            .events
            .iter()
            .filter(|e| self.patterns.matches(&line(e)))
            .collect();
        let start = shown.len().saturating_sub(rows);
        for (i, e) in shown[start..].iter().enumerate() {
            queue!(
                out,
                cursor::MoveTo(0, (top + 1 + i) as u16),
                SetForegroundColor(color(e)),
                Print(trunc(&line(e), w)),
                ResetColor
            )?;
        }

        // Footer.
        let help = if self.editing {
            format!(
                "filter: {}▏  (words match anywhere, * wildcards, !word excludes; Enter to finish)",
                self.filter_text
            )
        } else {
            format!(
                "q quit   / filter{}   space {}   c clear      {} of {} shown",
                if self.filter_text.is_empty() {
                    String::new()
                } else {
                    format!(" [{}]", self.filter_text)
                },
                if self.paused_view { "resume" } else { "freeze" },
                shown.len(),
                self.events.len()
            )
        };
        queue!(
            out,
            cursor::MoveTo(0, footer as u16),
            SetForegroundColor(gradient(1, 2)),
            Print(trunc(&help, w)),
            ResetColor
        )?;
        out.flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn apps_in_their_route_colours() {
        let parts = status_parts("apps: firefox → ch, steam → DIRECT, spotify → blocked");
        let colour_of = |name: &str| {
            parts
                .iter()
                .find(|(t, _)| t.starts_with(name))
                .map(|(_, c)| *c)
                .unwrap()
        };
        assert_eq!(colour_of("firefox"), rgb(style::NORMAL));
        assert_eq!(colour_of("steam"), rgb(style::WARNING));
        assert_eq!(colour_of("spotify"), rgb(style::BLOCK));
        let text: String = parts.iter().map(|(t, _)| t.as_str()).collect();
        assert_eq!(
            text,
            "apps: firefox → ch, steam → DIRECT, spotify → blocked"
        );
        assert_eq!(status_parts("VPN PAUSED for 5m")[0].1, rgb(style::WARNING));
    }

    #[test]
    fn filters_like_grep() {
        let e = Event {
            time: 0,
            kind: "connect".into(),
            host: "api.github.com".into(),
            port: 443,
            route: "vpn".into(),
            program: Some("git".into()),
            via: Some("ch1.wg".into()),
            country: Some("ch".into()),
            reason: "default".into(),
            ..Default::default()
        };
        let l = line(&e);
        assert!(
            l.contains("api.github.com:443") && l.contains("[CH]"),
            "{l}"
        );
        assert!(Patterns::new(&[]).matches(&l));
        assert!(Patterns::new(&["github".into()]).matches(&l));
        assert!(Patterns::new(&["GIT*443".into()]).matches(&l));
        assert!(!Patterns::new(&["gitlab".into()]).matches(&l));
        assert!(
            Patterns::new(&["gitlab github".into()]).matches(&l),
            "any pattern"
        );
        assert!(
            !Patterns::new(&["github !git".into()]).matches(&l),
            "excluded"
        );
        assert!(!Patterns::new(&["!api.*.com".into()]).matches(&l));
        assert!(Patterns::new(&["!blocked".into()]).matches(&l));
    }
}
