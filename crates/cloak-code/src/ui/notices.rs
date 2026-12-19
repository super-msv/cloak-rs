//! Lines the session prints about itself: notices (`※`), errors (`✗`),
//! warnings (`!`), a command's output indented under it, the banner, and
//! a CLI agent's disclosure (the claude or codex CLI).

use crate::net::Tone;
use crate::setup::App;

use super::models;
use super::state::{Ui, width};
use super::text::{self, St, paint};
use super::theme::Palette;

impl Ui {
    /// `t` after a mark, wrapped under itself, in one style.
    pub fn marked(&self, mark: &str, t: &str, st: St) -> Vec<String> {
        let first = format!("  {mark} ");
        let rest = " ".repeat(text::width(&first));
        let mut out = Vec::new();
        for (i, para) in t.split('\n').enumerate() {
            let lead = if i == 0 {
                first.as_str()
            } else {
                rest.as_str()
            };
            out.extend(text::wrap(
                &[text::Span::new(para, st)],
                width(),
                &[text::Span::new(lead, st)],
                &[text::Span::new(rest.as_str(), st)],
                &self.pal,
            ));
        }
        out
    }

    /// Something to know, dim.
    pub fn notice(&mut self, t: &str) {
        let v = self.marked("※", t, St::dim());
        self.print(&v);
    }

    /// A failure, red.
    pub fn error(&mut self, t: &str) {
        let v = self.marked("✗", t, St::fg(self.pal.error()));
        self.print(&v);
    }

    /// A warning, yellow.
    pub fn warning(&mut self, t: &str) {
        let v = self.marked("!", t, St::fg(self.pal.warn()));
        self.print(&v);
    }

    /// Lines indented under a slash command, then a blank line.
    pub fn say(&mut self, lines: Vec<String>) {
        let mut v: Vec<String> = lines.into_iter().map(|l| format!("  {l}")).collect();
        v.push(String::new());
        self.print(&v);
    }
}

/// The banner: the logo with the session's facts beside it.
pub fn banner(app: &App, pal: &Palette) -> Vec<String> {
    let home = std::env::var("HOME").unwrap_or_default();
    let cwd = app.agent.session.cwd.to_string_lossy().into_owned();
    let cwd = match cwd.strip_prefix(&home) {
        Some(rest) if !home.is_empty() => format!("~{rest}"),
        _ => cwd,
    };
    let route_st = match app.tone {
        Tone::Normal => St::fg(pal.accent()),
        Tone::Warning => St::fg(pal.warn()).bold(),
    };
    let info = [
        format!(
            "{}  {}",
            cloak_reqwest::style::paint("C l o a k   C o d e", 0.3, pal.colors),
            paint(env!("CARGO_PKG_VERSION"), St::dim(), pal)
        ),
        String::new(),
        models::now_using(app),
        format!(
            "{} · {}",
            paint(&app.route, route_st, pal),
            app.sandbox.label()
        ),
        paint(&cwd, St::dim(), pal),
        paint("/help · shift+tab mode · esc interrupts", St::dim(), pal),
    ];
    let w = width();
    let info_w = info.iter().map(|l| text::width(l)).max().unwrap_or(0);
    if w < 2 + cloak_reqwest::style::LOGO_WIDTH + 3 + info_w {
        let mut v = vec![String::new()];
        v.extend(
            info.iter()
                .filter(|l| !l.is_empty())
                .map(|l| format!("  {l}")),
        );
        v.push(String::new());
        return v;
    }
    let figure = cloak_reqwest::style::logo(pal.colors);
    let mut rows = vec![String::new()];
    for (i, fig) in figure.iter().enumerate() {
        let right = if (1..1 + info.len()).contains(&i) {
            info[i - 1].clone()
        } else {
            String::new()
        };
        rows.push(format!("  {fig}   {right}").trim_end().to_string());
    }
    rows.push(String::new());
    rows
}

/// A CLI agent's note (the claude or codex CLI): in full the first time
/// it's used, one line after that.
pub fn cli_notice(app: &App, ui: &mut Ui) {
    let Some(c) = &app.cli else {
        return;
    };
    let t = if app.disclose {
        c.spec().disclosure
    } else {
        c.spec().short
    };
    ui.warning(t);
    ui.print(&[String::new()]);
}
