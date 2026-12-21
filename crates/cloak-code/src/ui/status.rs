//! The footer under the prompt, two rows:
//!
//! ```text
//!   ⏵⏵ accept edits on · shift+tab to change
//!   Anthropic API · claude-opus-5-5 · ⇄ VPN ch · sandboxed · context 23% · ↑12k ↓1k ≈$0.12
//! ```
//!
//! Row 1 is the mode's badge ([`badge`]) and hints. Row 2 is the
//! session: model, route (the clear route in the warning colour),
//! sandbox, taint, context, tokens and cost, jobs, effort. On a narrow
//! terminal the least important parts of row 2 go first; the route
//! always stays. A custom status line (`statusline` in code.toml) takes
//! row 2's place.
//!
//! The data is [`Facts`]; each part of row 2 is a [`Segment`] in
//! [`SEGMENTS`], so a new part is added without touching the others.

use super::models;
use super::text::{self, St};
use super::theme::Palette;
use crate::model::prices;
use crate::net::Tone;
use crate::permissions::Mode;
use crate::sandbox::Level;
use crate::setup::App;

/// What the footer shows.
#[derive(Clone, Debug, Default)]
pub struct Facts {
    /// The provider.
    pub provider: String,
    /// Its price list ([`App::price_api`]).
    pub price_api: String,
    /// The model.
    pub model: String,
    /// The permission mode.
    pub mode: Mode,
    /// The sandbox, as its label says.
    pub sandbox: String,
    /// The sandbox is weaker than full.
    pub sandbox_weak: bool,
    /// The route ("local", "VPN ch", "Tor", "direct").
    pub route: String,
    /// The route is in the clear.
    pub route_warn: bool,
    /// What made the session untrusted, if anything did.
    pub taint: Option<String>,
    /// How full the context is, in percent.
    pub context_pct: u64,
    /// Where older turns are summarized on their own, in percent (None:
    /// never, or not known): the context part warns before it.
    pub compact_pct: Option<u64>,
    /// Input tokens so far, summed over every request (cache reads
    /// included): what's billed, not how full the context is.
    pub tokens_in: u64,
    /// Of those, read from the provider's cache: every request sends the
    /// conversation again, so this grows fastest.
    pub tokens_cached: u64,
    /// Output tokens so far.
    pub tokens_out: u64,
    /// What the session cost so far, if known.
    pub cost: Option<f64>,
    /// The thinking effort, if set.
    pub effort: Option<String>,
    /// Background jobs still running.
    pub jobs: usize,
    /// A loop or goal running on its own (`/loop`, `/goal`): what it is,
    /// plain text; shown in row 1 with how to stop it.
    pub autorun: Option<String>,
}

impl Facts {
    /// The model's traffic stays on this machine or your network.
    pub fn local(&self) -> bool {
        self.route.starts_with("local")
    }

    /// The provider as the ledger names it (a CLI agent has no provider
    /// label: its price list's name, `claude-cli` or `codex-cli`).
    pub fn provider_name(&self) -> String {
        if self.provider.is_empty() {
            if crate::cli_backend::by_tool(&self.price_api).is_some() {
                self.price_api.clone()
            } else {
                crate::claude_cli::TOOL.into()
            }
        } else {
            self.provider.clone()
        }
    }
}

/// `12.3k`, `4.1M`.
pub fn short(n: u64) -> String {
    match n {
        0..=999 => n.to_string(),
        1_000..=999_999 => format!("{:.1}k", n as f64 / 1000.0).replace(".0k", "k"),
        _ => format!("{:.1}M", n as f64 / 1_000_000.0).replace(".0M", "M"),
    }
}

/// The mode as a badge: its glyphs, its name, its colour. Without
/// colours (`NO_COLOR`) the words alone say it.
pub fn badge(m: Mode, pal: &Palette) -> String {
    // A new mode gets its own arm and colour here, and a place in
    // `Mode::CYCLE`.
    let b = mode_badge(m, pal);
    if crate::unattended::on() {
        return format!(
            "{b}{}",
            text::paint(
                " · unattended, nothing asks",
                St::fg(pal.block()).bold(),
                pal
            )
        );
    }
    b
}

fn mode_badge(m: Mode, pal: &Palette) -> String {
    match m {
        Mode::Ask => text::paint("ask before edits", St::dim(), pal),
        Mode::AcceptEdits => text::paint("⏵⏵ accept edits on", St::fg(pal.ok()).bold(), pal),
        Mode::Plan => text::paint("⏸ plan mode on", St::fg(pal.link()).bold(), pal),
        Mode::Auto => text::paint("⏵⏵⏵ auto mode on", St::fg(pal.warn()).bold(), pal),
        Mode::Offline => text::paint(
            "⛔ nothing leaves this machine",
            St::fg(pal.accent()).bold(),
            pal,
        ),
    }
}

/// The mode as the permission question names it (kept for callers that
/// show it inline).
pub fn mode_label(m: Mode, pal: &Palette) -> String {
    badge(m, pal)
}

/// Row 1: the mode's badge and the hints (`in_turn`: esc interrupts).
pub fn mode_row(mode: Mode, in_turn: bool, pal: &Palette, width: usize) -> String {
    let mut parts = vec![(10, badge(mode, pal))];
    parts.push((5, text::paint("shift+tab to change", St::dim(), pal)));
    if in_turn {
        parts.push((6, text::paint("esc to interrupt", St::dim(), pal)));
    }
    fit(parts, pal, width, 2)
}

/// One part of row 2: how important it is (higher stays longer on a
/// narrow terminal) and what it shows, if anything.
pub struct Segment {
    /// Its name, for tests and docs.
    pub name: &'static str,
    /// Higher stays longer.
    pub priority: u8,
    /// Its text, painted (none: not shown now).
    pub show: fn(&Facts, &Palette) -> Option<String>,
}

/// Row 2's parts, left to right. A new part is a function and a line
/// here (and, if it needs data, a field in [`Facts`]).
pub const SEGMENTS: &[Segment] = &[
    Segment {
        name: "model",
        priority: 4,
        show: model,
    },
    Segment {
        name: "route",
        priority: 10,
        show: route,
    },
    Segment {
        name: "sandbox",
        priority: 8,
        show: sandbox,
    },
    Segment {
        name: "taint",
        priority: 9,
        show: taint,
    },
    Segment {
        name: "context",
        priority: 7,
        show: context,
    },
    Segment {
        name: "tokens",
        priority: 3,
        show: tokens,
    },
    Segment {
        name: "jobs",
        priority: 5,
        show: jobs,
    },
    Segment {
        name: "effort",
        priority: 1,
        show: effort,
    },
];

fn route(f: &Facts, pal: &Palette) -> Option<String> {
    let (t, st) = if f.route_warn {
        (
            format!("⇄ {}", f.route.to_uppercase()),
            St::fg(pal.warn()).bold(),
        )
    } else {
        (format!("⇄ {}", f.route), St::fg(pal.accent()))
    };
    Some(text::paint(&t, st, pal))
}

fn sandbox(f: &Facts, pal: &Palette) -> Option<String> {
    let st = if f.sandbox_weak {
        St::fg(pal.warn())
    } else {
        St::dim()
    };
    Some(text::paint(&f.sandbox, st, pal))
}

fn taint(f: &Facts, pal: &Palette) -> Option<String> {
    f.taint
        .as_ref()
        .map(|_| text::paint("⚠ untrusted input", St::fg(pal.warn()), pal))
}

fn context(f: &Facts, pal: &Palette) -> Option<String> {
    let at = f.compact_pct.unwrap_or(90);
    let suggest = (super::commands::context::suggest_at(f.compact_pct.map(|p| p as f64 / 100.0))
        * 100.0)
        .round() as u64;
    let pct = f.context_pct;
    let st = if pct >= at {
        St::fg(pal.block())
    } else if pct >= suggest {
        St::fg(pal.warn())
    } else {
        St::dim()
    };
    let hint = if pct >= suggest && f.compact_pct.is_some() {
        " · /compact"
    } else {
        ""
    };
    Some(text::paint(&format!("context {pct}%{hint}"), st, pal))
}

fn jobs(f: &Facts, pal: &Palette) -> Option<String> {
    if f.jobs == 0 {
        return None;
    }
    let s = if f.jobs == 1 { "" } else { "s" };
    Some(text::paint(
        &format!("⚙ {} job{s}", f.jobs),
        St::fg(pal.accent()),
        pal,
    ))
}

fn model(f: &Facts, pal: &Palette) -> Option<String> {
    let t = if f.provider.is_empty() {
        f.model.clone()
    } else {
        format!("{} · {}", f.provider, f.model)
    };
    Some(text::paint(&t, St::dim(), pal))
}

fn tokens(f: &Facts, pal: &Palette) -> Option<String> {
    (f.tokens_in + f.tokens_out > 0).then(|| {
        let cost = match f.cost {
            Some(c) if c > 0.0 => format!(" {}", prices::label(Some(c))),
            _ => String::new(),
        };
        // The conversation goes again with each request, mostly from the
        // cache: shown apart, so ↑ isn't read as the context's size.
        let cached = match f.tokens_cached {
            0 => String::new(),
            c => format!(" (+{} cached)", short(c)),
        };
        let fresh = f.tokens_in.saturating_sub(f.tokens_cached);
        text::paint(
            &format!("↑{}{cached} ↓{}{cost}", short(fresh), short(f.tokens_out)),
            St::dim(),
            pal,
        )
    })
}

fn effort(f: &Facts, pal: &Palette) -> Option<String> {
    f.effort
        .as_ref()
        .map(|e| text::paint(&format!("effort {e}"), St::dim(), pal))
}

/// Parts joined with ` · `, indented by `indent`, in at most `width`
/// columns: the lowest priority goes first while it's too wide (one part
/// always stays; if even that's too wide, its plain text is cut).
pub fn fit(mut parts: Vec<(u8, String)>, pal: &Palette, width: usize, indent: usize) -> String {
    let sep = text::paint(" · ", St::dim(), pal);
    let room = width.saturating_sub(indent);
    let join = |p: &[(u8, String)]| {
        p.iter()
            .map(|(_, s)| s.as_str())
            .collect::<Vec<_>>()
            .join(&sep)
    };
    while parts.len() > 1 && text::width(&join(&parts)) > room {
        let low = parts
            .iter()
            .enumerate()
            .min_by_key(|(_, (p, _))| *p)
            .map(|(i, _)| i)
            .unwrap_or(0);
        parts.remove(low);
    }
    let pad = " ".repeat(indent);
    let s = join(&parts);
    if text::width(&s) > room {
        // Still too wide (a very narrow terminal): the plain text, cut.
        return format!("{pad}{}", text::truncate(&text::strip_ansi(&s), room));
    }
    format!("{pad}{s}")
}

/// Row 2, at most `width` columns.
pub fn line(f: &Facts, pal: &Palette, width: usize) -> String {
    let parts: Vec<(u8, String)> = SEGMENTS
        .iter()
        .filter_map(|s| (s.show)(f, pal).map(|t| (s.priority, t)))
        .collect();
    fit(parts, pal, width, 2)
}

/// Both rows: the mode's, then the session's (or `custom`, a status line
/// command's first line, in its place).
pub fn rows(
    f: &Facts,
    in_turn: bool,
    custom: Option<&str>,
    pal: &Palette,
    width: usize,
) -> Vec<String> {
    let second = match custom {
        Some(c) => {
            let room = width.saturating_sub(2);
            let c = if text::width(c) > room {
                text::truncate(&text::strip_ansi(c), room)
            } else {
                c.to_string()
            };
            format!("  {c}")
        }
        None => line(f, pal, width),
    };
    let first = match &f.autorun {
        Some(a) => fit(
            vec![
                (10, badge(f.mode, pal)),
                (9, text::paint(a, St::fg(pal.accent()).bold(), pal)),
                (
                    8,
                    text::paint(
                        if in_turn {
                            "esc stops it"
                        } else {
                            "esc esc stops it"
                        },
                        St::dim(),
                        pal,
                    ),
                ),
                (5, text::paint("shift+tab to change", St::dim(), pal)),
            ],
            pal,
            width,
            2,
        ),
        None => mode_row(f.mode, in_turn, pal, width),
    };
    vec![first, second]
}

impl Facts {
    /// The facts, from the app.
    pub fn from_app(app: &App) -> Facts {
        let a = &app.agent;
        let u = a.session.usage;
        let (provider, model) = match &app.cli {
            Some(c) => (String::new(), models::cli_model(c.as_ref(), false)),
            None => (models::label(&app.provider), a.session.model.clone()),
        };
        Facts {
            provider,
            price_api: app.price_api(),
            model,
            mode: a.host.mode(),
            sandbox: app.sandbox.label(),
            sandbox_weak: !matches!(app.sandbox.level(), Level::Full | Level::MacProfile),
            route: if app.network.is_offline() {
                "local only".into()
            } else {
                app.route.clone()
            },
            route_warn: app.tone == Tone::Warning,
            taint: a.host.taint_source(),
            context_pct: (a.context_tokens() * 100)
                .checked_div(a.window)
                .unwrap_or(0),
            compact_pct: a
                .compact_at(crate::agent::COMPACT_AT)
                .map(|f| (f * 100.0).round() as u64),
            tokens_in: u.input + u.cache_read + u.cache_write,
            tokens_cached: u.cache_read,
            tokens_out: u.output,
            cost: None,
            effort: a.effort.map(|e| e.as_str().to_string()),
            jobs: a.host.ctx.jobs.running(),
            autorun: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cloak_reqwest::style::Colors;

    fn facts() -> Facts {
        Facts {
            provider: "Anthropic API".into(),
            model: "claude-opus-5-5".into(),
            mode: Mode::AcceptEdits,
            sandbox: "sandboxed".into(),
            route: "VPN ch".into(),
            context_pct: 23,
            tokens_in: 12_345,
            tokens_out: 1_000,
            cost: Some(0.1234),
            effort: Some("high".into()),
            ..Facts::default()
        }
    }

    fn plain() -> Palette {
        Palette::new(Colors::None, false)
    }

    #[test]
    fn cache_reads_show_apart() {
        let f = Facts {
            tokens_in: 32_000_000,
            tokens_cached: 31_000_000,
            tokens_out: 20_000,
            cost: None,
            ..facts()
        };
        let t = tokens(&f, &plain()).unwrap();
        assert_eq!(t, "↑1M (+31M cached) ↓20k");
    }

    #[test]
    fn footer_at_120_80_and_50_columns() {
        let p = plain();
        let f = facts();
        assert_eq!(
            rows(&f, false, None, &p, 120),
            vec![
                "  ⏵⏵ accept edits on · shift+tab to change",
                "  Anthropic API · claude-opus-5-5 · ⇄ VPN ch · sandboxed · context 23% · ↑12.3k ↓1k ≈$0.123 · effort high",
            ]
        );
        assert_eq!(
            rows(&f, true, None, &p, 80),
            vec![
                "  ⏵⏵ accept edits on · shift+tab to change · esc to interrupt",
                "  Anthropic API · claude-opus-5-5 · ⇄ VPN ch · sandboxed · context 23%",
            ]
        );
        assert_eq!(
            rows(&f, true, None, &p, 50),
            vec![
                "  ⏵⏵ accept edits on · esc to interrupt",
                "  ⇄ VPN ch · sandboxed · context 23%",
            ]
        );
        for w in 5..140 {
            for r in rows(&f, true, None, &p, w) {
                assert!(text::width(&r) <= w.max(3), "{w}: {r}");
            }
        }
    }

    #[test]
    fn fits_in_60_columns() {
        let p = plain();
        let mut f = facts();
        f.taint = Some("web_fetch example.org".into());
        f.jobs = 2;
        f.sandbox = "sandbox: no namespaces".into();
        f.sandbox_weak = true;
        let r = rows(&f, true, None, &p, 60);
        assert_eq!(
            r[1],
            "  ⇄ VPN ch · sandbox: no namespaces · ⚠ untrusted input"
        );
        assert!(r.iter().all(|r| text::width(r) <= 60));
    }

    #[test]
    fn warnings_stay() {
        let p = plain();
        let mut f = facts();
        f.route = "direct".into();
        f.route_warn = true;
        f.taint = Some("fetch".into());
        f.mode = Mode::Auto;
        assert_eq!(line(&f, &p, 40), "  ⇄ DIRECT · ⚠ untrusted input");
        assert_eq!(
            mode_row(f.mode, false, &p, 40),
            "  ⏵⏵⏵ auto mode on · shift+tab to change"
        );
        // In colour, the direct route and auto are in the warning colour.
        let c = Palette::new(Colors::True, false);
        let (r, g, b) = cloak_reqwest::style::WARNING;
        let warn = format!("38;2;{r};{g};{b}");
        assert!(line(&f, &c, 200).contains(&warn));
        assert!(badge(Mode::Auto, &c).contains(&warn));
        assert!(!badge(Mode::AcceptEdits, &c).contains(&warn));
    }

    #[test]
    fn badges_read_without_colour() {
        let p = plain();
        let all: Vec<String> = Mode::CYCLE.iter().map(|m| badge(*m, &p)).collect();
        assert_eq!(
            all,
            vec![
                "ask before edits",
                "⏵⏵ accept edits on",
                "⏸ plan mode on",
                "⏵⏵⏵ auto mode on",
                "⛔ nothing leaves this machine"
            ]
        );
    }

    #[test]
    fn a_custom_line_replaces_row_two() {
        let p = plain();
        let f = facts();
        let r = rows(&f, false, Some("main · 3 files changed"), &p, 80);
        assert_eq!(r[1], "  main · 3 files changed");
        assert_eq!(r[0], "  ⏵⏵ accept edits on · shift+tab to change");
        let r = rows(&f, false, Some(&"x".repeat(200)), &p, 40);
        assert_eq!(text::width(&r[1]), 40);
    }

    #[test]
    fn short_numbers() {
        assert_eq!(short(999), "999");
        assert_eq!(short(1000), "1k");
        assert_eq!(short(12_345), "12.3k");
        assert_eq!(short(2_500_000), "2.5M");
    }

    #[test]
    fn segment_names_unique() {
        let mut names: Vec<&str> = SEGMENTS.iter().map(|s| s.name).collect();
        names.sort();
        names.dedup();
        assert_eq!(names.len(), SEGMENTS.len());
    }
}
