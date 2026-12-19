//! `/context`: what fills the model's context window, part by part, as a
//! bar and a table, and what to do when it's nearly full.

use super::cost::thousands;
use super::view::Report;
use super::{Command, Cx, Flow};
use crate::context::{Breakdown, Part};
use crate::ui::state::width;
use crate::ui::text::{Span, St, paint};
use crate::ui::theme::Palette;

/// `/context`.
pub const CONTEXT: Command = Command {
    name: "context",
    aliases: &[],
    help: "what fills the context window",
    args: None,
    run: |cx, _| Box::pin(run(cx)),
};

/// Where `/context` suggests `/compact`: 15 points before it happens on
/// its own (70% with the default 85%).
const FULLISH: f64 = 0.15;

/// The share of the window past which `/compact` is suggested.
pub fn suggest_at(compact: Option<f64>) -> f64 {
    compact.map_or(0.7, |a| (a - FULLISH).max(0.05))
}

async fn run(cx: Cx<'_>) -> Flow {
    let Cx { app, ui, .. } = cx;
    let b = app.agent.context_breakdown();
    let external = app.cli.is_some();
    let at = app.agent.compact_at(crate::agent::COMPACT_AT);
    let rows = render(&b, external, at, width().saturating_sub(2), &ui.pal);
    ui.say(rows);
    Flow::Continue
}

/// A part's look in the bar, and its letter there without colours.
fn look(p: Part, pal: &Palette) -> (St, char) {
    match p {
        Part::System => (St::dim(), 'S'),
        Part::Instructions => (St::fg(pal.code()), 'I'),
        Part::Memory => (St::fg(pal.warn()), 'R'),
        Part::Skills => (St::fg(pal.link()), 'K'),
        Part::Tools => (St::fg(pal.accent()), 'T'),
        Part::McpTools => (St::fg(pal.ok()), 'M'),
        Part::Messages => (St::PLAIN.bold(), 'C'),
    }
}

/// The bar: each part's share of the window, then what's free.
fn bar(b: &Breakdown, n: usize, pal: &Palette) -> String {
    let window = b.window.max(1) as f64;
    let mut out = String::new();
    let mut used = 0usize;
    for (p, t) in &b.parts {
        if *t == 0 {
            continue;
        }
        // Every part that's there gets at least one cell.
        let cells = ((*t as f64 / window * n as f64).round() as usize)
            .max(1)
            .min(n - used);
        let (st, letter) = look(*p, pal);
        let glyph = if pal.colored() {
            "█".to_string()
        } else {
            letter.to_string()
        };
        out.push_str(&paint(&glyph.repeat(cells), st, pal));
        used += cells;
    }
    let free = if pal.colored() { "░" } else { "·" };
    out.push_str(&paint(&free.repeat(n - used), St::dim(), pal));
    out
}

/// The view, `w` columns wide. `external`: the claude CLI keeps its own
/// context, so only its total is known.
/// `compact`: the share of the window past which older turns are
/// summarized on their own (None: never).
pub fn render(
    b: &Breakdown,
    external: bool,
    compact: Option<f64>,
    w: usize,
    pal: &Palette,
) -> Vec<String> {
    let mut r = Report::new(pal, w, 18);
    let pct = b.fraction() * 100.0;
    let how = if b.measured {
        "as the provider counted"
    } else {
        "estimated"
    };
    r.spans(
        &[
            Span::new("Context", St::PLAIN.bold()),
            Span::plain(format!(
                "  {} of {} tokens ({pct:.0}%), ",
                thousands(b.total),
                thousands(b.window)
            )),
            Span::new(how, St::dim()),
        ],
        2,
    );
    if external {
        r.para(
            "The Claude CLI keeps its own context (its system prompt, tools and memory): \
             cloak-code sees only the total it reports.",
            St::dim(),
            0,
        );
        return r.done();
    }
    r.raw(bar(b, r.width().min(60), pal));
    r.gap();
    let share = |t: u64| format!("{:>5.1}%", t as f64 / b.window.max(1) as f64 * 100.0);
    for (p, t) in &b.parts {
        let (st, letter) = look(*p, pal);
        let key = if pal.colored() {
            paint("■", st, pal)
        } else {
            letter.to_string()
        };
        let name = crate::ui::text::pad(p.label(), 18);
        r.raw(format!(
            "{key} {name}{:>9}  {}",
            thousands(*t),
            paint(&share(*t), St::dim(), pal)
        ));
        if *p == Part::Instructions {
            let home = std::env::var("HOME").unwrap_or_default();
            for (f, n) in &b.files {
                let why = b
                    .why
                    .iter()
                    .find(|(p, _)| p == f)
                    .map(|(_, w)| format!(" · {w}"))
                    .unwrap_or_default();
                let f = super::view::tilde(f, &home);
                let line = format!("  └ {f}  {}{why}", thousands(*n));
                r.raw(paint(
                    &crate::ui::text::truncate(&line, w.max(12)),
                    St::dim(),
                    pal,
                ));
            }
            for (f, why) in &b.later {
                let line = format!("  └ {f} · {why} (in messages)");
                r.raw(paint(
                    &crate::ui::text::truncate(&line, w.max(12)),
                    St::dim(),
                    pal,
                ));
            }
        }
    }
    let free = if pal.colored() {
        paint("□", St::dim(), pal)
    } else {
        "·".into()
    };
    r.raw(format!(
        "{free} {}{:>9}  {}",
        crate::ui::text::pad("free", 18),
        thousands(b.free()),
        paint(&share(b.free()), St::dim(), pal)
    ));
    if b.fraction() >= suggest_at(compact) {
        let when = match compact {
            Some(a) => format!("it happens on its own at {:.0}%", a * 100.0),
            None => "autocompact is off".into(),
        };
        r.gap();
        r.para(
            &format!(
                "The context is {pct:.0}% full: /compact summarizes older turns now ({when}), \
                 or /new starts afresh."
            ),
            St::fg(pal.warn()),
            0,
        );
    }
    r.done()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::commands::view::plain;
    use cloak_reqwest::style::Colors;

    fn fake(total_free: bool) -> Breakdown {
        let parts = vec![
            (Part::System, 2_100),
            (Part::Instructions, 900),
            (Part::Memory, 100),
            (Part::Skills, 150),
            (Part::Tools, 9_800),
            (Part::McpTools, 1_200),
            (Part::Messages, if total_free { 4_000 } else { 150_000 }),
        ];
        let total = parts.iter().map(|(_, n)| n).sum();
        Breakdown {
            parts,
            files: vec![("/p/AGENTS.md".into(), 700), ("/p/CLAUDE.md".into(), 200)],
            why: vec![("/p/AGENTS.md".into(), "project, always".into())],
            later: vec![("src/AGENTS.md".into(), "nested, for src/a.rs".into())],
            total,
            window: 200_000,
            measured: true,
        }
    }

    #[test]
    fn snapshot() {
        let pal = Palette::new(Colors::None, false);
        let rows = render(&fake(true), false, Some(0.85), 78, &pal);
        let t = plain(&rows);
        assert_eq!(
            t,
            "Context  18,250 of 200,000 tokens (9%), as the provider counted
SIRKTTTMC···················································

S system prompt         2,100    1.1%
I instruction files       900    0.4%
  └ /p/AGENTS.md  700 · project, always
  └ /p/CLAUDE.md  200
  └ src/AGENTS.md · nested, for src/a.rs (in messages)
R memory                  100    0.1%
K skills                  150    0.1%
T tools                 9,800    4.9%
M MCP tools             1,200    0.6%
C messages              4,000    2.0%
· free                181,750   90.9%"
                .replace(
                    "\n                                                                    \n",
                    "\n\n"
                )
        );
        assert!(rows.iter().all(|l| crate::ui::text::width(l) <= 78));
    }

    #[test]
    fn the_suggestion_follows_autocompact() {
        assert!((suggest_at(Some(0.85)) - 0.7).abs() < 1e-9);
        assert!((suggest_at(Some(0.5)) - 0.35).abs() < 1e-9);
        assert!((suggest_at(None) - 0.7).abs() < 1e-9);
        let pal = Palette::new(Colors::None, false);
        let t = plain(&render(&fake(false), false, Some(0.6), 200, &pal));
        assert!(t.contains("on its own at 60%"), "{t}");
        let t = plain(&render(&fake(false), false, None, 200, &pal));
        assert!(t.contains("autocompact is off"), "{t}");
    }

    #[test]
    fn suggests_compact_when_full_and_fits_narrow() {
        let pal = Palette::new(Colors::None, false);
        let t = plain(&render(&fake(false), false, Some(0.85), 40, &pal));
        assert!(t.contains("/compact"), "{t}");
        let rows = render(&fake(false), false, Some(0.85), 40, &pal);
        assert!(rows.iter().all(|l| crate::ui::text::width(l) <= 40), "{t}");
        let ext = plain(&render(&fake(true), true, Some(0.85), 80, &pal));
        assert!(ext.contains("Claude CLI keeps its own context"));
        // Colours: the bar uses blocks.
        let pal = Palette::new(Colors::True, false);
        let t = plain(&render(&fake(true), false, Some(0.85), 80, &pal));
        assert!(t.contains("█") && t.contains("░") && t.contains("■"));
    }
}
