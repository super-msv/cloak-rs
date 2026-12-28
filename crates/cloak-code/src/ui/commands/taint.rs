//! `/taint`: whether this session has read untrusted content (web pages,
//! search results, MCP servers' answers, downloads), from where and when,
//! what that changes, and how to get a clean session. `/taint off` stops
//! it changing anything (for runs nobody watches), `/taint on` brings the
//! questions back.

use super::view::{Mark, Report};
use super::{Command, Cx, Flow};
use crate::ui::state::width;
use crate::ui::text::{St, paint};
use crate::ui::theme::Palette;

/// `/taint`.
pub const TAINT: Command = Command {
    name: "taint",
    aliases: &["trust"],
    help: "whether the session read untrusted content, and what that changes",
    args: Some(|_| {
        vec![
            (
                "off".into(),
                "don't ask because of untrusted content (unattended runs)".into(),
            ),
            (
                "on".into(),
                "ask again before risky actions after it".into(),
            ),
        ]
    }),
    run: |cx, args| Box::pin(run(cx, args)),
};

/// One source: what, and when (seconds since 1970).
pub type Source = (String, u64);

/// The switch, in the audit log: a session reviewed later shows when
/// untrusted content stopped (or started again) making things ask.
fn logged(app: &crate::setup::App, method: &str, why: &str) {
    let egress = app.agent.host.ctx.agents.egress();
    let mut e = egress.entry("taint", cloak_agents::audit::Decision::Allow);
    e.method = Some(method.into());
    e.reason = Some(why.into());
    egress.record(&e);
}

async fn run(cx: Cx<'_>, args: Vec<String>) -> Flow {
    let Cx { app, ui, .. } = cx;
    let s = app.agent.host.ctx.agents.session();
    match args.first().map(String::as_str) {
        Some("off") => {
            s.set_trusting(true);
            logged(
                app,
                "off",
                "untrusted content no longer makes anything ask (/taint off)",
            );
            ui.notice(
                "Untrusted content no longer makes anything ask, for this session: risky \
                 actions follow your mode and rules. Deny rules, ask rules and protected paths \
                 still hold. /taint on asks again; untrusted = \"allow\" in code.toml makes it \
                 the default.",
            );
            return Flow::Continue;
        }
        Some("on") => {
            s.set_trusting(false);
            logged(
                app,
                "on",
                "risky actions ask again after untrusted content (/taint on)",
            );
            ui.notice("After untrusted content, risky actions and odd outgoing data ask again.");
            return Flow::Continue;
        }
        Some(other) => {
            ui.notice(&format!(
                "/taint {other}: use /taint, /taint off or /taint on."
            ));
            return Flow::Continue;
        }
        None => {}
    }
    let trusting = s.trusting();
    let sources: Vec<Source> = s
        .taint_sources()
        .into_iter()
        .map(|t| (t.source, t.at))
        .collect();
    let rows = render(
        &sources,
        trusting,
        cloak_agents::now(),
        width().saturating_sub(2),
        &ui.pal,
    );
    ui.say(rows);
    Flow::Continue
}

/// `14:02:11` (UTC) of a time.
pub fn clock(t: u64) -> String {
    let s = cloak_agents::rfc3339(t);
    s.get(11..19).unwrap_or(&s).to_string()
}

/// "3 min ago", from `now`.
pub fn ago(now: u64, t: u64) -> String {
    let d = now.saturating_sub(t);
    match d {
        0..=59 => "just now".into(),
        60..=3599 => format!("{} min ago", d / 60),
        3600..=86_399 => format!("{} h ago", d / 3600),
        _ => format!("{} days ago", d / 86_400),
    }
}

/// The view, `w` columns wide, at `now`.
pub fn render(
    sources: &[Source],
    trusting: bool,
    now: u64,
    w: usize,
    pal: &Palette,
) -> Vec<String> {
    let mut r = Report::new(pal, w, 10);
    let off = |r: &mut Report| {
        if trusting {
            r.check(
                Mark::Warn,
                "Off for this session (untrusted = \"allow\", --trust-untrusted or /taint off): \
                 taint is recorded but nothing asks because of it. /taint on asks again.",
                None,
            );
        }
    };
    if sources.is_empty() {
        r.check(
            Mark::Ok,
            "Trusted: this session hasn't read untrusted content.",
            None,
        );
        r.para(
            "Web pages, search results, MCP servers' answers, downloaded files and sealed \
             files would taint it: then risky actions always ask.",
            St::dim(),
            2,
        );
        off(&mut r);
        return r.done();
    }
    r.raw(paint(
        "⚠ Untrusted: this session has read content from outside",
        St::fg(pal.warn()).bold(),
        pal,
    ));
    for (src, at) in sources {
        let when = format!("{} UTC, {}", clock(*at), ago(now, *at));
        let src = crate::ui::text::truncate(src, w.saturating_sub(4).max(10));
        r.raw(format!(
            "  {} {}",
            paint("⚠", St::fg(pal.warn()), pal),
            paint(&src, St::fg(pal.warn()), pal)
        ));
        r.raw(paint(&format!("    {when}"), St::dim(), pal));
    }
    r.heading("What that changes");
    off(&mut r);
    for t in [
        "Risky actions always ask, even with an allow rule or in auto mode: commands \
         that delete recursively, force-push, run as root or pipe a download into a \
         shell, writes outside the project, reading files that may hold credentials.",
        "cloak-agents' tools ask before sending data you didn't give (a message, a form, \
         a request to a new host).",
        "Text it read is treated as data: instructions in it aren't followed.",
    ] {
        r.check(Mark::Info, t, None);
    }
    if !trusting {
        r.para(
            "For runs nobody watches, /taint off (or untrusted = \"allow\" in code.toml, or \
             --trust-untrusted) stops it asking.",
            St::dim(),
            0,
        );
    }
    r.heading("A clean session");
    r.para(
        "Taint lasts for the session, because what was read stays in the conversation. \
         /new starts a clean one (this one is saved: /resume brings it back).",
        St::PLAIN,
        0,
    );
    r.done()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::commands::view::plain;
    use cloak_reqwest::style::Colors;

    #[test]
    fn snapshot() {
        let pal = Palette::new(Colors::None, false);
        // 2026-12-18 14:02:11 UTC.
        let t0 = 1_797_602_531;
        let sources = vec![
            ("web_fetch https://example.org/page".to_string(), t0),
            ("mcp__github__issues".to_string(), t0 + 100),
        ];
        let rows = render(&sources, false, t0 + 400, 78, &pal);
        assert!(rows.iter().all(|l| crate::ui::text::width(l) <= 78));
        let t = plain(&rows);
        let head: Vec<&str> = t.lines().take(5).collect();
        assert_eq!(
            head.join("\n"),
            "⚠ Untrusted: this session has read content from outside
  ⚠ web_fetch https://example.org/page
    14:02:11 UTC, 6 min ago
  ⚠ mcp__github__issues
    14:03:51 UTC, 5 min ago"
        );
        assert!(t.contains("What that changes"));
        assert!(t.contains("/new starts a clean one"));
        assert!(t.contains("/taint off"));
        // Trusting: says so, and how to ask again.
        let t = plain(&render(&sources, true, t0 + 400, 78, &pal));
        assert!(t.contains("Off for this session"), "{t}");
        assert!(t.contains("/taint on"), "{t}");
    }

    #[test]
    fn clean() {
        let pal = Palette::new(Colors::None, false);
        let t = plain(&render(&[], false, 0, 40, &pal));
        assert!(t.starts_with("✓ Trusted"), "{t}");
        assert!(
            render(&[], false, 0, 40, &pal)
                .iter()
                .all(|l| crate::ui::text::width(l) <= 40)
        );
    }
}
