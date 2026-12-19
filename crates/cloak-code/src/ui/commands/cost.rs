//! `/cost` (or `/usage`): tokens and cost per provider and model this
//! session, what was sent to each model, the redactions, and how full
//! the context is. Costs come from the bundled price table
//! ([`crate::model::prices`]); the claude CLI's are its own estimate, and
//! the codex CLI's are the ChatGPT plan's (not billed per turn).

use std::collections::BTreeMap;

use cloak_agents::Traffic;

use super::{Command, Cx, Flow};
use crate::model::prices;
use crate::ui::text::{self, St, paint};
use crate::ui::theme::Palette;
use crate::ui::usage::{self, Ledger};

/// `/cost`.
pub const COST: Command = Command {
    name: "cost",
    aliases: &["usage"],
    help: "tokens, cost and bytes sent, per model, this session",
    args: None,
    run: |cx, _| Box::pin(run(cx)),
};

/// A bar for how full something is.
pub fn bar(frac: f64, n: usize, pal: &Palette) -> String {
    let full = ((frac.clamp(0.0, 1.0)) * n as f64).round() as usize;
    let c = if frac >= 0.9 {
        pal.block()
    } else if frac >= 0.7 {
        pal.warn()
    } else {
        pal.accent()
    };
    format!(
        "{}{}",
        paint(&"█".repeat(full), St::fg(c), pal),
        paint(&"░".repeat(n - full), St::dim(), pal)
    )
}

/// `1,234,567`.
pub fn thousands(n: u64) -> String {
    let s = n.to_string();
    let mut out = String::new();
    for (i, c) in s.chars().enumerate() {
        if i > 0 && (s.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

async fn run(cx: Cx<'_>) -> Flow {
    let Cx { app, ui, .. } = cx;
    let pal = ui.pal;
    let ctx = app.agent.context_tokens();
    let win = app.agent.window.max(1);
    let frac = ctx as f64 / win as f64;
    let traffic = app.agent.host.ctx.agents.session().traffic();
    let lines = report(
        &ui.stats.ledger,
        &traffic,
        app.agent.host.redactions(),
        &pal,
    );
    let mut out = lines;
    out.push(String::new());
    out.extend(privacy_notes(
        &app.agent.host.ctx.agents.session().recent(),
        app.agent.host.redactions(),
        app.network.is_offline(),
        &pal,
    ));
    out.push(String::new());
    out.push(format!(
        "{} {:>10} of {}  {} {:.0}%",
        paint(&text::pad("context", 9), St::dim(), &pal),
        thousands(ctx),
        thousands(win),
        bar(frac, 20, &pal),
        frac * 100.0
    ));
    ui.say(out);
    Flow::Continue
}

/// The report: per provider and model, tokens and cost; what was sent to
/// each provider; how many secrets were redacted.
pub fn report(
    ledger: &Ledger,
    traffic: &BTreeMap<String, Traffic>,
    redactions: u64,
    pal: &Palette,
) -> Vec<String> {
    let dim = |s: &str| paint(s, St::dim(), pal);
    let mut v = vec![text::bold("This session", pal)];
    if ledger.rows.is_empty() {
        v.push(dim("  Nothing used yet."));
    }
    for r in &ledger.rows {
        let u = r.usage;
        v.push(format!(
            "  {}",
            text::bold(&format!("{} · {}", r.provider, r.model), pal)
        ));
        v.push(format!(
            "    {} {:>10}   {}",
            dim(&text::pad("input", 7)),
            thousands(u.input + u.cache_read + u.cache_write),
            dim(&format!(
                "{} new · {} read from the cache · {} written to it",
                thousands(u.input),
                thousands(u.cache_read),
                thousands(u.cache_write)
            ))
        ));
        v.push(format!(
            "    {} {:>10}",
            dim(&text::pad("output", 7)),
            thousands(u.output)
        ));
        let cost = if r.local {
            "nothing: it runs on this machine or your network".to_string()
        } else if let Some(c) = r.reported {
            match crate::cli_backend::by_tool(&r.api) {
                Some(s) => crate::cli_backend::cost_note(s, c),
                None => crate::claude_cli::cost_note(c),
            }
        } else if r.api == crate::cli_backend::codex::TOOL {
            "covered by your ChatGPT plan (not billed per turn)".to_string()
        } else if r.api == crate::cli_backend::gemini::TOOL {
            "covered by your Google sign-in's Gemini plan or free quota (not billed per turn)"
                .to_string()
        } else {
            match prices::find(&r.api, &r.model).and_then(|p| p.cost(&u)) {
                Some(c) => format!("{} at the listed prices", prices::label(Some(c))),
                None if prices::find(&r.api, &r.model).is_some() => {
                    "≈? (some of its prices aren't listed)".to_string()
                }
                None => format!("≈? (no prices listed for {} through {})", r.model, r.api),
            }
        };
        v.push(format!("    {} {cost}", dim(&text::pad("cost", 7))));
    }
    if ledger.rows.len() > 1 {
        v.push(format!(
            "  {} {}",
            dim("total"),
            match ledger.cost() {
                Some(c) => prices::label(Some(c)),
                None => "≈? (not every model's prices are known)".into(),
            }
        ));
    }
    let sent: Vec<String> = traffic
        .iter()
        .filter_map(|(tool, t)| {
            let who = tool
                .strip_prefix("model:")
                .or(crate::cli_backend::by_tool(tool).map(|_| tool.as_str()))?;
            let s = if t.requests == 1 { "" } else { "s" };
            Some(if t.sent > 0 {
                format!(
                    "  {who} received {} in {} request{s}",
                    usage::bytes(t.sent),
                    t.requests
                )
            } else {
                format!(
                    "  {who}: {} both ways in {} connection{s}",
                    usage::bytes(t.bytes),
                    t.requests
                )
            })
        })
        .collect();
    if !sent.is_empty() {
        v.push(String::new());
        v.push(text::bold("Sent to the models", pal));
        v.extend(sent);
    }
    let s = if redactions == 1 { "" } else { "s" };
    v.push(dim(&format!(
        "  {redactions} secret value{s} redacted from tool output before the model saw it"
    )));
    v
}

/// The privacy notes: bytes that left per provider (or tool) and route,
/// how many requests went directly (your IP address showing), and the
/// redactions, from the session's audit records.
pub fn privacy_notes(
    entries: &[cloak_agents::audit::Entry],
    redactions: u64,
    offline: bool,
    pal: &Palette,
) -> Vec<String> {
    let dim = |s: &str| paint(s, St::dim(), pal);
    let mut v = vec![text::bold("Privacy", pal)];
    if offline {
        v.push(paint(
            "  offline mode: nothing leaves this machine now",
            St::fg(pal.accent()),
            pal,
        ));
    }
    // (who, route) -> (requests, bytes)
    let mut by: BTreeMap<(String, String), (u64, u64)> = BTreeMap::new();
    let mut direct = 0u64;
    for e in entries.iter().filter(|e| e.decision.allowed()) {
        let route = e.route.clone().unwrap_or_else(|| "?".into());
        if matches!(route.as_str(), "local") {
            continue;
        }
        if route == "direct" {
            direct += 1;
        }
        let who = e.tool.strip_prefix("model:").unwrap_or(&e.tool).to_string();
        let t = by.entry((who, route)).or_default();
        t.0 += 1;
        t.1 += e.bytes;
    }
    if by.is_empty() {
        v.push(dim("  nothing left this machine this session"));
    }
    for ((who, route), (n, bytes)) in &by {
        let s = if *n == 1 { "" } else { "s" };
        let line = format!(
            "  {who} via {route}: {} in {n} request{s}",
            usage::bytes(*bytes)
        );
        v.push(if route == "direct" {
            paint(&line, St::fg(pal.warn()), pal)
        } else {
            dim(&line)
        });
    }
    let line = format!(
        "  {direct} request{} went directly (your IP address showing)",
        if direct == 1 { "" } else { "s" }
    );
    v.push(if direct > 0 {
        paint(&line, St::fg(pal.warn()).bold(), pal)
    } else {
        dim(&line)
    });
    let s = if redactions == 1 { "" } else { "s" };
    v.push(dim(&format!(
        "  {redactions} credential value{s} redacted from your messages before they were sent"
    )));
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn privacy_notes_by_route() {
        use cloak_agents::audit::{Decision, Entry};
        let p = Palette::new(Colors::None, false);
        let e = |tool: &str, route: &str, bytes: u64, d: Decision| {
            let mut e = Entry::new("code", "s", tool, d);
            e.route = Some(route.into());
            e.bytes = bytes;
            e
        };
        let entries = vec![
            e("model:anthropic", "vpn:ch", 1000, Decision::Allow),
            e("model:anthropic", "vpn:ch", 1000, Decision::Allow),
            e("model:anthropic", "direct", 500, Decision::Allow),
            e("web_fetch", "tor", 300, Decision::Allow),
            e("model:ollama", "local", 9000, Decision::Allow),
            e("shell", "direct", 0, Decision::Deny),
        ];
        let r = privacy_notes(&entries, 2, false, &p).join("\n");
        assert!(
            r.contains("anthropic via vpn:ch: 2 KB in 2 requests"),
            "{r}"
        );
        assert!(
            r.contains("anthropic via direct: 500 B in 1 request"),
            "{r}"
        );
        assert!(r.contains("web_fetch via tor"), "{r}");
        assert!(!r.contains("ollama"), "{r}");
        assert!(r.contains("1 request went directly"), "{r}");
        assert!(
            r.contains("2 credential values redacted from your messages"),
            "{r}"
        );
        let r = privacy_notes(&[], 0, true, &p).join("\n");
        assert!(
            r.contains("offline mode") && r.contains("nothing left"),
            "{r}"
        );
    }
    use crate::model::Usage;
    use cloak_reqwest::style::Colors;

    #[test]
    fn the_report() {
        let p = Palette::new(Colors::None, false);
        let mut l = Ledger::default();
        let u = Usage {
            input: 10_000,
            output: 2_000,
            cache_read: 100_000,
            cache_write: 0,
        };
        l.add("Anthropic API", "anthropic", "claude-opus-5-5", false, &u);
        l.add("Ollama", "openai-compatible", "qwen3-coder", true, &u);
        l.add("OpenRouter", "openai-compatible", "x/y", false, &u);
        l.add("claude-cli", "claude-cli", "claude-opus-5-5", false, &u);
        l.add_reported("claude-cli", "claude-cli", "claude-opus-5-5", 0.25);
        let traffic = BTreeMap::from([
            (
                "model:anthropic".to_string(),
                Traffic {
                    requests: 3,
                    bytes: 500_000,
                    sent: 412_000,
                },
            ),
            ("shell".to_string(), Traffic::default()),
        ]);
        let r = report(&l, &traffic, 3, &p).join("\n");
        assert!(r.contains("Anthropic API · claude-opus-5-5"), "{r}");
        assert!(r.contains("cost    ≈$0.100 at the listed prices"), "{r}");
        assert!(
            r.contains("cost    nothing: it runs on this machine"),
            "{r}"
        );
        assert!(
            r.contains("≈? (no prices listed for x/y through openai-compatible)"),
            "{r}"
        );
        assert!(
            r.contains("$0.250 as the claude CLI counts it (a subscription isn't billed per turn)"),
            "{r}"
        );
        assert!(
            r.contains("total ≈? (not every model's prices are known)"),
            "{r}"
        );
        assert!(r.contains("anthropic received 412 KB in 3 requests"), "{r}");
        assert!(!r.contains("shell"), "{r}");
        assert!(r.contains("3 secret values redacted"), "{r}");
    }
}
