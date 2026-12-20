//! Tokens, money and bytes: the session's [`Ledger`] (per provider and
//! model, for `/cost` and the footer) and the line after each turn
//! ([`TurnSummary`]):
//!
//! ```text
//! ✓ 41s · 5 tools · ↑ 6.2k (+12k cached) ↓ 1.4k · ≈$0.031 · VPN ch · 412 KB sent to anthropic · 0 redacted
//! ```
//!
//! Costs come from the bundled price table ([`crate::model::prices`]);
//! a model it doesn't list has none. The claude CLI's own estimate is
//! shown as its own, since a subscription isn't billed per turn.

use std::collections::BTreeMap;
use std::time::Duration;

use cloak_agents::Traffic;

use super::spinner::elapsed;
use super::status::{self, short};
use super::text::{St, paint};
use super::theme::Palette;
use crate::model::{Usage, prices};

/// One provider and model's share of the session.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Row {
    /// The provider, as people read it.
    pub provider: String,
    /// Its price list (`anthropic`, `bedrock`, `claude-cli`...).
    pub api: String,
    /// The model.
    pub model: String,
    /// It stays on this machine or your network (nothing to pay).
    pub local: bool,
    /// Its tokens.
    pub usage: Usage,
    /// What the backend itself said it cost (the claude CLI's estimate).
    pub reported: Option<f64>,
}

impl Row {
    /// What it cost: the backend's own figure, else the price table's;
    /// nothing for a local model; none when unknown.
    pub fn cost(&self) -> Option<f64> {
        if self.local {
            return Some(0.0);
        }
        self.reported
            .or_else(|| prices::cost(&self.api, &self.model, &self.usage))
    }
}

/// The session's tokens and costs, per provider and model.
#[derive(Clone, Debug, Default)]
pub struct Ledger {
    /// In the order they were first used.
    pub rows: Vec<Row>,
}

impl Ledger {
    fn row(&mut self, provider: &str, api: &str, model: &str, local: bool) -> &mut Row {
        let i = match self
            .rows
            .iter()
            .position(|r| r.provider == provider && r.model == model)
        {
            Some(i) => i,
            None => {
                self.rows.push(Row {
                    provider: provider.into(),
                    api: api.into(),
                    model: model.into(),
                    local,
                    ..Row::default()
                });
                self.rows.len() - 1
            }
        };
        &mut self.rows[i]
    }

    /// Adds tokens used by `model` through `provider`.
    pub fn add(&mut self, provider: &str, api: &str, model: &str, local: bool, u: &Usage) {
        if u.input + u.output + u.cache_read + u.cache_write == 0 {
            return;
        }
        self.row(provider, api, model, local).usage.add(u);
    }

    /// Adds what the backend said a turn cost (the claude CLI).
    pub fn add_reported(&mut self, provider: &str, api: &str, model: &str, usd: f64) {
        let r = self.row(provider, api, model, false);
        r.reported = Some(r.reported.unwrap_or(0.0) + usd);
    }

    /// The session's cost so far, if every model's is known (none before
    /// anything was used, too).
    pub fn cost(&self) -> Option<f64> {
        if self.rows.is_empty() {
            return None;
        }
        self.rows.iter().map(Row::cost).sum()
    }
}

/// What the line after a turn says.
#[derive(Clone, Debug, Default)]
pub struct TurnSummary {
    /// How it ended: `end_turn`, `interrupted`, `error`...
    pub stop: String,
    /// How long it took.
    pub took: Duration,
    /// Tools run.
    pub tools: usize,
    /// Its tokens.
    pub usage: Usage,
    /// What it cost by the price table (none: unknown or free).
    pub cost: Option<f64>,
    /// What the backend said it cost (the claude CLI).
    pub reported: Option<f64>,
    /// The model's route ("VPN ch", "local", "direct").
    pub route: String,
    /// The route is in the clear.
    pub route_warn: bool,
    /// Bytes sent per provider: (who, bytes, counted both ways).
    pub sent: Vec<(String, u64, bool)>,
    /// Secret values redacted from what tools returned.
    pub redactions: u64,
}

/// `412 KB`, `1.2 MB`, `830 B`.
pub fn bytes(n: u64) -> String {
    match n {
        0..=999 => format!("{n} B"),
        1_000..=999_999 => format!("{} KB", (n as f64 / 1000.0).round()),
        _ => format!("{:.1} MB", n as f64 / 1_000_000.0).replace(".0 MB", " MB"),
    }
}

/// What each provider moved between two looks at the session's traffic
/// (`model:NAME` and a CLI agent's), sent bytes where they were
/// counted apart, else both ways.
pub fn sent_between(
    before: &BTreeMap<String, Traffic>,
    now: &BTreeMap<String, Traffic>,
) -> Vec<(String, u64, bool)> {
    let mut out = Vec::new();
    for (tool, t) in now {
        let who = match tool.strip_prefix("model:") {
            Some(p) => p.to_string(),
            None if crate::cli_backend::by_tool(tool).is_some() => tool.clone(),
            None => continue,
        };
        let b = before.get(tool).copied().unwrap_or_default();
        let sent = t.sent.saturating_sub(b.sent);
        let both = t.bytes.saturating_sub(b.bytes);
        if sent > 0 {
            out.push((who, sent, false));
        } else if both > 0 {
            out.push((who, both, true));
        }
    }
    out
}

impl TurnSummary {
    /// The line, at most `width` columns: the least important parts go
    /// first on a narrow terminal.
    pub fn line(&self, pal: &Palette, width: usize) -> String {
        let dim = |s: &str| paint(s, St::dim(), pal);
        let (mark, st) = match self.stop.as_str() {
            "interrupted" => ("◼", St::fg(pal.warn())),
            "error" => ("✗", St::fg(pal.error())),
            _ => ("✓", St::fg(pal.ok())),
        };
        // (priority: higher stays longer, text)
        let mut parts: Vec<(u8, String)> = vec![(
            10,
            format!("{} {}", paint(mark, st, pal), dim(&elapsed(self.took))),
        )];
        if self.tools > 0 {
            let s = if self.tools == 1 { "" } else { "s" };
            parts.push((4, dim(&format!("{} tool{s}", self.tools))));
        }
        let u = self.usage;
        let input = u.input + u.cache_read + u.cache_write;
        if input + u.output > 0 {
            let cached = if u.cache_read > 0 {
                format!(" (+{} cached)", short(u.cache_read))
            } else {
                String::new()
            };
            parts.push((
                8,
                dim(&format!(
                    "↑ {}{cached} ↓ {}",
                    short(input - u.cache_read),
                    short(u.output)
                )),
            ));
        }
        if let Some(c) = self.reported {
            parts.push((
                7,
                dim(&format!("{} by the CLI's count", prices::dollars(c))),
            ));
        } else if let Some(c) = self.cost.filter(|c| *c > 0.0) {
            parts.push((7, dim(&prices::label(Some(c)))));
        }
        if !self.route.is_empty() {
            let st = if self.route_warn {
                St::fg(pal.warn()).bold()
            } else {
                St::dim()
            };
            parts.push((9, paint(&self.route, st, pal)));
        }
        for (who, n, both) in &self.sent {
            let what = if *both {
                format!("{} to and from {who}", bytes(*n))
            } else {
                format!("{} sent to {who}", bytes(*n))
            };
            parts.push((3, dim(&what)));
        }
        let st = if self.redactions > 0 {
            St::fg(pal.accent())
        } else {
            St::dim()
        };
        parts.push((5, paint(&format!("{} redacted", self.redactions), st, pal)));
        status::fit(parts, pal, width, 0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::text;
    use cloak_reqwest::style::Colors;

    fn plain() -> Palette {
        Palette::new(Colors::None, false)
    }

    fn summary() -> TurnSummary {
        TurnSummary {
            stop: "end_turn".into(),
            took: Duration::from_secs(41),
            tools: 5,
            usage: Usage {
                input: 6_200,
                output: 1_400,
                cache_read: 12_000,
                cache_write: 0,
            },
            cost: Some(0.0312),
            reported: None,
            route: "VPN ch".into(),
            route_warn: false,
            sent: vec![("anthropic".into(), 412_000, false)],
            redactions: 0,
        }
    }

    #[test]
    fn the_turn_line() {
        let p = plain();
        let s = summary();
        assert_eq!(
            s.line(&p, 200),
            "✓ 41s · 5 tools · ↑ 6.2k (+12k cached) ↓ 1.4k · ≈$0.031 · VPN ch · 412 KB sent to anthropic · 0 redacted"
        );
        // Narrow: bytes, tools, redactions go first; the time and the
        // route stay.
        assert_eq!(
            s.line(&p, 60),
            "✓ 41s · ↑ 6.2k (+12k cached) ↓ 1.4k · ≈$0.031 · VPN ch"
        );
        assert_eq!(s.line(&p, 20), "✓ 41s · VPN ch");
        for w in 5..200 {
            assert!(text::width(&s.line(&p, w)) <= w.max(3), "{w}");
        }
    }

    #[test]
    fn the_cli_and_the_clear() {
        let p = plain();
        let mut s = summary();
        s.reported = Some(0.0123);
        s.route = "direct".into();
        s.route_warn = true;
        s.stop = "interrupted".into();
        s.sent = vec![("claude-cli".into(), 2_400_000, true)];
        s.redactions = 2;
        assert_eq!(
            s.line(&p, 200),
            "◼ 41s · 5 tools · ↑ 6.2k (+12k cached) ↓ 1.4k · $0.012 by the CLI's count · direct · 2.4 MB to and from claude-cli · 2 redacted"
        );
        // In colour, the direct route is in the warning colour.
        let c = Palette::new(Colors::True, false);
        let (r, g, b) = cloak_reqwest::style::WARNING;
        assert!(
            s.line(&c, 200).contains(&format!("38;2;{r};{g};{b}")),
            "{:?}",
            s.line(&c, 200)
        );
    }

    #[test]
    fn ledger_and_bytes() {
        let mut l = Ledger::default();
        assert_eq!(l.cost(), None);
        let u = Usage {
            input: 1_000_000,
            ..Usage::default()
        };
        l.add("Anthropic API", "anthropic", "claude-opus-5-5", false, &u);
        l.add("Anthropic API", "anthropic", "claude-opus-5-5", false, &u);
        l.add("Ollama", "openai-compatible", "qwen3", true, &u);
        assert_eq!(l.rows.len(), 2);
        assert_eq!(l.rows[0].usage.input, 2_000_000);
        assert_eq!(l.cost(), Some(8.0));
        l.add("OpenRouter", "openai-compatible", "x/y", false, &u);
        assert_eq!(l.cost(), None, "one unknown makes the total unknown");
        assert_eq!(bytes(830), "830 B");
        assert_eq!(bytes(412_345), "412 KB");
        assert_eq!(bytes(2_000_000), "2 MB");
        assert_eq!(bytes(2_400_000), "2.4 MB");
    }

    #[test]
    fn traffic_per_provider() {
        let t = |requests, bytes, sent| Traffic {
            requests,
            bytes,
            sent,
        };
        let before = BTreeMap::from([("model:anthropic".to_string(), t(1, 100, 40))]);
        let now = BTreeMap::from([
            ("model:anthropic".to_string(), t(3, 900, 340)),
            ("claude-cli".to_string(), t(2, 5000, 0)),
            ("web_fetch".to_string(), t(1, 77, 0)),
        ]);
        assert_eq!(
            sent_between(&before, &now),
            vec![
                ("claude-cli".to_string(), 5000, true),
                ("anthropic".to_string(), 300, false)
            ]
        );
    }
}
