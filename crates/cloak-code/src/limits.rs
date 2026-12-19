//! Limits on a run: `--max-turns`, `--max-cost`, `--max-egress-bytes`,
//! and when older turns are summarized (`--autocompact`). Also the calls
//! refused for permission, for `-p`'s result and exit code.
//!
//! The limits are checked before each model request, so a request that
//! would pass one isn't sent:
//!
//! - turns are the main agent's model requests (a subagent's don't
//!   count);
//! - the cost is the main agent's tokens at the price list's rates (plus
//!   what a CLI provider reports); with no price for the model it can't
//!   be counted, and `-p` warns that the limit doesn't hold;
//! - egress bytes are every request body sent to the model (a local one
//!   too: it left cloak-code) plus what tools, commands, MCP servers and
//!   hooks sent out through cloak's proxy. A model request is counted
//!   before it's sent; a tool's traffic only once it's done, so the
//!   budget can be passed by at most one tool's request, and once it's
//!   spent no further tool runs.

use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use serde::Serialize;
use serde_json::Value;

use crate::agent::Agent;
use crate::model::{Message, ToolSpec, Usage};

/// When older turns are summarized.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub enum Compact {
    /// Near the context limit (85% of the window).
    #[default]
    Default,
    /// Never automatically (`/compact` still does).
    Off,
    /// Past this share of the window (0 to 1).
    At(f64),
}

impl Compact {
    /// Parses `on`, `off`, or a percentage (`70` or `70%`).
    pub fn parse(s: &str) -> Result<Compact, String> {
        let s = s.trim().to_ascii_lowercase();
        match s.as_str() {
            "on" | "true" | "default" => Ok(Compact::Default),
            "off" | "false" | "never" => Ok(Compact::Off),
            n => {
                let pct: f64 = n
                    .trim_end_matches('%')
                    .parse()
                    .map_err(|_| format!("expected on, off or a percentage, not `{n}`"))?;
                if !(1.0..=100.0).contains(&pct) {
                    return Err("the percentage is between 1 and 100".into());
                }
                Ok(Compact::At(pct / 100.0))
            }
        }
    }
}

/// Which limit stopped the run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stop {
    /// `--max-turns`.
    Turns,
    /// `--max-cost`.
    Cost,
    /// `--max-egress-bytes`.
    Egress,
    /// A goal's own budget (`/goal --max-turns`, `--max-cost`,
    /// `--max-egress`).
    Goal,
}

impl Stop {
    /// Its stop reason (`max_turns`, `max_cost`, `max_egress`).
    pub fn code(self) -> &'static str {
        match self {
            Stop::Turns => "max_turns",
            Stop::Cost => "max_cost",
            Stop::Egress => "max_egress",
            Stop::Goal => "goal_budget",
        }
    }

    /// From a stop reason.
    pub fn from_code(s: &str) -> Option<Stop> {
        Some(match s {
            "max_turns" => Stop::Turns,
            "max_cost" => Stop::Cost,
            "max_egress" => Stop::Egress,
            "goal_budget" => Stop::Goal,
            _ => return None,
        })
    }

    /// For people.
    pub fn reason(self) -> String {
        match self {
            Stop::Turns => "the turn limit (--max-turns) was reached".into(),
            Stop::Cost => "the cost limit (--max-cost) was reached".into(),
            Stop::Egress => {
                "the next request would pass the egress budget (--max-egress-bytes)".into()
            }
            Stop::Goal => "the goal's budget was reached (see /goal)".into(),
        }
    }
}

/// A call refused for permission: by a deny rule, a hook, or because it
/// needed an answer nobody could give.
#[derive(Clone, Debug, Serialize)]
pub struct Denial {
    /// The tool.
    pub tool_name: String,
    /// The call's id.
    pub tool_use_id: String,
    /// Its input.
    pub tool_input: Value,
    /// Why.
    pub reason: String,
}

/// A run's limits, and what counts against them. Shared by the main
/// agent and its subagents (see [`crate::agent::ToolHost::limits`]).
#[derive(Default)]
pub struct Limits {
    /// Most model requests by the main agent.
    pub max_turns: Option<u64>,
    /// Most US dollars.
    pub max_cost: Option<f64>,
    /// Most bytes out.
    pub max_egress: Option<u64>,
    /// When to summarize.
    pub compact: Compact,
    /// The price list the cost is reckoned in ([`crate::setup::App::price_api`]).
    pub price_api: String,
    turns: AtomicU64,
    sent: AtomicU64,
    reported: Mutex<f64>,
    denials: Mutex<Vec<Denial>>,
    /// The sessions whose tools' traffic counts: the main agent's and
    /// its subagents' (each its own, in cloak-agents).
    sessions: Mutex<Vec<std::sync::Arc<cloak_agents::Session>>>,
    /// A goal's ceilings, while one runs ([`Limits::set_cap`]).
    cap: Mutex<Option<Cap>>,
    /// `autocompact` from the settings, used where `compact` is the
    /// default ([`Limits::with_settings`]).
    settings: Mutex<CompactSettings>,
}

/// `autocompact` from code.toml: `[context]`'s, and each provider's own.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct CompactSettings {
    /// `[context] autocompact`.
    pub all: Option<Compact>,
    /// `[providers.NAME] autocompact`, by provider.
    pub providers: std::collections::BTreeMap<String, Compact>,
}

impl CompactSettings {
    /// From the settings.
    pub fn from_config(c: &crate::config::Config) -> CompactSettings {
        CompactSettings {
            all: c.context.autocompact.map(|a| a.0),
            providers: c
                .providers
                .iter()
                .filter_map(|(n, p)| p.autocompact.map(|a| (n.clone(), a.0)))
                .collect(),
        }
    }

    /// The setting for `provider`: its own, else `[context]`'s.
    pub fn for_provider(&self, provider: &str) -> Option<Compact> {
        self.providers.get(provider).copied().or(self.all)
    }
}

/// Ceilings on the run's running totals, set while a goal works (its
/// budget added to what was used when it started): reaching one stops
/// the turn with [`Stop::Goal`], the run's own limits still apply.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Cap {
    /// Main-agent model requests, in all.
    pub turns: Option<u64>,
    /// US dollars, in all.
    pub cost: Option<f64>,
    /// Bytes out, in all.
    pub egress: Option<u64>,
}

impl Limits {
    /// These limits, with nothing counted yet; the cost reckoned in
    /// `price_api`'s list.
    pub fn new(
        max_turns: Option<u64>,
        max_cost: Option<f64>,
        max_egress: Option<u64>,
        compact: Compact,
        price_api: &str,
    ) -> Limits {
        Limits {
            max_turns,
            max_cost,
            max_egress,
            compact,
            price_api: price_api.into(),
            ..Default::default()
        }
    }

    /// With code.toml's `autocompact` settings (they count where no
    /// `--autocompact` was given).
    pub fn with_settings(self, settings: CompactSettings) -> Limits {
        *self.settings.lock().unwrap() = settings;
        self
    }

    /// Whether any limit is set (a goal's cap too).
    pub fn any(&self) -> bool {
        self.max_turns.is_some()
            || self.max_cost.is_some()
            || self.max_egress.is_some()
            || self.cap().is_some()
    }

    /// Sets (or with None, ends) a goal's ceilings.
    pub fn set_cap(&self, cap: Option<Cap>) {
        *self.cap.lock().unwrap() = cap;
    }

    /// The goal's ceilings, while one runs.
    pub fn cap(&self) -> Option<Cap> {
        *self.cap.lock().unwrap()
    }

    /// Whether the cost needs counting before a request.
    fn counts_cost(&self) -> bool {
        self.max_cost.is_some() || self.cap().is_some_and(|c| c.cost.is_some())
    }

    /// Whether the bytes out need counting before a request.
    fn counts_egress(&self) -> bool {
        self.max_egress.is_some() || self.cap().is_some_and(|c| c.egress.is_some())
    }

    /// The main agent's model requests so far.
    pub fn turns(&self) -> u64 {
        self.turns.load(Ordering::Relaxed)
    }

    /// Adds a cost the backend reported itself (a CLI provider's).
    pub fn add_reported(&self, usd: f64) {
        *self.reported.lock().unwrap() += usd;
    }

    /// The cost so far: `usage` (the main agent's) at the rates for
    /// `model`, plus what was reported. None: no price is known.
    pub fn cost(&self, model: &str, usage: &Usage) -> Option<f64> {
        let reported = *self.reported.lock().unwrap();
        let priced = crate::model::prices::cost(&self.price_api, model, usage);
        match priced {
            Some(c) => Some(c + reported),
            None if reported > 0.0 => Some(reported),
            None if *usage == Usage::default() => Some(0.0),
            None => None,
        }
    }

    /// Bytes out so far: model requests counted here, and what the
    /// tools of `session` and of every session seen before (a
    /// subagent's) sent, from cloak-agents' traffic lists.
    pub fn egress(&self, session: &std::sync::Arc<cloak_agents::Session>) -> u64 {
        self.sent.load(Ordering::Relaxed) + self.tools_sent(session)
    }

    /// What tools sent, in `session` (now counted too) and the others
    /// seen.
    fn tools_sent(&self, session: &std::sync::Arc<cloak_agents::Session>) -> u64 {
        let mut all = self.sessions.lock().unwrap();
        if !all.iter().any(|s| std::sync::Arc::ptr_eq(s, session)) {
            all.push(session.clone());
        }
        all.iter().map(|s| tool_bytes(s)).sum()
    }

    /// Notes a refused call.
    pub fn deny(&self, tool: &str, id: &str, input: &Value, why: &str) {
        self.denials.lock().unwrap().push(Denial {
            tool_name: tool.into(),
            tool_use_id: id.into(),
            tool_input: input.clone(),
            reason: why.into(),
        });
    }

    /// The refused calls so far.
    pub fn denials(&self) -> Vec<Denial> {
        self.denials.lock().unwrap().clone()
    }

    /// Before a model request of `bytes` (by the main agent if `main`):
    /// Err if it would pass a limit, else it's counted.
    pub fn before_request(
        &self,
        main: bool,
        cost: Option<f64>,
        bytes: u64,
        tools_sent: u64,
    ) -> Result<(), Stop> {
        if main
            && let Some(max) = self.max_turns
            && self.turns() >= max
        {
            return Err(Stop::Turns);
        }
        if let (Some(max), Some(c)) = (self.max_cost, cost)
            && c >= max
        {
            return Err(Stop::Cost);
        }
        if let Some(max) = self.max_egress {
            let used = self.sent.load(Ordering::Relaxed) + tools_sent;
            if used.saturating_add(bytes) > max {
                return Err(Stop::Egress);
            }
        }
        if let Some(cap) = self.cap() {
            let used = self.sent.load(Ordering::Relaxed) + tools_sent;
            if (main && cap.turns.is_some_and(|max| self.turns() >= max))
                || matches!((cap.cost, cost), (Some(max), Some(c)) if c >= max)
                || cap
                    .egress
                    .is_some_and(|max| used.saturating_add(bytes) > max)
            {
                return Err(Stop::Goal);
            }
        }
        if main {
            self.turns.fetch_add(1, Ordering::Relaxed);
        }
        self.sent.fetch_add(bytes, Ordering::Relaxed);
        Ok(())
    }
}

/// What tools sent out in this session: each one's bytes sent where it
/// was counted apart, else both ways (an upper bound). The model's own
/// traffic (`model:...`) is left out: [`Limits`] counts its requests.
pub fn tool_bytes(session: &cloak_agents::Session) -> u64 {
    session
        .traffic()
        .iter()
        .filter(|(k, _)| !k.starts_with("model:"))
        .map(|(_, t)| if t.sent > 0 { t.sent } else { t.bytes })
        .sum()
}

/// The size of a model request's body as cloak-code builds it: the
/// system prompt, the tools and the messages.
pub fn request_bytes(system: &str, tools: &[ToolSpec], messages: &[Message]) -> u64 {
    let len = |r: serde_json::Result<Vec<u8>>| r.map(|v| v.len()).unwrap_or(0);
    (system.len() + len(serde_json::to_vec(tools)) + len(serde_json::to_vec(messages))) as u64
}

impl Agent {
    /// The limit the next model request would pass, if any (counting it
    /// otherwise).
    pub(crate) fn limit_reached(&self) -> Option<Stop> {
        let limits = self.host.limits()?;
        if !limits.any() {
            return None;
        }
        let main = self.host.agent.is_none();
        let cost = if main && limits.counts_cost() {
            limits.cost(&self.session.model, &self.session.usage)
        } else {
            None
        };
        let (bytes, tools) = if limits.counts_egress() {
            (
                request_bytes(&self.system, &self.specs, &self.session.messages),
                limits.tools_sent(self.host.ctx.agents.session()),
            )
        } else {
            (0, 0)
        };
        limits.before_request(main, cost, bytes, tools).err()
    }

    /// Whether the egress budget is spent (no more tools run).
    pub(crate) fn egress_spent(&self) -> bool {
        self.host.limits().is_some_and(|l| {
            let cap = l.cap().and_then(|c| c.egress);
            let max = match (l.max_egress, cap) {
                (Some(a), Some(b)) => Some(a.min(b)),
                (a, b) => a.or(b),
            };
            max.is_some_and(|max| l.egress(self.host.ctx.agents.session()) >= max)
        })
    }

    /// When to summarize: `--autocompact`, else the provider's own
    /// `autocompact`, else `[context]`'s, else the default.
    fn compact_setting(&self) -> Compact {
        let l = self.host.limits();
        match l.as_ref().map(|l| l.compact).unwrap_or_default() {
            Compact::Default => l
                .and_then(|l| {
                    l.settings
                        .lock()
                        .unwrap()
                        .for_provider(&self.session.provider)
                })
                .unwrap_or_default(),
            c => c,
        }
    }

    /// The share of the window past which to summarize (`default` when
    /// nothing is set), or None for never.
    pub(crate) fn compact_at(&self, default: f64) -> Option<f64> {
        match self.compact_setting() {
            Compact::Default => Some(default),
            Compact::Off => None,
            Compact::At(a) => Some(a),
        }
    }

    /// For a goal's rounds: its own share, or the setting if lower.
    pub(crate) fn compact_at_most(&self, goal: f64) -> Option<f64> {
        self.compact_at(goal).map(|a| a.min(goal))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compact_values() {
        assert_eq!(Compact::parse("off").unwrap(), Compact::Off);
        assert_eq!(Compact::parse("on").unwrap(), Compact::Default);
        assert_eq!(Compact::parse("70%").unwrap(), Compact::At(0.7));
        assert!(Compact::parse("0").is_err());
        assert!(Compact::parse("soon").is_err());
    }

    #[test]
    fn requests_stop_before_a_limit() {
        let l = Limits {
            max_turns: Some(2),
            max_egress: Some(100),
            ..Default::default()
        };
        assert_eq!(l.before_request(true, None, 40, 0), Ok(()));
        assert_eq!(l.before_request(false, None, 10, 0), Ok(()));
        // 50 sent: 60 more would pass 100.
        assert_eq!(l.before_request(true, None, 60, 0), Err(Stop::Egress));
        assert_eq!(l.before_request(true, None, 10, 0), Ok(()));
        assert_eq!(l.before_request(true, None, 1, 0), Err(Stop::Turns));
        // A subagent's requests don't count as turns.
        assert_eq!(l.before_request(false, None, 1, 0), Ok(()));
        let l = Limits {
            max_cost: Some(0.5),
            ..Default::default()
        };
        assert_eq!(l.before_request(true, Some(0.49), 0, 0), Ok(()));
        assert_eq!(l.before_request(true, Some(0.5), 0, 0), Err(Stop::Cost));
        // An unknown price can't stop it.
        assert_eq!(l.before_request(true, None, 0, 0), Ok(()));
    }

    #[test]
    fn a_goals_cap_stops_first() {
        let l = Limits {
            max_turns: Some(10),
            ..Default::default()
        };
        assert_eq!(l.before_request(true, None, 0, 0), Ok(()));
        l.set_cap(Some(Cap {
            turns: Some(2),
            egress: Some(50),
            ..Default::default()
        }));
        assert!(l.any());
        assert_eq!(l.before_request(true, None, 10, 0), Ok(()));
        assert_eq!(l.before_request(true, None, 1, 0), Err(Stop::Goal));
        l.set_cap(Some(Cap {
            egress: Some(20),
            ..Default::default()
        }));
        assert_eq!(l.before_request(true, None, 5, 6), Err(Stop::Goal));
        l.set_cap(Some(Cap {
            cost: Some(1.0),
            ..Default::default()
        }));
        assert_eq!(l.before_request(true, Some(1.5), 0, 0), Err(Stop::Goal));
        // Ended: the run's own limits only.
        l.set_cap(None);
        assert_eq!(l.before_request(true, Some(1.5), 0, 0), Ok(()));
        assert_eq!(Stop::from_code(Stop::Goal.code()), Some(Stop::Goal));
    }
}
