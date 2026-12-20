//! `/goal`: a long-running objective. The agent works on it round after
//! round (each a turn, as if you'd said "carry on") until it says the
//! goal is done, the goal's budget or a run limit is reached, it needs
//! you, or you stop it (esc).
//!
//! ```text
//! /goal make every test in crates/parser pass
//! /goal --max-cost 2 --max-turns 40 port the CLI to clap 4
//! /goal                 how it's going
//! /goal stop            stop it (it's kept, paused)
//! /goal resume          carry on with a paused one
//! ```
//!
//! Each round's reply ends with a `GOAL: DONE`, `GOAL: CONTINUE` or
//! `GOAL: NEEDS USER: why` line ([`verdict`]); a reply without one stops
//! the goal and asks you, so it never runs on by mistake. Progress is
//! the to-do list (the model keeps it as it works) and the goal itself,
//! both saved with the session, so `-c` or `/resume` brings them back.
//!
//! The budget ([`Budget`]) is the goal's own, on top of the run's
//! `--max-turns`, `--max-cost` and `--max-egress-bytes`: model requests,
//! US dollars and bytes out, checked before every request (a
//! [`crate::limits::Cap`]). Between rounds the conversation is
//! summarized once it's past [`COMPACT_AT`] of the context window.

use serde::{Deserialize, Serialize};

use crate::limits::Cap;
use crate::tools::misc::Todo;

/// A goal's model requests unless `--max-turns` says.
pub const DEFAULT_TURNS: u64 = 100;
/// A goal's US dollars unless `--max-cost` says (where the price is
/// known).
pub const DEFAULT_COST: f64 = 10.0;
/// A goal's bytes out unless `--max-egress` says.
pub const DEFAULT_EGRESS: u64 = 200_000_000;
/// The share of the context window past which older turns are
/// summarized between rounds (sooner than in a turn: long runs keep
/// room to work).
pub const COMPACT_AT: f64 = 0.6;

/// What a goal may use.
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub struct Budget {
    /// Main-agent model requests.
    pub max_turns: Option<u64>,
    /// US dollars.
    pub max_cost: Option<f64>,
    /// Bytes out (model requests and tools' traffic).
    pub max_egress: Option<u64>,
}

impl Default for Budget {
    fn default() -> Budget {
        Budget {
            max_turns: Some(DEFAULT_TURNS),
            max_cost: Some(DEFAULT_COST),
            max_egress: Some(DEFAULT_EGRESS),
        }
    }
}

impl Budget {
    /// For people: `100 requests · $10.00 · 200 MB out`.
    pub fn describe(&self) -> String {
        let mut v = Vec::new();
        if let Some(t) = self.max_turns {
            v.push(format!("{t} requests"));
        }
        if let Some(c) = self.max_cost {
            v.push(format!("${c:.2}"));
        }
        if let Some(e) = self.max_egress {
            v.push(format!("{} out", bytes(e)));
        }
        if v.is_empty() {
            "no limit".into()
        } else {
            v.join(" · ")
        }
    }
}

/// `200 MB`, `1.5 GB`, `40 kB`.
pub fn bytes(n: u64) -> String {
    match n {
        0..=999 => format!("{n} B"),
        1_000..=999_999 => format!("{:.0} kB", n as f64 / 1e3),
        1_000_000..=999_999_999 => format!("{:.0} MB", n as f64 / 1e6),
        _ => format!("{:.1} GB", n as f64 / 1e9),
    }
}

/// A byte count as typed: `500k`, `2M`, `1G`, `none`.
fn parse_bytes(s: &str) -> Result<Option<u64>, String> {
    let t = s.trim().to_ascii_lowercase();
    if matches!(t.as_str(), "none" | "off") {
        return Ok(None);
    }
    let t = t.trim_end_matches('b');
    let (num, mult) = match t.chars().last() {
        Some('k') => (&t[..t.len() - 1], 1e3),
        Some('m') => (&t[..t.len() - 1], 1e6),
        Some('g') => (&t[..t.len() - 1], 1e9),
        _ => (t, 1.0),
    };
    let n: f64 = num
        .trim()
        .parse()
        .map_err(|_| format!("`{s}` isn't a number of bytes (500k, 2M and 1G work too)"))?;
    if n <= 0.0 {
        return Err("the egress budget is more than 0".into());
    }
    Ok(Some((n * mult) as u64))
}

/// `/goal`'s words: `--max-turns N`, `--max-cost USD`, `--max-egress
/// BYTES` (each `none` for no limit) anywhere before the goal's text.
pub fn parse_args(args: &str) -> Result<(Budget, String), String> {
    let mut b = Budget::default();
    let mut words = args.split_whitespace().peekable();
    let mut text = Vec::new();
    while let Some(w) = words.next() {
        let (flag, inline) = match w.split_once('=') {
            Some((f, v)) if w.starts_with("--") => (f, Some(v.to_string())),
            _ => (w, None),
        };
        let mut value = |name: &str| {
            inline
                .clone()
                .or_else(|| words.next().map(str::to_string))
                .ok_or(format!("{name} needs a value"))
        };
        match flag {
            "--max-turns" | "--turns" => {
                let v = value("--max-turns")?;
                b.max_turns = if matches!(v.as_str(), "none" | "off") {
                    None
                } else {
                    let n: u64 = v
                        .parse()
                        .map_err(|_| format!("`{v}` isn't a number of requests"))?;
                    if n == 0 {
                        return Err("a goal needs at least one request".into());
                    }
                    Some(n)
                };
            }
            "--max-cost" | "--cost" | "--budget" => {
                let v = value("--max-cost")?;
                b.max_cost = if matches!(v.as_str(), "none" | "off") {
                    None
                } else {
                    let c: f64 = v
                        .trim_start_matches('$')
                        .parse()
                        .map_err(|_| format!("`{v}` isn't an amount in US dollars"))?;
                    if c <= 0.0 {
                        return Err("the cost budget is more than 0".into());
                    }
                    Some(c)
                };
            }
            "--max-egress" | "--egress" => b.max_egress = parse_bytes(&value("--max-egress")?)?,
            _ => {
                text.push(w);
                text.extend(words.by_ref());
            }
        }
    }
    Ok((b, text.join(" ")))
}

/// What a round's reply said about the goal.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// It's done.
    Done,
    /// More to do.
    Continue,
    /// It needs you: why.
    NeedsUser(String),
    /// It didn't say.
    Unsaid,
}

/// The `GOAL: …` line at the end of a round's reply.
pub fn verdict(reply: &str) -> Verdict {
    for line in reply.lines().rev().take(6) {
        let l = line
            .trim()
            .trim_matches(|c: char| c == '`' || c == '*' || c == '_' || c == '#')
            .trim();
        let upper = l.to_ascii_uppercase();
        let Some(rest) = upper.strip_prefix("GOAL:").or(upper.strip_prefix("GOAL ")) else {
            continue;
        };
        let rest = rest.trim();
        let original = l[l.len() - rest.len()..].trim();
        if rest.starts_with("DONE") || rest.starts_with("COMPLETE") {
            return Verdict::Done;
        }
        if rest.starts_with("CONTINUE") {
            return Verdict::Continue;
        }
        if let Some(r) = rest
            .strip_prefix("NEEDS USER")
            .or(rest.strip_prefix("NEED USER"))
            .or(rest.strip_prefix("BLOCKED"))
        {
            let why = original[original.len() - r.len()..]
                .trim()
                .trim_start_matches([':', '-', '—'])
                .trim();
            return Verdict::NeedsUser(if why.is_empty() {
                "it needs your input".into()
            } else {
                why.to_string()
            });
        }
    }
    Verdict::Unsaid
}

/// Where a goal stands.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "state", content = "why")]
pub enum Status {
    /// Being worked on.
    Working,
    /// Stopped by you, or the session ended: `/goal resume` carries on.
    Paused,
    /// Done, the model said.
    Done,
    /// It needs you: why.
    NeedsUser(String),
    /// A budget or limit was reached: which.
    Limit(String),
    /// The model failed: how.
    Failed(String),
}

impl Status {
    /// For people.
    pub fn describe(&self) -> String {
        match self {
            Status::Working => "working".into(),
            Status::Paused => "paused (/goal resume carries on)".into(),
            Status::Done => "done".into(),
            Status::NeedsUser(w) => format!("needs you: {w}"),
            Status::Limit(w) => format!("stopped: {w}"),
            Status::Failed(w) => format!("failed: {w}"),
        }
    }

    /// It can be carried on with `/goal resume`.
    pub fn resumable(&self) -> bool {
        !matches!(self, Status::Working | Status::Done)
    }
}

/// What's been used: requests, dollars (when priced), bytes out.
#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Used {
    /// Main-agent model requests.
    pub turns: u64,
    /// US dollars, when the price is known.
    pub cost: Option<f64>,
    /// Bytes out.
    pub egress: u64,
}

impl Used {
    /// `now` minus `then`: what a stretch used.
    pub fn since(now: Used, then: Used) -> Used {
        Used {
            turns: now.turns.saturating_sub(then.turns),
            cost: match (now.cost, then.cost) {
                (Some(a), Some(b)) => Some((a - b).max(0.0)),
                (a, _) => a,
            },
            egress: now.egress.saturating_sub(then.egress),
        }
    }

    /// This plus `more`.
    pub fn plus(self, more: Used) -> Used {
        Used {
            turns: self.turns + more.turns,
            cost: match (self.cost, more.cost) {
                (Some(a), Some(b)) => Some(a + b),
                (a, b) => a.or(b),
            },
            egress: self.egress + more.egress,
        }
    }
}

/// A goal, saved with its session.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Goal {
    /// What it is, as you typed it.
    pub text: String,
    /// What it may use.
    pub budget: Budget,
    /// Where it stands.
    pub status: Status,
    /// Rounds so far.
    pub rounds: u64,
    /// When it started (Unix seconds).
    pub started: u64,
    /// What it used so far.
    pub used: Used,
    /// The to-do list as it was after the last round.
    #[serde(default)]
    pub todos: Vec<Todo>,
    /// The model's last words on it (the reply's last lines).
    #[serde(default)]
    pub last: String,
}

/// What follows a round.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Next {
    /// Another round.
    Continue,
    /// It ended (the status says how).
    Ended,
}

impl Goal {
    /// A new goal, working.
    pub fn new(text: &str, budget: Budget) -> Goal {
        Goal {
            text: text.trim().to_string(),
            budget,
            status: Status::Working,
            rounds: 0,
            started: crate::session::now(),
            used: Used::default(),
            todos: Vec::new(),
            last: String::new(),
        }
    }

    /// The message for the next round.
    pub fn prompt(&self) -> String {
        if self.rounds == 0 {
            format!("Goal: {}", self.text)
        } else {
            "Carry on with the goal.".into()
        }
    }

    /// The note that goes with it: how to work, and how to say where
    /// the goal stands.
    pub fn note(&self) -> String {
        let left = self.left();
        format!(
            "You're working on a long-running goal, in rounds, without the user watching each \
             step: \"{}\". This is round {}; budget left: {}. Keep the to-do list (the todo \
             tool) current: it's how the user follows your progress. Work in steps you can \
             check (build, tests). End every reply with exactly one of these lines: `GOAL: \
             DONE` when the goal is fully met and checked, `GOAL: CONTINUE` when there's more \
             you can do on your own, or `GOAL: NEEDS USER: <what you need>` when you need a \
             decision, access or information only the user can give.",
            self.text,
            self.rounds + 1,
            left.describe()
        )
    }

    /// The budget not used yet.
    pub fn left(&self) -> Budget {
        Budget {
            max_turns: self
                .budget
                .max_turns
                .map(|m| m.saturating_sub(self.used.turns)),
            max_cost: self
                .budget
                .max_cost
                .map(|m| (m - self.used.cost.unwrap_or(0.0)).max(0.0)),
            max_egress: self
                .budget
                .max_egress
                .map(|m| m.saturating_sub(self.used.egress)),
        }
    }

    /// The budget is spent: which part, for people.
    pub fn spent(&self) -> Option<String> {
        let left = self.left();
        if left.max_turns == Some(0) {
            return Some(format!(
                "its {} requests are used (/goal --max-turns)",
                self.budget.max_turns.unwrap_or(0)
            ));
        }
        if left.max_cost.is_some_and(|c| c <= 0.0) {
            return Some(format!(
                "its ${:.2} are spent (/goal --max-cost)",
                self.budget.max_cost.unwrap_or(0.0)
            ));
        }
        if left.max_egress == Some(0) {
            return Some(format!(
                "its {} out are used (/goal --max-egress)",
                bytes(self.budget.max_egress.unwrap_or(0))
            ));
        }
        None
    }

    /// The ceilings for the next round, given the run's totals now.
    pub fn cap(&self, now: Used) -> Cap {
        let left = self.left();
        Cap {
            turns: left.max_turns.map(|t| now.turns + t),
            cost: left.max_cost.map(|c| now.cost.unwrap_or(0.0) + c),
            egress: left.max_egress.map(|e| now.egress + e),
        }
    }

    /// After a round that used `used`, ended with `stop` (the turn's stop
    /// reason) and replied `reply`: where the goal stands, and whether
    /// another round follows.
    pub fn after_round(&mut self, used: Used, stop: &str, reply: &str) -> Next {
        self.rounds += 1;
        self.used = self.used.plus(used);
        self.last = reply
            .lines()
            .rev()
            .filter(|l| !l.trim().is_empty())
            .take(3)
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect::<Vec<_>>()
            .join("\n");
        self.status = match stop {
            "interrupted" => Status::Paused,
            "goal_budget" => Status::Limit(
                self.spent()
                    .unwrap_or_else(|| "its budget was reached (/goal)".into()),
            ),
            s if crate::limits::Stop::from_code(s).is_some() => Status::Limit(
                crate::limits::Stop::from_code(s)
                    .map(|s| s.reason())
                    .unwrap_or_default(),
            ),
            "end_turn" | "" => match verdict(reply) {
                Verdict::Done => Status::Done,
                Verdict::NeedsUser(w) => Status::NeedsUser(w),
                Verdict::Unsaid => Status::NeedsUser(
                    "the reply didn't say whether the goal is done, so it stopped to check \
                     with you"
                        .into(),
                ),
                Verdict::Continue => match self.spent() {
                    Some(s) => Status::Limit(s),
                    None => Status::Working,
                },
            },
            other => Status::Failed(format!("the turn ended with `{other}`")),
        };
        if self.status == Status::Working {
            Next::Continue
        } else {
            Next::Ended
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn arguments() {
        let (b, t) = parse_args("fix the tests").unwrap();
        assert_eq!(b, Budget::default());
        assert_eq!(t, "fix the tests");
        let (b, t) =
            parse_args("--max-turns 5 --max-cost $1.50 --max-egress=2M port it to --max-x")
                .unwrap();
        assert_eq!(b.max_turns, Some(5));
        assert_eq!(b.max_cost, Some(1.5));
        assert_eq!(b.max_egress, Some(2_000_000));
        // Flags stop at the text.
        assert_eq!(t, "port it to --max-x");
        let (b, _) = parse_args("--max-cost none x").unwrap();
        assert_eq!(b.max_cost, None);
        assert!(parse_args("--max-turns 0 x").is_err());
        assert!(parse_args("--max-cost").is_err());
        assert_eq!(
            Budget::default().describe(),
            "100 requests · $10.00 · 200 MB out"
        );
    }

    #[test]
    fn verdicts() {
        assert_eq!(verdict("All green.\n\nGOAL: DONE"), Verdict::Done);
        assert_eq!(verdict("**GOAL: CONTINUE**\n"), Verdict::Continue);
        assert_eq!(
            verdict("GOAL: NEEDS USER: which database should it use?"),
            Verdict::NeedsUser("which database should it use?".into())
        );
        assert_eq!(verdict("`goal: done`"), Verdict::Done);
        assert_eq!(verdict("I think we're done."), Verdict::Unsaid);
    }

    fn round(turns: u64, cost: f64) -> Used {
        Used {
            turns,
            cost: Some(cost),
            egress: 1000,
        }
    }

    /// Rounds until the model says it's done.
    #[test]
    fn a_goal_finishes() {
        let mut g = Goal::new("make the tests pass", Budget::default());
        assert_eq!(g.prompt(), "Goal: make the tests pass");
        assert!(g.note().contains("round 1"));
        assert_eq!(
            g.after_round(round(3, 0.1), "end_turn", "Fixed one.\nGOAL: CONTINUE"),
            Next::Continue
        );
        assert_eq!(g.prompt(), "Carry on with the goal.");
        assert!(g.note().contains("round 2"));
        assert!(g.note().contains("97 requests"));
        assert_eq!(
            g.after_round(round(2, 0.1), "end_turn", "All pass.\nGOAL: DONE"),
            Next::Ended
        );
        assert_eq!(g.status, Status::Done);
        assert_eq!(g.rounds, 2);
        assert_eq!(g.used.turns, 5);
        assert!(g.last.contains("All pass."));
        assert!(!g.status.resumable());
    }

    /// The budget: spent between rounds, or reached mid-round (the cap
    /// stopped the turn).
    #[test]
    fn a_goal_hits_its_limit() {
        let b = Budget {
            max_turns: Some(4),
            max_cost: Some(1.0),
            max_egress: None,
        };
        let mut g = Goal::new("x", b);
        let cap = g.cap(Used {
            turns: 10,
            cost: Some(0.5),
            egress: 7,
        });
        assert_eq!(cap.turns, Some(14));
        assert_eq!(cap.cost, Some(1.5));
        assert_eq!(cap.egress, None);
        assert_eq!(
            g.after_round(round(4, 0.2), "end_turn", "GOAL: CONTINUE"),
            Next::Ended
        );
        assert!(matches!(&g.status, Status::Limit(w) if w.contains("4 requests")));
        assert!(g.status.resumable());
        let mut g = Goal::new("x", b);
        assert_eq!(
            g.after_round(round(2, 1.0), "goal_budget", "[stopped]"),
            Next::Ended
        );
        assert!(matches!(&g.status, Status::Limit(w) if w.contains("$1.00")));
        // The run's own limit.
        let mut g = Goal::new("x", Budget::default());
        g.after_round(round(1, 0.0), "max_egress", "");
        assert!(matches!(&g.status, Status::Limit(w) if w.contains("--max-egress-bytes")));
    }

    /// It stops to ask, when it says so or says nothing.
    #[test]
    fn a_goal_needs_the_user() {
        let mut g = Goal::new("deploy", Budget::default());
        assert_eq!(
            g.after_round(
                round(1, 0.0),
                "end_turn",
                "GOAL: NEEDS USER: the deploy key"
            ),
            Next::Ended
        );
        assert_eq!(g.status, Status::NeedsUser("the deploy key".into()));
        let mut g = Goal::new("deploy", Budget::default());
        g.after_round(round(1, 0.0), "end_turn", "Done, I think.");
        assert!(matches!(g.status, Status::NeedsUser(_)));
        let mut g = Goal::new("deploy", Budget::default());
        g.after_round(round(1, 0.0), "interrupted", "");
        assert_eq!(g.status, Status::Paused);
        // Saved and read back.
        let back: Goal = serde_json::from_str(&serde_json::to_string(&g).unwrap()).unwrap();
        assert_eq!(back, g);
    }
}
