//! A scripted model, for tests and deterministic runs
//! (`cloak-code --fake-model SCRIPT.json`, or `--fake-model echo`).
//!
//! A script is a JSON list of turns, each answered in order:
//!
//! ```json
//! [
//!   {"text": "Let me look.", "tools": [{"name": "read", "input": {"path": "src/main.rs"}}]},
//!   {"text": "It prints hello."}
//! ]
//! ```
//!
//! A turn with `"wait_ms": 5000` takes that long to answer, like a slow
//! model (Esc or a signal stops it).
//!
//! It takes images; `{"turns": [...], "vision": false}` makes it a model
//! that doesn't.
//!
//! Subagents get scripts of their own: the object form names them by the
//! agent's description, or its name (`explore`, `general`, a custom
//! agent's). An agent without one follows the main script.
//!
//! ```json
//! {
//!   "turns": [
//!     {"tools": [{"name": "task", "input": {"agent": "explore", "description": "find main", "prompt": "Where is main?"}}]},
//!     {"text": "It's in src/main.rs."}
//!   ],
//!   "agents": {
//!     "explore": [
//!       {"tools": [{"name": "grep", "input": {"pattern": "fn main"}}]},
//!       {"text": "src/main.rs:1"}
//!     ]
//!   }
//! }
//! ```

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use serde::Deserialize;
use serde_json::Value;
use tokio::sync::mpsc::UnboundedSender;
use tokio_util::sync::CancellationToken;

use super::{Block, Event, Message, ModelError, Provider, Reply, Request, Role, StopReason, Usage};

/// One scripted answer.
#[derive(Clone, Debug, Default, Deserialize)]
pub struct Turn {
    /// Text to say.
    #[serde(default)]
    pub text: String,
    /// Tools to call.
    #[serde(default)]
    pub tools: Vec<Call>,
}

/// A scripted tool call.
#[derive(Clone, Debug, Deserialize)]
pub struct Call {
    /// The tool.
    pub name: String,
    /// Its input.
    #[serde(default)]
    pub input: Value,
}

/// A script in its object form: the main turns and the subagents'.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Script {
    #[serde(default)]
    turns: Vec<Turn>,
    #[serde(default)]
    agents: BTreeMap<String, Vec<Turn>>,
    #[serde(default = "yes")]
    vision: bool,
}

fn yes() -> bool {
    true
}

/// The scripted model. Every request it got is kept, for tests.
pub struct Fake {
    turns: Mutex<Vec<Turn>>,
    /// How long each turn takes to answer, in milliseconds (`wait_ms`),
    /// in the same order.
    waits: Mutex<Vec<u64>>,
    echo: bool,
    /// It takes images (the default).
    pub vision: bool,
    /// The subagents' scripts, shared by them all (a subagent's own
    /// subagents find theirs here too).
    agents: Agents,
    /// The requests.
    pub seen: Mutex<Vec<Seen>>,
}

type Agents = Arc<Mutex<BTreeMap<String, Arc<Fake>>>>;

/// One request the fake got: system prompt, tool names, messages.
pub type Seen = (String, Vec<String>, Vec<Message>);

impl Fake {
    /// Answers with these turns, then says the script is over.
    pub fn new(turns: Vec<Turn>) -> Fake {
        Fake::sharing(turns, Agents::default())
    }

    fn sharing(turns: Vec<Turn>, agents: Agents) -> Fake {
        Fake {
            turns: Mutex::new(turns.into_iter().rev().collect()),
            waits: Mutex::default(),
            echo: false,
            vision: true,
            agents,
            seen: Mutex::new(Vec::new()),
        }
    }

    /// Answers every message with its own text.
    pub fn echo() -> Fake {
        Fake {
            echo: true,
            ..Fake::new(Vec::new())
        }
    }

    /// With a script for the subagent called `key` (its description or
    /// its name).
    pub fn with_agent(self, key: &str, turns: Vec<Turn>) -> Fake {
        let child = Arc::new(Fake::sharing(turns, self.agents.clone()));
        self.agents.lock().unwrap().insert(key.to_string(), child);
        self
    }

    /// A subagent's own scripted model, by description or name.
    pub fn agent(&self, key: &str) -> Option<Arc<Fake>> {
        self.agents.lock().unwrap().get(key).cloned()
    }

    /// From `--fake-model`: `echo`, or a script file.
    pub fn from_arg(arg: &str) -> Result<Fake, String> {
        if arg == "echo" {
            return Ok(Fake::echo());
        }
        let text = std::fs::read_to_string(arg).map_err(|e| format!("{arg}: {e}"))?;
        Fake::from_script(&text).map_err(|e| format!("{arg}: {e}"))
    }

    /// From a script's text: a list of turns, or `{"turns", "agents"}`.
    pub fn from_script(text: &str) -> Result<Fake, String> {
        let value: Value = serde_json::from_str(text).map_err(|e| format!("not JSON: {e}"))?;
        // Each turn's `wait_ms`, read beside it.
        let waits: Vec<u64> = value
            .get("turns")
            .unwrap_or(&value)
            .as_array()
            .map(|a| {
                a.iter()
                    .map(|t| t["wait_ms"].as_u64().unwrap_or(0))
                    .collect()
            })
            .unwrap_or_default();
        let script = if value.is_array() {
            serde_json::from_value(value).map(|turns| Script {
                turns,
                agents: BTreeMap::new(),
                vision: true,
            })
        } else {
            serde_json::from_value(value)
        }
        .map_err(|e| format!("not a script: {e}"))?;
        let mut fake = Fake::new(script.turns);
        *fake.waits.lock().unwrap() = waits.into_iter().rev().collect();
        fake.vision = script.vision;
        for (k, turns) in script.agents {
            fake = fake.with_agent(&k, turns);
        }
        Ok(fake)
    }
}

#[async_trait::async_trait]
impl Provider for Fake {
    fn name(&self) -> &str {
        "fake"
    }

    fn vision(&self) -> bool {
        self.vision
    }

    fn for_subagent(&self, agent: &str, description: &str) -> Option<Arc<dyn Provider>> {
        self.agent(description)
            .or_else(|| self.agent(agent))
            .map(|f| f as Arc<dyn Provider>)
    }

    async fn send(
        &self,
        request: &Request<'_>,
        events: &UnboundedSender<Event>,
        cancel: &CancellationToken,
    ) -> Result<Reply, ModelError> {
        if cancel.is_cancelled() {
            return Err(ModelError::cancelled());
        }
        self.seen.lock().unwrap().push((
            request.system.to_string(),
            request.tools.iter().map(|t| t.name.clone()).collect(),
            request.messages.to_vec(),
        ));
        let turn = if self.echo {
            let last = request
                .messages
                .iter()
                .rev()
                .find(|m| m.role == Role::User && !m.text().is_empty())
                .map(Message::text)
                .unwrap_or_default();
            Turn {
                text: format!("You said: {last}"),
                tools: Vec::new(),
            }
        } else {
            let wait = self.waits.lock().unwrap().pop().unwrap_or(0);
            if wait > 0 {
                tokio::select! {
                    _ = tokio::time::sleep(std::time::Duration::from_millis(wait)) => {}
                    _ = cancel.cancelled() => return Err(ModelError::cancelled()),
                }
            }
            self.turns.lock().unwrap().pop().unwrap_or(Turn {
                text: "(the fake model's script is over)".into(),
                tools: Vec::new(),
            })
        };
        let mut content = Vec::new();
        if !turn.text.is_empty() {
            // Streamed in pieces, like a real model.
            for piece in turn.text.split_inclusive(' ') {
                let _ = events.send(Event::Text(piece.to_string()));
            }
            content.push(Block::Text { text: turn.text });
        }
        let n = self.seen.lock().unwrap().len();
        for (i, c) in turn.tools.iter().enumerate() {
            let id = format!("fake_{n}_{i}");
            let _ = events.send(Event::ToolStart {
                id: id.clone(),
                name: c.name.clone(),
            });
            content.push(Block::ToolUse {
                id,
                name: c.name.clone(),
                input: c.input.clone(),
            });
        }
        let stop = if turn.tools.is_empty() {
            StopReason::EndTurn
        } else {
            StopReason::ToolUse
        };
        // A rough count, so the context meter moves.
        let chars: usize = request
            .messages
            .iter()
            .map(Message::approx_len)
            .sum::<usize>()
            + request.system.len();
        let usage = Usage {
            input: (chars / 4) as u64,
            output: 10,
            ..Usage::default()
        };
        let _ = events.send(Event::Usage(usage));
        Ok(Reply {
            message: Message {
                role: Role::Assistant,
                content,
            },
            usage,
            stop,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scripts_in_both_forms() {
        let f = Fake::from_script(r#"[{"text": "hi"}]"#).unwrap();
        assert!(f.agent("explore").is_none());
        let f = Fake::from_script(
            r#"{"turns": [{"text": "main"}], "agents": {"explore": [{"text": "sub"}]}}"#,
        )
        .unwrap();
        assert!(f.agent("explore").is_some());
        assert!(f.for_subagent("explore", "find it").is_some());
        assert!(f.for_subagent("general", "find it").is_none());
        assert!(Fake::from_script(r#"{"turn": []}"#).is_err());
    }
}
