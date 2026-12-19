//! cloak-code's permission questions as ACP's `session/request_permission`,
//! and the editor's answers back.
//!
//! The decision whether to ask is the tool host's, the same as in the
//! terminal UI; this only puts the question. The editor can answer:
//!
//! - **once** (`allow_once`): [`Answer::Yes`];
//! - **always for this session** (`allow_always`), only where the terminal
//!   offers "don't ask again": [`Answer::Always`] with [`Scope::Session`]
//!   (a rule for a tool call, the host for a connection). Never for what
//!   asks every time (a protected path, an `ask` rule, a risky action in a
//!   session that read untrusted content): there's no such option, and an
//!   answer naming one anyway counts as a no;
//! - **reject** (`reject_once`), or nothing (the prompt was cancelled):
//!   [`Answer::No`].
//!
//! Keeping a rule beyond the session (the project's, yours) or adding a
//! host to the egress profile stays in the terminal UI and code.toml.

use serde_json::{Value, json};

use crate::agent::{Answer, Ask};
use crate::permissions::Scope;

/// Option ids.
pub const ONCE: &str = "allow-once";
/// "Always, for this session".
pub const SESSION: &str = "allow-session";
/// "No".
pub const REJECT: &str = "reject";

/// What a question offers, as an [`Ask`] describes it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Offer {
    /// The rule "always" adds, for a tool call (empty: none is offered).
    pub rule: String,
    /// The host, for a connection question.
    pub host: Option<String>,
}

impl Offer {
    /// What `ask` offers.
    pub fn of(ask: &Ask) -> Offer {
        Offer {
            rule: ask.rule.clone(),
            host: ask
                .egress
                .as_ref()
                .map(|q| q.host.clone())
                .or_else(|| ask.host.clone()),
        }
    }

    /// Whether "always, for this session" is offered.
    pub fn always(&self) -> bool {
        self.host.is_some() || !self.rule.is_empty()
    }

    /// The options, in ACP's shape.
    pub fn options(&self) -> Vec<Value> {
        let mut v = vec![json!({"optionId": ONCE, "name": "Yes, this once", "kind": "allow_once"})];
        if self.always() {
            let name = match &self.host {
                Some(h) => format!("Yes, allow {h} for this session"),
                None => format!("Yes, allow {} for this session", self.rule),
            };
            v.push(json!({"optionId": SESSION, "name": name, "kind": "allow_always"}));
        }
        v.push(json!({"optionId": REJECT, "name": "No", "kind": "reject_once"}));
        v
    }

    /// The answer an editor's response means (`result` of
    /// `session/request_permission`; Err: it failed, or there was none).
    pub fn answer(&self, result: Result<&Value, ()>) -> Answer {
        let Ok(r) = result else {
            return Answer::No(None);
        };
        let outcome = &r["outcome"];
        if outcome["outcome"] != "selected" {
            return Answer::No(None);
        }
        match outcome["optionId"].as_str() {
            Some(ONCE) => Answer::Yes,
            Some(SESSION) if self.always() => Answer::Always(Scope::Session),
            _ => Answer::No(None),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn chosen(id: &str) -> Value {
        json!({"outcome": {"outcome": "selected", "optionId": id}})
    }

    #[test]
    fn sticky_questions_never_offer_always() {
        let sticky = Offer {
            rule: String::new(),
            host: None,
        };
        let ids: Vec<_> = sticky
            .options()
            .iter()
            .map(|o| o["kind"].as_str().unwrap().to_string())
            .collect();
        assert_eq!(ids, ["allow_once", "reject_once"]);
        // An editor naming it anyway gets a no.
        assert_eq!(sticky.answer(Ok(&chosen(SESSION))), Answer::No(None));
        assert_eq!(sticky.answer(Ok(&chosen(ONCE))), Answer::Yes);
    }

    #[test]
    fn answers_map_to_the_terminals() {
        let o = Offer {
            rule: "shell(make*)".into(),
            host: None,
        };
        assert_eq!(o.options().len(), 3);
        assert!(
            o.options()[1]["name"]
                .as_str()
                .unwrap()
                .contains("shell(make*)")
        );
        assert_eq!(o.answer(Ok(&chosen(ONCE))), Answer::Yes);
        assert_eq!(
            o.answer(Ok(&chosen(SESSION))),
            Answer::Always(Scope::Session)
        );
        assert_eq!(o.answer(Ok(&chosen(REJECT))), Answer::No(None));
        assert_eq!(o.answer(Ok(&chosen("made-up"))), Answer::No(None));
        assert_eq!(
            o.answer(Ok(&json!({"outcome": {"outcome": "cancelled"}}))),
            Answer::No(None)
        );
        assert_eq!(o.answer(Ok(&json!("nonsense"))), Answer::No(None));
        assert_eq!(o.answer(Err(())), Answer::No(None));
        let h = Offer {
            rule: String::new(),
            host: Some("docs.rs".into()),
        };
        assert!(h.options()[1]["name"].as_str().unwrap().contains("docs.rs"));
        assert_eq!(
            h.answer(Ok(&chosen(SESSION))),
            Answer::Always(Scope::Session)
        );
    }
}
