//! Reactions: an emoji on a message, left like a message
//! ([`What::Reaction`](crate::What::Reaction)), pointing at it by its ID.

use serde::{Deserialize, Serialize};

/// A reaction to a message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Reaction {
    /// The message's ID (its mailbox header's).
    pub to: String,
    /// The emoji; empty takes your reaction back.
    pub emoji: String,
}

impl Reaction {
    /// Checks `emoji` (one emoji, or empty to take a reaction back).
    pub fn new(to: &str, emoji: &str) -> Result<Reaction, String> {
        let r = Reaction {
            to: to.to_string(),
            emoji: emoji.to_string(),
        };
        if !r.valid() {
            return Err("not a reaction (one emoji, on a message)".into());
        }
        Ok(r)
    }

    fn valid(&self) -> bool {
        let id_ok = !self.to.is_empty()
            && self.to.len() <= 64
            && self.to.bytes().all(|b| b.is_ascii_alphanumeric());
        let emoji_ok = self.emoji.len() <= 32
            && self.emoji.chars().count() <= 8
            && !self
                .emoji
                .chars()
                .any(|c| c.is_control() || c.is_whitespace());
        id_ok && emoji_ok
    }

    /// As sent (JSON).
    pub fn to_bytes(&self) -> Vec<u8> {
        serde_json::to_vec(self).expect("json")
    }

    /// From an item's content; None if it isn't one.
    pub fn parse(data: &[u8]) -> Option<Reaction> {
        serde_json::from_slice::<Reaction>(data)
            .ok()
            .filter(Reaction::valid)
    }

    /// For showing: "reacted ❤️", or "took back a reaction".
    pub fn describe(&self) -> String {
        if self.emoji.is_empty() {
            "took back a reaction".into()
        } else {
            format!("reacted {}", self.emoji)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checks_what_it_reads() {
        let r = Reaction::new("ab12", "❤️").unwrap();
        assert_eq!(Reaction::parse(&r.to_bytes()), Some(r));
        assert!(Reaction::new("ab12", "").is_ok());
        assert!(Reaction::new("ab12", "a lot of text").is_err());
        assert!(Reaction::new("../x", "👍").is_err());
        assert!(Reaction::new("ab", "\u{1b}[2J").is_err());
        assert!(Reaction::parse(b"hello").is_none());
    }
}
