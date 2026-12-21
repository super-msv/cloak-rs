//! Deleting your messages for everyone: a note, left like a message
//! ([`What::Delete`](crate::What::Delete)), naming them by their IDs. The
//! other side's app deletes them from its history, if they're yours there.
//! A copy someone already made (a screenshot, the text pasted elsewhere,
//! a file they saved) stays theirs.

use serde::{Deserialize, Serialize};

/// The most messages one note deletes.
pub const MAX: usize = 100;

/// Your messages to delete, by ID.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Unsend {
    /// The messages' IDs (their mailbox headers').
    pub ids: Vec<String>,
}

impl Unsend {
    /// Checks `ids`: one to [`MAX`] message IDs.
    ///
    /// # Examples
    ///
    /// ```
    /// use cloak_send::unsend::Unsend;
    ///
    /// let u = Unsend::new(&["a1b2c3".to_string()]).unwrap();
    /// assert_eq!(Unsend::parse(&u.to_bytes()), Some(u));
    /// assert!(Unsend::new(&[]).is_err());
    /// assert!(Unsend::new(&["../x".to_string()]).is_err());
    /// ```
    pub fn new(ids: &[String]) -> Result<Unsend, String> {
        let u = Unsend { ids: ids.to_vec() };
        if !u.valid() {
            return Err(format!("not messages to delete (1 to {MAX} message IDs)"));
        }
        Ok(u)
    }

    fn valid(&self) -> bool {
        (1..=MAX).contains(&self.ids.len())
            && self.ids.iter().all(|id| {
                !id.is_empty() && id.len() <= 64 && id.bytes().all(|b| b.is_ascii_alphanumeric())
            })
    }

    /// As sent (JSON).
    pub fn to_bytes(&self) -> Vec<u8> {
        serde_json::to_vec(self).expect("json")
    }

    /// From an item's content; None if it isn't one.
    pub fn parse(data: &[u8]) -> Option<Unsend> {
        serde_json::from_slice::<Unsend>(data)
            .ok()
            .filter(Unsend::valid)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checks_what_it_reads() {
        let ids: Vec<String> = (0..MAX).map(|i| format!("id{i}")).collect();
        assert!(Unsend::new(&ids).is_ok());
        let more: Vec<String> = (0..=MAX).map(|i| format!("id{i}")).collect();
        assert!(Unsend::new(&more).is_err());
        assert!(Unsend::new(&["a".repeat(65)]).is_err());
        assert!(Unsend::parse(b"hello").is_none());
        assert!(Unsend::parse(br#"{"ids":[]}"#).is_none());
    }
}
