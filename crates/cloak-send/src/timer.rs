//! Disappearing messages: for each contact and each group, a time after
//! which messages are deleted from the history kept on either side.
//!
//! - The setting is agreed in the conversation itself: whoever changes it
//!   leaves a [`What::Timer`](crate::What::Timer) item (a [`Setting`]),
//!   which sets it on the other side too ([`crate::mailbox::set_timer`],
//!   [`crate::group::set_timer`]), and both sides show it as "NAME set
//!   messages to disappear after 1 day" ([`notice`]). The latest change
//!   wins, by when it was made.
//! - Every message carries its sender's setting at the time
//!   ([`Header::timer`]), and disappears that long after it was sent
//!   ([`Header::expires_at`]), whatever the setting is later.
//! - The settings are kept in `timers.json` in the contacts folder, by
//!   conversation: `c:KEY` for a contact, `g:ID` for a group.
//! - It's a courtesy between people who trust each other, not a defence:
//!   it deletes messages from the apps' histories, not from screens,
//!   copies, or a changed app. The command line keeps no history (it
//!   prints what arrives); an app that keeps one deletes each message at
//!   its `expires_at`.

use std::collections::BTreeMap;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::mailbox::Header;

/// The longest timer: a year.
pub const MAX: u64 = 365 * 86_400;
/// The shortest: half a minute.
pub const MIN: u64 = 30;

/// What a [`What::Timer`](crate::What::Timer) item says.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Setting {
    /// Seconds; 0: messages stay.
    pub secs: u64,
    /// Between your own linked devices: which conversation it's for
    /// (`c:KEY`). Otherwise the conversation it arrives in.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
}

impl Setting {
    /// As sent (JSON).
    pub fn to_bytes(&self) -> Vec<u8> {
        serde_json::to_vec(self).expect("json")
    }

    /// A setting, if `data` is one (and in range).
    pub fn parse(data: &[u8]) -> Option<Setting> {
        let s: Setting = serde_json::from_slice(data).ok()?;
        (s.secs == 0 || (MIN..=MAX).contains(&s.secs)).then_some(s)
    }
}

#[derive(Clone, Copy, Default, Serialize, Deserialize)]
struct Kept {
    secs: u64,
    /// When it was set (the change's time, by its sender's clock).
    at: u64,
}

/// One writer of `timers.json` at a time, in this process.
static TIMERS: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn load(dir: &Path) -> BTreeMap<String, Kept> {
    crate::contacts::read_secret(&dir.join("timers.json"))
        .ok()
        .and_then(|t| serde_json::from_str(&t).ok())
        .unwrap_or_default()
}

fn save(dir: &Path, all: &BTreeMap<String, Kept>) {
    let path = dir.join("timers.json");
    let text = serde_json::to_string(all).expect("json");
    if let Err(e) = crate::contacts::write_secret(&path, &text) {
        tracing::warn!("{}: {e}", path.display());
    }
}

/// The timer for a conversation (`c:KEY` or `g:ID`), in seconds; 0: off.
pub fn get(dir: &Path, scope: &str) -> u64 {
    load(dir).get(scope).map_or(0, |k| k.secs)
}

/// The timer for a contact, by their key.
pub fn for_contact(dir: &Path, key: &crate::contacts::PublicKey) -> u64 {
    get(dir, &crate::mailbox::contact_scope(key))
}

/// The timer for a group, by its ID.
pub fn for_group(dir: &Path, id: &str) -> u64 {
    get(dir, &format!("g:{id}"))
}

/// Sets a conversation's timer, as changed at `at`, unless a later change
/// is kept already. Whether it changed.
pub(crate) fn set(dir: &Path, scope: &str, secs: u64, at: u64) -> bool {
    let _lock = TIMERS.lock().unwrap_or_else(|e| e.into_inner());
    let mut all = load(dir);
    let old = all.get(scope).copied().unwrap_or_default();
    if at < old.at {
        return false;
    }
    // Kept when off too: an older change arriving late mustn't undo it.
    all.insert(scope.to_string(), Kept { secs, at });
    save(dir, &all);
    old.secs != secs
}

/// Moves a conversation's timer to a new scope (a contact's key changed,
/// see [`crate::rotate`]).
pub(crate) fn rename(dir: &Path, old: &str, new: &str) {
    let _lock = TIMERS.lock().unwrap_or_else(|e| e.into_inner());
    let mut all = load(dir);
    if let Some(k) = all.remove(old) {
        all.entry(new.to_string()).or_insert(k);
        save(dir, &all);
    }
}

/// Forgets a conversation's timer (a contact or group gone).
pub fn forget(dir: &Path, scope: &str) {
    let _lock = TIMERS.lock().unwrap_or_else(|e| e.into_inner());
    let mut all = load(dir);
    if all.remove(scope).is_some() {
        save(dir, &all);
    }
}

/// A duration like `30s`, `10m`, `1h`, `1d`, `2w`, or `off`.
pub fn parse(text: &str) -> Result<u64, String> {
    let t = text.trim().to_ascii_lowercase();
    if matches!(t.as_str(), "off" | "0" | "never" | "none") {
        return Ok(0);
    }
    let bad = || format!("`{text}`: give a time like 30m, 8h, 1d or 1w, or `off`");
    let split = t.find(|c: char| !c.is_ascii_digit()).ok_or_else(bad)?;
    let (n, unit) = t.split_at(split);
    let n: u64 = n.parse().map_err(|_| bad())?;
    let unit = match unit {
        "s" | "sec" | "secs" | "second" | "seconds" => 1,
        "m" | "min" | "mins" | "minute" | "minutes" => 60,
        "h" | "hour" | "hours" => 3600,
        "d" | "day" | "days" => 86_400,
        "w" | "week" | "weeks" => 7 * 86_400,
        _ => return Err(bad()),
    };
    let secs = n.checked_mul(unit).ok_or_else(bad)?;
    if !(MIN..=MAX).contains(&secs) {
        return Err("a timer is from 30 seconds to a year".into());
    }
    Ok(secs)
}

/// A timer in words: "1 day", "8 hours", "off".
pub fn describe(secs: u64) -> String {
    if secs == 0 {
        return "off".into();
    }
    let (n, unit) = [
        (7 * 86_400, "week"),
        (86_400, "day"),
        (3600, "hour"),
        (60, "minute"),
    ]
    .into_iter()
    .find(|(u, _)| secs >= *u && secs.is_multiple_of(*u))
    .map_or((secs, "second"), |(u, name)| (secs / u, name));
    if n == 1 {
        format!("1 {unit}")
    } else {
        format!("{n} {unit}s")
    }
}

/// What to show when `who` ("you", or a name) changed the timer.
pub fn notice(who: &str, secs: u64) -> String {
    if secs == 0 {
        format!("{who} turned off disappearing messages")
    } else {
        format!("{who} set messages to disappear after {}", describe(secs))
    }
}

impl Header {
    /// When the message should disappear from the history kept on either
    /// side (Unix seconds); None: it stays.
    pub fn expires_at(&self) -> Option<u64> {
        (self.timer > 0).then(|| self.at.saturating_add(self.timer))
    }
}

/// Whether a message that disappears at `expires_at` is due at `now`.
pub fn expired(expires_at: Option<u64>, now: u64) -> bool {
    expires_at.is_some_and(|t| t <= now)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn durations() {
        assert_eq!(parse("1d"), Ok(86_400));
        assert_eq!(parse("8h"), Ok(8 * 3600));
        assert_eq!(parse("2 weeks").ok(), None);
        assert_eq!(parse("2weeks"), Ok(14 * 86_400));
        assert_eq!(parse("off"), Ok(0));
        assert!(parse("5s").is_err());
        assert!(parse("400d").is_err());
        assert!(parse("soon").is_err());
        assert_eq!(describe(86_400), "1 day");
        assert_eq!(describe(3 * 3600), "3 hours");
        assert_eq!(describe(90), "90 seconds");
        assert_eq!(describe(14 * 86_400), "2 weeks");
        assert_eq!(
            notice("sam", 86_400),
            "sam set messages to disappear after 1 day"
        );
        assert_eq!(notice("you", 0), "you turned off disappearing messages");
    }

    #[test]
    fn the_latest_change_wins() {
        let d = std::env::temp_dir().join(format!("cloak-timers-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        assert_eq!(get(&d, "c:x"), 0);
        assert!(set(&d, "c:x", 3600, 100));
        // An older change, arriving late, doesn't undo it.
        assert!(!set(&d, "c:x", 60, 50));
        assert_eq!(get(&d, "c:x"), 3600);
        assert!(set(&d, "c:x", 0, 200));
        assert!(!set(&d, "c:x", 60, 150));
        assert_eq!(get(&d, "c:x"), 0);
        assert!(Setting::parse(br#"{"secs": 10}"#).is_none());
        assert_eq!(Setting::parse(br#"{"secs": 60}"#).unwrap().secs, 60);
        assert!(expired(Some(5), 5) && !expired(Some(6), 5) && !expired(None, 5));
    }
}
