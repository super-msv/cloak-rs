//! Changing your identity key (`cloak identity rotate`) without pairing
//! again: your contacts learn the new key from a message sent with the old
//! one, and keep you as the contact they verified.
//!
//! - **The new key** is made and saved first; the old one is kept as the
//!   identity's [`previous`](crate::contacts::Identity::previous) for
//!   [`GRACE`] (as long as the relay keeps items, and some): what was sent
//!   to it meanwhile is still read, from the old mailboxes. Then it's
//!   deleted from the identity file, for good.
//! - **Contacts** (and group members you haven't paired with) each get a
//!   key change ([`What::Rotate`](crate::What::Rotate)) in their mailbox from the old key: the
//!   old key, the new one, when, and two proofs, one from each key, made
//!   from the secret each key shares with that contact (HKDF over their
//!   Diffie-Hellman, like the mailbox names). Nothing is signed, so like
//!   any one-to-one item it's deniable: the contact can check it, but
//!   can't show anyone else.
//! - **Taken** only when it came through one of their prekeys (the
//!   mailbox's [`sender_verified`](crate::mailbox::Collected::sender_verified)):
//!   then only the holder of the old key could have made it, not whoever
//!   stole the contact's own key. Without, it's refused when their prekeys
//!   were out long enough that a genuine sender would have used them, and
//!   otherwise not applied either: the contact is told to pair again. Both
//!   proofs must check out (the new key's shows its holder made the
//!   change).
//! - **Taking it** changes the contact's key (the same name, still a
//!   contact: still verified), and the member's key in every group;
//!   moves what's kept for them (prekeys, numbering, timer) to the new
//!   key; and records the change, so `cloak contacts` can say "new key
//!   (rotated, confirmed by their old key)" and their new safety number.
//!   Their old mailboxes are read for the grace period too.
//! - **Your other devices** get the new secret the same way, from your old
//!   key to itself, through their prekeys only (never a long-term slot);
//!   they keep the old key for the grace period too. A device offline for
//!   longer has to be linked again.
//! - **Groups** don't start a new epoch: your member key changes in each,
//!   and this device makes itself new sender keys, sent to the members
//!   (from the new key) before its next post.
//! - Fresh prekeys go to every contact at once, in the new key's boxes.
//!
//! Who wasn't reached (offline relay, a crash) is remembered:
//! `cloak identity rotate` again tells them, within the grace period.

use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::Link;
use crate::contacts::{Contact, Contacts, Identity, PublicKey, derive, hex_key, pair_kdf};
use crate::mailbox::{self, Collected, Content, SLACK, hex, now};
use crate::relay;

/// How long the old key is kept after a change: as long as the relay
/// keeps items, and the slack around the change of day.
pub const GRACE: u64 = relay::KEEP.as_secs() + SLACK;

/// How long a contact's key change is mentioned in `cloak contacts`.
pub const SHOWN: u64 = 30 * 86_400;

/// How long a change is remembered (to map old keys in late group
/// updates, and old mailboxes to read).
const KEPT: u64 = 400 * 86_400;

/// What a key change says.
#[derive(Clone, Serialize, Deserialize)]
struct Notice {
    #[serde(with = "hex_key")]
    old: PublicKey,
    #[serde(with = "hex_key")]
    new: PublicKey,
    /// When (Unix seconds).
    at: u64,
    /// From the secret the old key shares with the recipient.
    #[serde(with = "hex_key")]
    proof_old: [u8; 32],
    /// From the secret the new key shares with the recipient.
    #[serde(with = "hex_key")]
    proof_new: [u8; 32],
    /// The new secret: only to this identity's own other devices.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    secret: Option<String>,
}

/// A proof that the holder of `me` made the change from `old` to `new` at
/// `at`, for `peer` (who can make the same: it's deniable).
fn proof(me: &Identity, peer: &PublicKey, old: &PublicKey, new: &PublicKey, at: u64) -> [u8; 32] {
    derive(
        &pair_kdf(me, peer),
        b"cloak-send rotate",
        &[old, new, &at.to_be_bytes()],
    )
}

/// Equal, in constant time.
fn same(a: &[u8; 32], b: &[u8; 32]) -> bool {
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// A key that changed: a contact's, or this identity's own.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Changed {
    /// The key before.
    #[serde(with = "hex_key")]
    pub old: PublicKey,
    /// The key after.
    #[serde(with = "hex_key")]
    pub new: PublicKey,
    /// When it changed (the change's time, by its maker's clock).
    pub at: u64,
    /// This identity's own key.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub mine: bool,
}

/// What's kept in `rotations.json`.
#[derive(Default, Serialize, Deserialize)]
struct Log {
    #[serde(default)]
    changed: Vec<Changed>,
    /// After a change of this identity's key: the people not told yet
    /// (keys, in hex).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    untold: Vec<String>,
}

/// One writer of `rotations.json` at a time, in this process.
static LOG: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn update<R>(dir: &Path, f: impl FnOnce(&mut Log) -> R) -> Result<R, String> {
    let _lock = LOG.lock().unwrap_or_else(|e| e.into_inner());
    let path = dir.join("rotations.json");
    let mut log: Log = crate::contacts::read_secret(&path)
        .ok()
        .and_then(|t| serde_json::from_str(&t).ok())
        .unwrap_or_default();
    let t = now();
    log.changed.retain(|c| c.at + KEPT > t);
    let out = f(&mut log);
    crate::contacts::write_secret(&path, &serde_json::to_string(&log).expect("json"))
        .map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(out)
}

fn load(dir: &Path) -> Log {
    crate::contacts::read_secret(&dir.join("rotations.json"))
        .ok()
        .and_then(|t| serde_json::from_str(&t).ok())
        .unwrap_or_default()
}

/// The key changes remembered in `dir` (contacts' and your own), oldest
/// first.
pub fn changes(dir: &Path) -> Vec<Changed> {
    let t = now();
    let mut v: Vec<Changed> = load(dir)
        .changed
        .into_iter()
        .filter(|c| c.at + KEPT > t)
        .collect();
    v.sort_by_key(|c| c.at);
    v
}

/// The newest change to a contact's `key` (it's now that key) worth
/// mentioning still (within [`SHOWN`]).
pub fn recent(dir: &Path, key: &PublicKey) -> Option<Changed> {
    let t = now();
    changes(dir)
        .into_iter()
        .rev()
        .find(|c| &c.new == key && !c.mine && c.at + SHOWN > t)
}

/// What `key` is now, after the changes remembered (old keys in a group
/// update made before a member heard of the change).
pub(crate) fn current(dir: &Path, key: &PublicKey) -> PublicKey {
    let all = changes(dir);
    let mut k = *key;
    // A few hops at most (a key changed again later).
    for _ in 0..8 {
        match all.iter().find(|c| c.old == k) {
            Some(c) => k = c.new,
            None => break,
        }
    }
    k
}

/// A contact's earlier keys whose mailboxes may still hold something
/// (changed within [`GRACE`]): read along with the new key's.
pub(crate) fn older(dir: &Path, key: &PublicKey) -> Vec<PublicKey> {
    let t = now();
    changes(dir)
        .into_iter()
        .filter(|c| &c.new == key && !c.mine && c.at + GRACE + 86_400 > t)
        .map(|c| c.old)
        .collect()
}

/// What [`rotate`] did.
#[derive(Debug, Clone)]
pub struct Rotated {
    /// The key before.
    pub old: PublicKey,
    /// The key now.
    pub new: PublicKey,
    /// Until when the old key is kept (then deleted).
    pub until: u64,
    /// Who was told now.
    pub told: Vec<String>,
    /// Who couldn't be (with why): `cloak identity rotate` again tries
    /// again.
    pub untold: Vec<String>,
    /// It was a retry: the key had changed already.
    pub again: bool,
}

/// Changes this identity's key (in `dir`), and tells everyone: contacts,
/// group members, your other devices. Run again while some weren't told
/// (and the old key is still kept), it tells them; otherwise, until the
/// old key is gone, it refuses (one change at a time).
pub async fn rotate(link: &Link, dir: &Path) -> Result<Rotated, String> {
    let me = Identity::load_or_create(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    if let Some(old) = me.previous() {
        let untold = load(dir).untold;
        if untold.is_empty() {
            return Err(format!(
                "your key changed already: the old one is kept until {} (to read what was \
                 sent to it), and it can change again after that",
                date(me.previous_until().unwrap_or(0))
            ));
        }
        let (told, untold) = tell(link, dir, &old, &me).await?;
        return Ok(Rotated {
            old: *old.public(),
            new: *me.public(),
            until: me.previous_until().unwrap_or(0),
            told,
            untold,
            again: true,
        });
    }
    let people = crate::group::people(dir, &me)?;
    let until = now() + GRACE;
    let new = me.replaced_by(crate::sim::random(), until);
    let (old_key, new_key) = (*me.public(), *new.public());
    // Saved before anyone hears of it: what they send to it can be read.
    update(dir, |log| {
        log.untold = people.iter().map(|p| hex(&p.key)).collect();
        log.changed.push(Changed {
            old: old_key,
            new: new_key,
            at: now(),
            mine: true,
        });
    })?;
    new.save(dir)
        .map_err(|e| format!("{}: {e}", dir.display()))?;
    own_moved(dir, &old_key, &new_key)?;
    let new = Identity::load_or_create(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let old = new.previous().expect("just saved");
    let (told, untold) = tell(link, dir, &old, &new).await?;
    // Prekeys in the new key's boxes now, and the groups' new keys.
    for p in crate::group::people(dir, &new)? {
        if let Err(e) = crate::prekey::refresh(link, &new, &p, dir).await {
            tracing::warn!("prekeys for {}: {e}", p.name);
        }
    }
    for g in crate::group::Groups::load(dir)?.list {
        if let Err(e) = crate::group::send_new_keys(link, dir, &new, &g).await {
            tracing::warn!("@{}: {e}", g.name);
        }
    }
    Ok(Rotated {
        old: old_key,
        new: new_key,
        until,
        told,
        untold,
        again: false,
    })
}

/// This identity's key went from `old` to `new` (here, or on another
/// device): its own entries move (prekeys for its other devices, its
/// numbering), every box gets fresh prekeys, and its groups new keys.
fn own_moved(dir: &Path, old: &PublicKey, new: &PublicKey) -> Result<(), String> {
    crate::prekey::rekey(dir, old, new)?;
    crate::prekey::rotated(dir)?;
    crate::group::rekey(dir, old, new, true)?;
    let (o, n) = (mailbox::contact_scope(old), mailbox::contact_scope(new));
    mailbox::rename_scope(dir, &o, &n);
    crate::timer::rename(dir, &o, &n);
    Ok(())
}

/// Tells everyone still untold (from the old key). Who was, and who
/// wasn't (with why).
async fn tell(
    link: &Link,
    dir: &Path,
    old: &Identity,
    new: &Identity,
) -> Result<(Vec<String>, Vec<String>), String> {
    let untold = load(dir).untold;
    let people = crate::group::people(dir, new)?;
    let (mut told, mut not) = (Vec::new(), Vec::new());
    for key in untold {
        // Yourself (your other devices) under the old key, or a contact.
        let you = key == hex(old.public()) || key == hex(new.public());
        let to = if you {
            Contact {
                name: "your other devices".into(),
                key: *old.public(),
            }
        } else {
            match people.iter().find(|p| hex(&p.key) == key) {
                Some(p) => p.clone(),
                // No longer a contact or member: nobody to tell.
                None => {
                    update(dir, |log| log.untold.retain(|k| *k != key))?;
                    continue;
                }
            }
        };
        let at = now();
        let notice = Notice {
            old: *old.public(),
            new: *new.public(),
            at,
            proof_old: proof(old, &to.key, old.public(), new.public(), at),
            proof_new: proof(new, &to.key, old.public(), new.public(), at),
            secret: you.then(|| hex(new.secret())),
        };
        let json = serde_json::to_vec(&notice).expect("json");
        // To your devices: only through their prekeys (it carries the
        // secret).
        let r = mailbox::leave_checked(
            link,
            old,
            &to,
            Content::Rotate(&json),
            None,
            you,
            &mut |_, _| {},
        )
        .await;
        match r {
            Ok(_) => {
                update(dir, |log| log.untold.retain(|k| *k != key))?;
                told.push(to.name);
            }
            Err(e) => not.push(format!("{}: {e}", to.name)),
        }
    }
    Ok((told, not))
}

/// What became of a key change that was collected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Taken {
    /// A contact's (or member's) new key, taken: their name, and the new
    /// key.
    Theirs(String, PublicKey),
    /// This identity's new key, from another of its devices.
    Mine(PublicKey),
    /// Not taken, and why (in words).
    Refused(String),
    /// Had already.
    Already,
}

impl Taken {
    /// What to tell the user.
    pub fn describe(&self, me: &PublicKey) -> String {
        match self {
            Taken::Theirs(name, key) => format!(
                "{name} changed their key (confirmed by their old one): still your verified \
                 contact. New safety number: {}",
                crate::contacts::safety_number(me, key)
            ),
            Taken::Mine(_) => "Your key changed on another of your devices: this one has the \
                               new key too"
                .into(),
            Taken::Refused(why) => why.clone(),
            Taken::Already => String::new(),
        }
    }
}

/// Takes a key change `c` collected from `from` (see the module's docs);
/// `me` is who collected it. Its data is replaced by what became of it, in
/// words (see [`Taken::describe`]).
pub(crate) fn take(dir: &Path, me: &Identity, from: &Contact, c: &mut Collected) -> Taken {
    let taken = judge(dir, me, from, c);
    let current = Identity::load_or_create(dir)
        .map(|i| *i.public())
        .unwrap_or(*me.public());
    if taken != Taken::Already {
        tracing::info!("{}", taken.describe(&current));
    }
    c.data = Some(taken.describe(&current).into_bytes());
    taken
}

fn judge(dir: &Path, me: &Identity, from: &Contact, c: &Collected) -> Taken {
    let name = crate::transfer::clean(&from.name);
    let refuse = |why: &str| Taken::Refused(format!("A key change said to be from {name} {why}"));
    let Some(n) = c
        .data
        .as_deref()
        .and_then(|d| serde_json::from_slice::<Notice>(d).ok())
    else {
        return refuse("was damaged: not taken");
    };
    if n.old != from.key || n.new == n.old {
        return refuse("didn't come from their key: not taken");
    }
    let t = now();
    if n.at > t + SLACK || n.at + GRACE + 86_400 < t {
        return refuse("is too old: not taken");
    }
    let ok_old = same(&n.proof_old, &proof(me, &n.old, &n.old, &n.new, n.at));
    let ok_new = same(&n.proof_new, &proof(me, &n.new, &n.old, &n.new, n.at));
    if !ok_old || !ok_new {
        return refuse("wasn't made with both their old and new keys: not taken");
    }
    // Your own other device.
    if &from.key == me.public() {
        let Ok(now_me) = Identity::load_or_create(dir) else {
            return refuse("couldn't be saved");
        };
        if now_me.public() == &n.new {
            return Taken::Already;
        }
        if !(c.sender_verified && c.forward_secret) {
            return Taken::Refused(
                "A key change from your other device didn't come through this device's \
                 prekeys: not taken. Link this device again (`cloak devices link`)"
                    .into(),
            );
        }
        let Some(secret) = n.secret.as_deref().and_then(unhex32) else {
            return refuse("carried no key: not taken");
        };
        let new = now_me.replaced_by(secret, t + GRACE);
        if new.public() != &n.new {
            return refuse("carried the wrong key: not taken");
        }
        let saved = update(dir, |log| {
            log.changed.push(Changed {
                old: n.old,
                new: n.new,
                at: n.at,
                mine: true,
            })
        })
        .and_then(|()| new.save(dir).map_err(|e| e.to_string()))
        .and_then(|()| own_moved(dir, &n.old, &n.new));
        return match saved {
            Ok(()) => Taken::Mine(n.new),
            Err(e) => refuse(&format!("couldn't be saved ({e})")),
        };
    }
    if n.secret.is_some() {
        return refuse("carried a secret key: not taken");
    }
    if crate::rotate::current(dir, &n.old) == n.new {
        return Taken::Already;
    }
    if !c.sender_verified {
        if crate::prekey::established(dir, &n.old) {
            return refuse(
                "didn't come through your prekeys, so whoever has your own key could have \
                 made it: not taken",
            );
        }
        return refuse(
            "couldn't be checked (it didn't come through your prekeys): not taken. To be \
             sure of their new key, pair with them again (`cloak pair`) and compare safety \
             numbers",
        );
    }
    match theirs_moved(dir, &n.old, &n.new, n.at) {
        Ok(()) => Taken::Theirs(name, n.new),
        Err(e) => refuse(&format!("couldn't be saved ({e})")),
    }
}

/// A contact's (or member's) key went from `old` to `new`: their contact
/// entry, their place in groups, what's kept for them.
fn theirs_moved(dir: &Path, old: &PublicKey, new: &PublicKey, at: u64) -> Result<(), String> {
    let mut contacts = Contacts::load(dir).map_err(|e| e.to_string())?;
    if let Some(c) = contacts.list.iter_mut().find(|c| &c.key == old) {
        c.key = *new;
        contacts.save().map_err(|e| e.to_string())?;
    }
    crate::group::rekey(dir, old, new, false)?;
    crate::prekey::rekey(dir, old, new)?;
    let (o, n) = (mailbox::contact_scope(old), mailbox::contact_scope(new));
    mailbox::rename_scope(dir, &o, &n);
    crate::timer::rename(dir, &o, &n);
    update(dir, |log| {
        log.changed.push(Changed {
            old: *old,
            new: *new,
            at,
            mine: false,
        })
    })
}

fn unhex32(text: &str) -> Option<[u8; 32]> {
    if text.len() != 64 || !text.is_ascii() {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&text[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}

/// A date (UTC), like 2026-12-26.
pub fn date(t: u64) -> String {
    let days = (t / 86_400) as i64;
    // Civil from days (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    format!("{}-{m:02}-{d:02}", if m <= 2 { y + 1 } else { y })
}

/// For tests: a key change from `old` to `new`, made for `to` (with
/// proofs made by whoever holds `old` and `new`), as it travels.
#[doc(hidden)]
pub fn notice_for_tests(old: &Identity, new: &Identity, to: &PublicKey) -> Vec<u8> {
    let at = now();
    serde_json::to_vec(&Notice {
        old: *old.public(),
        new: *new.public(),
        at,
        proof_old: proof(old, to, old.public(), new.public(), at),
        proof_new: proof(new, to, old.public(), new.public(), at),
        secret: None,
    })
    .expect("json")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mailbox::Header;
    use crate::transfer::{Offer, What};

    fn dir(name: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("cloak-rotate-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn item(data: Vec<u8>, verified: bool) -> Collected {
        Collected {
            header: Header {
                id: hex(&rand::random::<[u8; 16]>()),
                at: now(),
                offer: Offer {
                    what: What::Rotate,
                    name: String::new(),
                    size: Some(data.len() as u64),
                    resume: false,
                    reply_to: None,
                },
                seq: 0,
                stream: String::new(),
                timer: 0,
                pad: String::new(),
            },
            saved: None,
            data: Some(data),
            forward_secret: verified,
            sender_verified: verified,
        }
    }

    /// sam, who has alex as a contact; alex's old and new keys.
    fn setup(name: &str) -> (std::path::PathBuf, Identity, Identity, Identity, Contact) {
        let d = dir(name);
        let sam = Identity::load_or_create(&d).unwrap();
        let (alex, alex2) = (Identity::generate(), Identity::generate());
        let mut list = Contacts::load(&d).unwrap();
        let contact = Contact {
            name: "alex".into(),
            key: *alex.public(),
        };
        list.add(contact.clone());
        list.save().unwrap();
        (d, sam, alex, alex2, contact)
    }

    #[test]
    fn a_genuine_change_is_taken_and_keeps_the_contact() {
        let (d, sam, alex, alex2, from) = setup("genuine");
        let mut c = item(notice_for_tests(&alex, &alex2, sam.public()), true);
        let taken = take(&d, &sam, &from, &mut c);
        assert_eq!(taken, Taken::Theirs("alex".into(), *alex2.public()));
        let list = Contacts::load(&d).unwrap();
        assert_eq!(list.get("alex").unwrap().key, *alex2.public());
        assert_eq!(list.list.len(), 1);
        assert!(recent(&d, alex2.public()).is_some());
        assert_eq!(current(&d, alex.public()), *alex2.public());
        assert_eq!(older(&d, alex2.public()), [*alex.public()]);
        let text = String::from_utf8(c.data.unwrap()).unwrap();
        assert!(text.contains("still your verified contact"), "{text}");
        // Again: nothing more.
        let mut again = item(notice_for_tests(&alex, &alex2, sam.public()), true);
        assert_eq!(take(&d, &sam, &from, &mut again), Taken::Already);
    }

    #[test]
    fn forged_changes_are_refused() {
        let (d, sam, alex, alex2, from) = setup("forged");
        let mallory = Identity::generate();
        // Made by someone without alex's old key: its proof is wrong.
        let forged = notice_for_tests(&mallory, &alex2, sam.public());
        let mut v: serde_json::Value = serde_json::from_slice(&forged).unwrap();
        v["old"] = serde_json::Value::String(hex(alex.public()));
        let mut c = item(serde_json::to_vec(&v).unwrap(), true);
        assert!(matches!(take(&d, &sam, &from, &mut c), Taken::Refused(_)));
        // A new key whose holder didn't take part.
        let half = notice_for_tests(&alex, &alex2, sam.public());
        let mut v: serde_json::Value = serde_json::from_slice(&half).unwrap();
        v["new"] = serde_json::Value::String(hex(mallory.public()));
        let mut c = item(serde_json::to_vec(&v).unwrap(), true);
        assert!(matches!(take(&d, &sam, &from, &mut c), Taken::Refused(_)));
        // Genuine proofs, but not through sam's prekeys (sam has none out
        // yet): not applied, pair again.
        let mut c = item(notice_for_tests(&alex, &alex2, sam.public()), false);
        let Taken::Refused(why) = take(&d, &sam, &from, &mut c) else {
            panic!("taken")
        };
        assert!(why.contains("pair with them again"), "{why}");
        // Someone else's change, sent as if from alex.
        let mut c = item(notice_for_tests(&mallory, &alex2, sam.public()), true);
        assert!(matches!(take(&d, &sam, &from, &mut c), Taken::Refused(_)));
        // A secret key for a contact: never.
        let mut v: serde_json::Value =
            serde_json::from_slice(&notice_for_tests(&alex, &alex2, sam.public())).unwrap();
        v["secret"] = serde_json::Value::String(hex(&[7u8; 32]));
        let mut c = item(serde_json::to_vec(&v).unwrap(), true);
        assert!(matches!(take(&d, &sam, &from, &mut c), Taken::Refused(_)));
        // Nothing changed.
        assert_eq!(
            Contacts::load(&d).unwrap().get("alex").unwrap().key,
            *alex.public()
        );
        assert!(changes(&d).is_empty());
    }

    #[test]
    fn the_old_key_is_deleted_after_the_grace_period() {
        let d = dir("grace");
        let me = Identity::load_or_create(&d).unwrap();
        let new = me.replaced_by([9; 32], now() + 100);
        new.save(&d).unwrap();
        let loaded = Identity::load_or_create(&d).unwrap();
        assert_eq!(loaded.previous().unwrap().public(), me.public());
        let text = crate::contacts::read_secret(&d.join("identity.json")).unwrap();
        assert!(text.contains("previous"));
        // Past it: gone from the file.
        let gone = me.replaced_by([9; 32], now() - 1);
        gone.save(&d).unwrap();
        let loaded = Identity::load_or_create(&d).unwrap();
        assert!(loaded.previous().is_none());
        let text = crate::contacts::read_secret(&d.join("identity.json")).unwrap();
        assert!(!text.contains("previous"), "{text}");
        assert!(!text.contains(&hex(me.secret())));
    }

    #[test]
    fn dates() {
        assert_eq!(date(0), "1970-01-01");
        assert_eq!(date(1_798_243_200), "2026-12-26");
        assert_eq!(date(951_782_400), "2000-02-29");
    }
}
