//! Groups: messages and files for several contacts at once, live or
//! offline, through one mailbox on the relay.
//!
//! - **Members** are introduced by whoever adds them: you get their keys
//!   from that member, and see them as "added by …" (whoever told you of
//!   them, whatever the update claims) until you pair with them yourself.
//!   An invite to a new group is taken only from one of your contacts;
//!   changes only from a current member, and not when they came without
//!   your prekeys from someone who should have used them (see
//!   [`crate::mailbox`]: whoever has your identity key could have made
//!   those).
//! - **Epochs.** Every change of members starts a new epoch, with a new
//!   group secret (which names the group's mailbox, a new name every day)
//!   and new keys, so whoever was removed can't read on. The state goes to
//!   each member over
//!   the one-to-one mailboxes ([`Content::Group`]), and each member then
//!   sends every other its own **sender key** for the epoch the same way.
//! - **Items** in the group mailbox are frames, each encrypted with the
//!   sender's key (XChaCha20-Poly1305) and signed with their signing key
//!   (Ed25519), so one member can't pose as another. The frames are bound
//!   to the sending member and signing key, their item, their order and
//!   the last one, and nothing outside the encryption says who sent them.
//!   A sender key carries a signature by its signing key over the epoch
//!   and the member, and a reader takes it for no other member, so one
//!   member can't pass off another's key as theirs.
//! - **Not deniable**: those signatures are Ed25519, so a member who keeps
//!   an item can show anyone that the holder of that signing key sent it
//!   (and the sender key it came with, from the one-to-one item, says
//!   whose it is). One-to-one items aren't signed, and are deniable.
//! - **New sender keys** every week (or 500 items), and after
//!   a restore: a device makes itself a new chain and signing key, and
//!   sends them to the members before its next item, so whoever stole its
//!   group keys can't read what it posts after that. Removing a member
//!   starts a new epoch, with new keys all round. Members read items without deleting
//!   them; the relay expires them after 7 days (and drops the oldest when
//!   the mailbox fills: like all mailboxes, it's best effort).
//! - **Forward secrecy** within an epoch, by a symmetric ratchet: a sender
//!   key is the start of a chain. Each item takes the next link: its
//!   message key is HKDF(chain, "msg"), and the chain moves on to
//!   HKDF(chain, "next"), the old one forgotten. Readers keep each
//!   sender's chain where it got to, and the message keys of items skipped
//!   over (up to [`SKIPPED_MAX`]) until those arrive; a key is deleted once
//!   used. So whoever gets a member's keys later can't read the items it
//!   had already read (or sent), only those still to come and the skipped
//!   ones. Which sender and link an item uses is in its first frame,
//!   encrypted with a key from the epoch's secret (the relay doesn't see
//!   it). The keys travel in one-to-one items, which are forward secret
//!   and post-quantum when the recipient has prekeys (see
//!   [`crate::mailbox`]).
//! - **Disappearing messages**: a group's timer is set with a
//!   [`What::Timer`] item (see [`crate::timer`]).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::Sha256;

use crate::Link;
use crate::contacts::{Contact, Contacts, Identity, PublicKey, derive, epoch, hex_key};
use crate::mailbox::{self, Content, Header, RawBox, Seen, hex, now};
use crate::relay;
use crate::transfer::{Offer, What};

/// Most members in a group.
pub const MEMBERS_MAX: usize = 50;
/// Plaintext in one frame.
const FRAME: usize = 60 * 1024;
const NONCE: usize = 24;
const SIG: usize = 64;
const AAD: &[u8] = b"cloak-send group v2";
/// How far past the last link read a reader follows a sender's chain.
const AHEAD_MAX: u32 = 2000;
/// Message keys of skipped items kept per sender at most (the oldest go
/// first).
pub const SKIPPED_MAX: usize = 1000;

/// Someone in a group.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Member {
    /// Their identity's public key.
    #[serde(with = "hex_key")]
    pub key: PublicKey,
    /// What whoever added them calls them.
    pub name: String,
    /// Who added them.
    #[serde(with = "hex_key")]
    pub added_by: PublicKey,
}

/// A member's keys for one epoch: where its chain is (the chain key for
/// link `index`), and its signing key. Readers also keep the message keys
/// of links they skipped.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct SenderKey {
    #[serde(with = "hex_key")]
    key: [u8; 32],
    #[serde(with = "hex_key")]
    verify: [u8; 32],
    #[serde(default)]
    index: u32,
    /// Message keys by link, in hex: items skipped over, not read yet.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    skipped: BTreeMap<u32, String>,
    /// The signing key's signature over the epoch and the member it's
    /// for, in hex: proves the member holds it, so another member can't
    /// pass it off as theirs.
    #[serde(default)]
    bind: String,
    /// When a reader got it (Unix seconds).
    #[serde(default, skip_serializing_if = "is_zero")]
    added: u64,
}

fn is_zero(n: &u64) -> bool {
    *n == 0
}

/// What a sender key's [`bind`](SenderKey::bind) signs: the epoch (its
/// number, and a hash of its secret, which names the group) and the
/// member.
fn binding(number: u64, secret: &[u8; 32], member: &PublicKey) -> Vec<u8> {
    use sha2::Digest;
    let mut m = b"cloak-send group sender v1".to_vec();
    m.extend_from_slice(&Sha256::digest(secret));
    m.extend_from_slice(&number.to_be_bytes());
    m.extend_from_slice(member);
    m
}

/// One step of the ratchet: `label` is "msg" (a message key) or "next"
/// (the next chain key).
fn ratchet(chain: &[u8; 32], label: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    Hkdf::<Sha256>::new(Some(b"cloak-send group ratchet"), chain)
        .expand(label, &mut out)
        .expect("32 bytes is a valid length");
    out
}

impl SenderKey {
    /// The message key of link `index`, and the state once it's used (the
    /// key deleted, the chain moved past it). None: used already, skipped
    /// too long ago, or too far ahead.
    fn take(&self, index: u32) -> Option<([u8; 32], SenderKey)> {
        let mut next = self.clone();
        if index < self.index {
            let key = next.skipped.remove(&index)?;
            return Some((unhex32(&key)?, next));
        }
        if index - self.index > AHEAD_MAX {
            return None;
        }
        let mut chain = self.key;
        for i in self.index..index {
            next.skipped.insert(i, hex(&ratchet(&chain, b"msg")));
            chain = ratchet(&chain, b"next");
        }
        let key = ratchet(&chain, b"msg");
        next.key = ratchet(&chain, b"next");
        next.index = index + 1;
        while next.skipped.len() > SKIPPED_MAX {
            next.skipped.pop_first();
        }
        Some((key, next))
    }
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

#[derive(Clone, Serialize, Deserialize)]
struct Epoch {
    number: u64,
    #[serde(with = "hex_key")]
    secret: [u8; 32],
    members: Vec<Member>,
    /// This device's chain key, for its next item (link `my_next`).
    #[serde(with = "hex_key")]
    my_key: [u8; 32],
    #[serde(default)]
    my_next: u32,
    #[serde(with = "hex_key")]
    my_signing: [u8; 32],
    /// Everyone else's keys (and your other devices'), by member key
    /// (hex); several for linked devices.
    senders: BTreeMap<String, Vec<SenderKey>>,
    /// When a newer epoch replaced it.
    #[serde(default)]
    ended: Option<u64>,
    /// When this device's chain and signing key were made: they're made
    /// anew every [`ROTATE`] (see [`Epoch::rotate`]).
    #[serde(default)]
    my_since: u64,
    /// This device's keys changed and not every member has them yet.
    #[serde(default)]
    my_unsent: bool,
}

/// How often a device makes itself a new sender key (chain and signing
/// key) in a group, and sends it to the members over the one-to-one
/// mailboxes: whoever stole a member's group keys can then no longer read
/// what that device posts.
const ROTATE: u64 = 7 * 86_400;
/// And after how many items, at most.
const ROTATE_LINKS: u32 = 500;
/// How long a reader keeps a member's sender key once that member has a
/// newer one (their items with it may still be on the relay).
const SENDER_KEEP: u64 = ROTATE + 9 * 86_400;

impl Epoch {
    fn new(number: u64, secret: [u8; 32], members: Vec<Member>) -> Epoch {
        Epoch {
            number,
            secret,
            members,
            my_key: crate::sim::random(),
            my_next: 0,
            my_signing: crate::sim::random(),
            senders: BTreeMap::new(),
            ended: None,
            my_since: now(),
            my_unsent: false,
        }
    }

    fn my_verify(&self) -> [u8; 32] {
        SigningKey::from_bytes(&self.my_signing)
            .verifying_key()
            .to_bytes()
    }

    /// This device's keys as others get them (`me` is this member): its
    /// chain from the next item on.
    fn mine(&self, me: &PublicKey) -> SenderKey {
        let bind = SigningKey::from_bytes(&self.my_signing)
            .sign(&binding(self.number, &self.secret, me))
            .to_bytes();
        SenderKey {
            key: self.my_key,
            verify: self.my_verify(),
            index: self.my_next,
            skipped: BTreeMap::new(),
            bind: hex(&bind),
            added: 0,
        }
    }

    /// Whether this device's keys are due to be made anew.
    fn due(&self, t: u64) -> bool {
        self.my_since + ROTATE <= t || self.my_next >= ROTATE_LINKS
    }

    /// Makes this device a new chain and signing key, to be sent to the
    /// members before its next item.
    fn rotate(&mut self) {
        self.my_key = crate::sim::random();
        self.my_signing = crate::sim::random();
        self.my_next = 0;
        self.my_since = now();
        self.my_unsent = true;
    }

    /// Moves this device's chain on: the link and message key for its
    /// next item. The old chain key is gone.
    fn advance(&mut self) -> (u32, [u8; 32]) {
        let index = self.my_next;
        let key = ratchet(&self.my_key, b"msg");
        self.my_key = ratchet(&self.my_key, b"next");
        self.my_next += 1;
        (index, key)
    }

    /// The key an item's first frame (who sent it, which link) is
    /// encrypted with: from the epoch's secret, which only members have.
    fn tag_key(&self, group: &str) -> [u8; 32] {
        let kdf = Hkdf::<Sha256>::new(Some(b"cloak-send group v1"), &self.secret);
        derive(&kdf, b"cloak-send group tag", &[group.as_bytes()])
    }

    fn has(&self, key: &PublicKey) -> bool {
        self.members.iter().any(|m| &m.key == key)
    }

    /// Adds a member's (or device's) keys; ones already known (by their
    /// signing key) stay where their chain got to. Refused (false) unless
    /// it's bound to that member by its own signing key, and not already
    /// another member's: a member can't pass off someone else's key as
    /// theirs (to have that one's items shown as theirs, or ignored).
    fn add_sender(&mut self, member: &PublicKey, key: SenderKey) -> bool {
        // Your own, back from your other devices: you don't read your own
        // items, and a copy of your chain would undo its forward secrecy.
        if key.verify == self.my_verify() {
            return true;
        }
        let bound = VerifyingKey::from_bytes(&key.verify).is_ok_and(|v| {
            unhex64(&key.bind).is_some_and(|sig| {
                v.verify_strict(
                    &binding(self.number, &self.secret, member),
                    &Signature::from_bytes(&sig),
                )
                .is_ok()
            })
        });
        let who = hex(member);
        let elsewhere = self
            .senders
            .iter()
            .any(|(m, keys)| *m != who && keys.iter().any(|k| k.verify == key.verify));
        if !bound || elsewhere {
            return false;
        }
        let t = now();
        let keys = self.senders.entry(who).or_default();
        if !keys.iter().any(|k| k.verify == key.verify) {
            keys.push(SenderKey {
                skipped: BTreeMap::new(),
                added: t,
                ..key
            });
        }
        // Keys replaced a while ago: whatever was sent with them is gone.
        let newest = keys.iter().map(|k| k.added).max().unwrap_or(0);
        keys.retain(|k| k.added == newest || k.added + SENDER_KEEP > t);
        true
    }
}

fn unhex64(text: &str) -> Option<[u8; 64]> {
    let a = unhex32(text.get(..64)?)?;
    let b = unhex32(text.get(64..)?)?;
    let mut out = [0u8; 64];
    out[..32].copy_from_slice(&a);
    out[32..].copy_from_slice(&b);
    Some(out)
}

/// A group, as this device knows it.
#[derive(Clone, Serialize, Deserialize)]
pub struct Group {
    /// Random, the same for every member.
    pub id: String,
    /// What you call the group (yours only; members name it themselves).
    pub name: String,
    /// Newest last; older ones are kept a while to read what's left in
    /// their mailboxes.
    epochs: Vec<Epoch>,
}

impl Group {
    fn current(&self) -> &Epoch {
        self.epochs.last().expect("a group has an epoch")
    }

    fn current_mut(&mut self) -> &mut Epoch {
        self.epochs.last_mut().expect("a group has an epoch")
    }

    /// Who's in it now (you too).
    pub fn members(&self) -> &[Member] {
        &self.current().members
    }

    /// The mailbox of `epoch` on day `day` (see [`mailbox::EPOCH`]): from
    /// the epoch's secret, so only its members can find it, and new every
    /// day.
    fn mailbox(&self, epoch: &Epoch, day: u64) -> String {
        let kdf = Hkdf::<Sha256>::new(Some(b"cloak-send group v1"), &epoch.secret);
        hex(&derive(
            &kdf,
            b"cloak-send group mailbox",
            &[self.id.as_bytes(), &day.to_be_bytes()],
        ))
    }

    /// The mailboxes worth reading: the current one, and older ones that
    /// may still hold something.
    fn readable(&self) -> impl Iterator<Item = &Epoch> {
        let limit = now().saturating_sub(relay::KEEP.as_secs() + 86_400);
        self.epochs
            .iter()
            .filter(move |e| e.ended.is_none_or(|t| t > limit))
    }

    /// The current mailbox's ID, today's (to watch it).
    pub fn mailbox_id(&self) -> String {
        self.mailbox_id_on(epoch(now()))
    }

    /// The current mailbox's ID on epoch `day` (see [`mailbox::EPOCH`]):
    /// to watch the next day's before the day changes.
    pub fn mailbox_id_on(&self, day: u64) -> String {
        self.mailbox(self.current(), day)
    }

    /// The current epoch's number: it changes, and with it the mailboxes,
    /// when members do (a watcher on the old ones is then replaced).
    pub fn epoch_number(&self) -> u64 {
        self.current().number
    }

    /// Every epoch's mailbox on `day`, for simulation tests.
    #[cfg(feature = "sim")]
    pub(crate) fn all_mailboxes(&self, day: u64) -> Vec<String> {
        self.epochs.iter().map(|e| self.mailbox(e, day)).collect()
    }

    /// The numbering scope of its items (see [`mailbox::Header::seq`]).
    fn scope(&self) -> String {
        format!("g:{}", self.id)
    }
}

/// How many items in the group with this ID you know didn't arrive since
/// you last asked (see [`mailbox::missing`]).
pub fn missing(dir: &Path, group_id: &str) -> u64 {
    Seen::load(dir).take_missing(&format!("g:{group_id}"))
}

/// The groups list, kept in `groups.json`.
pub struct Groups {
    path: PathBuf,
    /// Every group.
    pub list: Vec<Group>,
}

impl Groups {
    /// Reads `groups.json` from `dir` (none yet: an empty list).
    pub fn load(dir: &Path) -> Result<Groups, String> {
        let path = dir.join("groups.json");
        let list = match crate::contacts::read_secret(&path) {
            Ok(text) => {
                serde_json::from_str(&text).map_err(|e| format!("{}: {e}", path.display()))?
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
            Err(e) => return Err(format!("{}: {e}", path.display())),
        };
        Ok(Groups { path, list })
    }

    /// Writes the groups back (encrypted, if the folder's vault is).
    pub fn save(&self) -> Result<(), String> {
        crate::contacts::write_secret(
            &self.path,
            &serde_json::to_string_pretty(&self.list).expect("json"),
        )
        .map_err(|e| format!("{}: {e}", self.path.display()))
    }

    /// By name (with or without a leading `@`).
    pub fn get(&self, name: &str) -> Option<&Group> {
        let name = name.strip_prefix('@').unwrap_or(name);
        self.list.iter().find(|g| g.name.eq_ignore_ascii_case(name))
    }

    fn by_id(&mut self, id: &str) -> Option<&mut Group> {
        self.list.iter_mut().find(|g| g.id == id)
    }
}

/// One writer of `groups.json` at a time, in this process: chains move on
/// with every item sent and read, and must never go back.
static GROUPS: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Runs `f` on the groups in `dir`, and saves them.
fn update<R>(dir: &Path, f: impl FnOnce(&mut Groups) -> R) -> Result<R, String> {
    let _lock = GROUPS.lock().unwrap_or_else(|e| e.into_inner());
    let mut groups = Groups::load(dir)?;
    let out = f(&mut groups);
    groups.save()?;
    Ok(out)
}

/// What goes to each member over the one-to-one mailboxes.
#[derive(Serialize, Deserialize)]
struct Update {
    group: String,
    name: String,
    epoch: u64,
    #[serde(with = "hex_key")]
    secret: [u8; 32],
    members: Vec<Member>,
    /// The sender's keys for this epoch.
    sender: SenderKey,
    /// The sender is leaving.
    #[serde(default)]
    leave: bool,
    /// You've been removed (this carries no secret).
    #[serde(default)]
    removed: bool,
}

/// The people whose one-to-one mailboxes to read: your contacts, and the
/// members of your groups you haven't paired with (named "NAME (via
/// WHO)"), and you, when linked (your other devices).
pub fn people(dir: &Path, me: &Identity) -> Result<Vec<Contact>, String> {
    let contacts = Contacts::load(dir).map_err(|e| e.to_string())?;
    let mut out = contacts.list.clone();
    let groups = Groups::load(dir)?;
    for g in &groups.list {
        for m in g.members() {
            if &m.key != me.public() && !out.iter().any(|c| c.key == m.key) {
                out.push(Contact {
                    name: describe(m, &contacts, me),
                    key: m.key,
                });
            }
        }
    }
    if me.linked() {
        out.push(Contact {
            name: "you".into(),
            key: *me.public(),
        });
    }
    Ok(out)
}

/// A member's name as you know them: your contact's name, or theirs from
/// whoever added them.
pub fn describe(m: &Member, contacts: &Contacts, me: &Identity) -> String {
    if &m.key == me.public() {
        return "you".into();
    }
    if let Some(c) = contacts.list.iter().find(|c| c.key == m.key) {
        return c.name.clone();
    }
    let by = if &m.added_by == me.public() {
        "you".to_string()
    } else {
        contacts
            .list
            .iter()
            .find(|c| c.key == m.added_by)
            .map(|c| c.name.clone())
            .unwrap_or_else(|| "a member".into())
    };
    // The name whoever added them gave: anything at all, so control
    // characters and escapes are taken out before it reaches a terminal.
    format!("{} (via {by})", crate::transfer::clean(&m.name))
}

/// Whether you've paired with this member yourself.
pub fn verified(m: &Member, contacts: &Contacts, me: &Identity) -> bool {
    &m.key == me.public() || contacts.list.iter().any(|c| c.key == m.key)
}

/// Sends the group's current state and your key for it to every other
/// member (and your other devices).
pub async fn distribute(link: &Link, me: &Identity, group: &Group) -> Result<(), String> {
    send_update(link, me, group, false).await
}

/// [`distribute`], and if some member wasn't reached, again before this
/// device's next item: otherwise that member could never read what it
/// posts in this epoch.
async fn distribute_in(
    link: &Link,
    dir: &Path,
    me: &Identity,
    group: &Group,
) -> Result<(), String> {
    let r = distribute(link, me, group).await;
    if r.is_err() {
        let sent = group.current().my_verify();
        update(dir, |groups| {
            if let Some(e) = groups.by_id(&group.id).map(|g| g.current_mut())
                && e.my_verify() == sent
            {
                e.my_unsent = true;
            }
        })?;
    }
    r
}

async fn send_update(link: &Link, me: &Identity, group: &Group, leave: bool) -> Result<(), String> {
    let e = group.current();
    let update = Update {
        group: group.id.clone(),
        name: group.name.clone(),
        epoch: e.number,
        secret: e.secret,
        members: e.members.clone(),
        sender: e.mine(me.public()),
        leave,
        removed: false,
    };
    let json = serde_json::to_vec(&update).expect("json");
    let mut to: Vec<Contact> = e
        .members
        .iter()
        .filter(|m| &m.key != me.public())
        .map(|m| Contact {
            name: m.name.clone(),
            key: m.key,
        })
        .collect();
    if me.linked() {
        to.push(Contact {
            name: "you".into(),
            key: *me.public(),
        });
    }
    let mut failed = Vec::new();
    for c in &to {
        if let Err(e) = mailbox::leave(link, me, c, Content::Group(&json), &mut |_, _| {}).await {
            failed.push(format!("{}: {e}", c.name));
        }
    }
    if failed.is_empty() {
        Ok(())
    } else {
        Err(format!("couldn't reach {}", failed.join(", ")))
    }
}

/// Starts a group of you and `members` (your contacts).
pub async fn create(
    link: &Link,
    dir: &Path,
    me: &Identity,
    name: &str,
    members: &[Contact],
) -> Result<Group, String> {
    crate::contacts::valid_name(name)?;
    let mut list = vec![Member {
        key: *me.public(),
        name: "me".into(),
        added_by: *me.public(),
    }];
    for c in members {
        if !list.iter().any(|m| m.key == c.key) {
            list.push(Member {
                key: c.key,
                name: c.name.clone(),
                added_by: *me.public(),
            });
        }
    }
    if list.len() > MEMBERS_MAX {
        return Err(format!("at most {MEMBERS_MAX} members"));
    }
    let epoch = Epoch::new(1, crate::sim::random(), list);
    let group = Group {
        id: hex(&crate::sim::random::<[u8; 16]>()),
        name: name.to_string(),
        epochs: vec![epoch],
    };
    let group = update(dir, |groups| {
        if groups.get(name).is_some() {
            return Err(format!("you already have a group called {name}"));
        }
        groups.list.push(group.clone());
        Ok(group)
    })??;
    distribute_in(link, dir, me, &group).await?;
    Ok(group)
}

/// Changes who's in a group (`add`: your contacts; `remove`: by key), as a
/// new epoch, and tells everyone.
pub async fn change(
    link: &Link,
    dir: &Path,
    me: &Identity,
    name: &str,
    add: &[Contact],
    remove: &[PublicKey],
) -> Result<Group, String> {
    let (before, group) = update(dir, |groups| {
        let id = groups
            .get(name)
            .ok_or_else(|| format!("no group called {name}"))?
            .id
            .clone();
        let group = groups.by_id(&id).expect("found");
        let mut members: Vec<Member> = group
            .members()
            .iter()
            .filter(|m| !remove.contains(&m.key))
            .cloned()
            .collect();
        for c in add {
            if !members.iter().any(|m| m.key == c.key) {
                members.push(Member {
                    key: c.key,
                    name: c.name.clone(),
                    added_by: *me.public(),
                });
            }
        }
        if members.len() > MEMBERS_MAX {
            return Err(format!("at most {MEMBERS_MAX} members"));
        }
        if !members.iter().any(|m| &m.key == me.public()) {
            return Err("to leave the group, use `cloak group leave`".into());
        }
        let before = group.members().to_vec();
        new_epoch(group, members);
        Ok((before, group.clone()))
    })??;
    distribute_in(link, dir, me, &group).await?;
    // Those removed are told, with nothing they could read on with.
    for m in before
        .iter()
        .filter(|m| remove.contains(&m.key) && &m.key != me.public())
    {
        let notice = Update {
            group: group.id.clone(),
            name: group.name.clone(),
            epoch: group.current().number,
            secret: [0; 32],
            members: group.members().to_vec(),
            sender: SenderKey {
                key: [0; 32],
                verify: [0; 32],
                index: 0,
                skipped: BTreeMap::new(),
                bind: String::new(),
                added: 0,
            },
            leave: false,
            removed: true,
        };
        let json = serde_json::to_vec(&notice).expect("json");
        let to = Contact {
            name: m.name.clone(),
            key: m.key,
        };
        if let Err(e) = mailbox::leave(link, me, &to, Content::Group(&json), &mut |_, _| {}).await {
            tracing::warn!("telling {} they were removed: {e}", m.name);
        }
    }
    Ok(group)
}

fn new_epoch(group: &mut Group, members: Vec<Member>) {
    let number = group.current().number + 1;
    group.current_mut().ended = Some(now());
    group
        .epochs
        .push(Epoch::new(number, crate::sim::random(), members));
    prune(group);
}

/// A member's key changed from `old` to `new` (see [`crate::rotate`]): in
/// every epoch of every group in `dir` (members, and who added whom).
/// Their sender keys stay where they are, to read what they sent with the
/// old key; new ones come from the new key. With `mine` it's this
/// identity's: this device makes itself new sender keys in each group it's
/// in, sent before its next post (see [`send_new_keys`]).
pub(crate) fn rekey(
    dir: &Path,
    old: &PublicKey,
    new: &PublicKey,
    mine: bool,
) -> Result<(), String> {
    update(dir, |groups| {
        for g in &mut groups.list {
            let mut found = false;
            for e in &mut g.epochs {
                for m in &mut e.members {
                    if &m.key == old {
                        m.key = *new;
                        found = true;
                    }
                    if &m.added_by == old {
                        m.added_by = *new;
                    }
                }
            }
            if found && mine {
                g.current_mut().rotate();
            }
        }
    })
}

/// Sends this device's new keys for `group` to the members now, if it
/// has new ones not sent yet (otherwise they go before its next post).
pub(crate) async fn send_new_keys(
    link: &Link,
    dir: &Path,
    me: &Identity,
    group: &Group,
) -> Result<(), String> {
    if !group.current().my_unsent {
        return Ok(());
    }
    distribute(link, me, group).await?;
    let sent = group.current().my_verify();
    update(dir, |groups| {
        if let Some(e) = groups.by_id(&group.id).map(|g| g.current_mut())
            && e.my_verify() == sent
        {
            e.my_unsent = false;
        }
    })
}

/// Makes this device new sender keys in every group (in `dir`), sent to
/// the members before its next item: after a restore, its chains are
/// where they were when the backup was made, and links it used since would
/// be refused as already read.
pub(crate) fn renew_all(dir: &Path) -> Result<(), String> {
    update(dir, |groups| {
        for g in &mut groups.list {
            g.current_mut().rotate();
        }
    })
}

/// Saves a group of `me` alone in `dir`, its chain on link 5.
#[cfg(test)]
pub(crate) fn save_test_group(dir: &Path, me: &Identity) {
    let mut e = Epoch::new(
        1,
        crate::sim::random(),
        vec![Member {
            key: *me.public(),
            name: "me".into(),
            added_by: *me.public(),
        }],
    );
    for _ in 0..5 {
        e.advance();
    }
    update(dir, |groups| {
        groups.list.push(Group {
            id: hex(&crate::sim::random::<[u8; 16]>()),
            name: "team".into(),
            epochs: vec![e],
        })
    })
    .unwrap();
}

/// This device's signing key, next link and whether its keys are unsent,
/// in each group in `dir`.
#[cfg(test)]
pub(crate) fn my_senders(dir: &Path) -> Vec<([u8; 32], u32, bool)> {
    Groups::load(dir)
        .unwrap()
        .list
        .iter()
        .map(|g| {
            let e = g.current();
            (e.my_verify(), e.my_next, e.my_unsent)
        })
        .collect()
}

/// Drops epochs whose mailboxes have surely expired.
fn prune(group: &mut Group) {
    let limit = now().saturating_sub(relay::KEEP.as_secs() + 86_400);
    group.epochs.retain(|e| e.ended.is_none_or(|t| t > limit));
}

/// Leaves a group: tells the others (who start a new epoch without you)
/// and forgets it.
pub async fn leave(link: &Link, dir: &Path, me: &Identity, name: &str) -> Result<(), String> {
    let group = Groups::load(dir)?
        .get(name)
        .ok_or_else(|| format!("no group called {name}"))?
        .clone();
    let told = send_update(link, me, &group, true).await;
    update(dir, |groups| groups.list.retain(|g| g.id != group.id))?;
    crate::timer::forget(dir, &group.scope());
    told
}

/// What a group update did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Change {
    /// You were added to a new group (its name, and who added you).
    Joined(String, String),
    /// Members changed (the group's name).
    Members(String),
    /// You were removed (the group's name).
    Removed(String),
    /// Someone left (the group's name, who).
    Left(String, String),
    /// A group change said to be from someone (their name) wasn't taken:
    /// it came without going through your prekeys, so whoever has your
    /// identity key could have made it. They can send it again.
    Unverified(String),
    /// Nothing to show (a member's key arrived).
    Quiet,
    /// Ignored (not from a member, or an invite from a stranger).
    Ignored,
}

/// Takes an update from `from` (a [`What::Group`] item). Returns what
/// changed, and whether to [`distribute`] your key for the group now.
pub fn absorb(
    dir: &Path,
    me: &Identity,
    from: &PublicKey,
    data: &[u8],
) -> Result<(Change, Option<Group>), String> {
    let mut u: Update =
        serde_json::from_slice(data).map_err(|_| "a bad group update".to_string())?;
    // Keys that changed since whoever sent it made it (see
    // [`crate::rotate`]): as they are now.
    let from = &crate::rotate::current(dir, from);
    for m in &mut u.members {
        m.key = crate::rotate::current(dir, &m.key);
        m.added_by = crate::rotate::current(dir, &m.added_by);
    }
    let contacts = Contacts::load(dir).map_err(|e| e.to_string())?;
    let who = |key: &PublicKey| {
        if key == me.public() {
            return "you".to_string();
        }
        contacts
            .list
            .iter()
            .find(|c| &c.key == key)
            .map(|c| c.name.clone())
            .or_else(|| {
                u.members
                    .iter()
                    .find(|m| &m.key == key)
                    .map(|m| m.name.clone())
            })
            .unwrap_or_else(|| "someone".into())
    };
    // An invite is taken from a contact (or your other device).
    let trusted = from == me.public() || contacts.list.iter().any(|c| &c.key == from);
    let names: Vec<(PublicKey, String)> = u
        .members
        .iter()
        .map(|m| (m.key, who(&m.key)))
        .chain([(*from, who(from))])
        .collect();
    let who = |key: &PublicKey| {
        names
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, n)| n.clone())
            .unwrap_or_else(|| "someone".into())
    };
    update(dir, |groups| absorb_in(groups, me, from, u, trusted, &who))
}

/// The members an update from `from` lists, as you take them: those you
/// knew in `cur` as you knew them; the others as added by `from` (who
/// told you of them), whatever the update claims.
fn introduced(cur: Option<&Epoch>, members: Vec<Member>, from: &PublicKey) -> Vec<Member> {
    members
        .into_iter()
        .map(
            |m| match cur.and_then(|e| e.members.iter().find(|k| k.key == m.key)) {
                Some(known) => known.clone(),
                None => Member {
                    added_by: *from,
                    ..m
                },
            },
        )
        .collect()
}

fn absorb_in(
    groups: &mut Groups,
    me: &Identity,
    from: &PublicKey,
    u: Update,
    trusted: bool,
    who: &dyn Fn(&PublicKey) -> String,
) -> (Change, Option<Group>) {
    let Some(group) = groups.by_id(&u.group) else {
        // An invite, with you in it.
        let in_it = u.members.iter().any(|m| &m.key == me.public());
        if !trusted || !in_it || u.leave || u.members.len() > MEMBERS_MAX {
            return (Change::Ignored, None);
        }
        let mut name = u.name.clone();
        if crate::contacts::valid_name(&name).is_err() {
            name = "group".into();
        }
        let base = name.clone();
        let mut n = 2;
        while groups.get(&name).is_some() {
            name = format!("{base}-{n}");
            n += 1;
        }
        let members = introduced(None, u.members, from);
        let mut epoch = Epoch::new(u.epoch, u.secret, members);
        epoch.add_sender(from, u.sender);
        let group = Group {
            id: u.group.clone(),
            name: name.clone(),
            epochs: vec![epoch],
        };
        groups.list.push(group.clone());
        return (Change::Joined(name, who(from)), Some(group));
    };
    let name = group.name.clone();
    let cur = group.current();
    if !cur.has(from) && from != me.public() {
        // Maybe a key for an older epoch, from someone since removed.
        if let Some(e) = group
            .epochs
            .iter_mut()
            .find(|e| e.number == u.epoch && e.secret == u.secret && e.has(from))
        {
            e.add_sender(from, u.sender);
            return (Change::Quiet, None);
        }
        return (Change::Ignored, None);
    }
    if u.removed {
        if u.epoch > cur.number && !u.members.iter().any(|m| &m.key == me.public()) {
            groups.list.retain(|g| g.id != u.group);
            return (Change::Removed(name), None);
        }
        return (Change::Ignored, None);
    }
    if u.leave {
        if from == me.public() || !cur.has(from) {
            return (Change::Ignored, None);
        }
        let members = cur
            .members
            .iter()
            .filter(|m| &m.key != from)
            .cloned()
            .collect();
        new_epoch(group, members);
        let group = group.clone();
        return (Change::Left(name, who(from)), Some(group));
    }
    let newer = (u.epoch, u.secret) > (cur.number, cur.secret);
    if newer {
        if !u.members.iter().any(|m| &m.key == me.public()) {
            groups.list.retain(|g| g.id != u.group);
            return (Change::Removed(name), None);
        }
        if u.members.len() > MEMBERS_MAX {
            return (Change::Ignored, None);
        }
        let members = introduced(Some(group.current()), u.members, from);
        group.current_mut().ended = Some(now());
        let mut epoch = Epoch::new(u.epoch, u.secret, members);
        epoch.add_sender(from, u.sender);
        group.epochs.push(epoch);
        prune(group);
        let group = group.clone();
        return (Change::Members(name), Some(group));
    }
    // A key for the current epoch, or an older one.
    if let Some(e) = group
        .epochs
        .iter_mut()
        .find(|e| e.number == u.epoch && e.secret == u.secret)
    {
        e.add_sender(from, u.sender);
    }
    (Change::Quiet, None)
}

/// A contact's name, or "someone".
fn who_is(dir: &Path, key: &PublicKey) -> String {
    Contacts::load(dir)
        .ok()
        .and_then(|c| {
            c.list
                .iter()
                .find(|c| &c.key == key)
                .map(|c| c.name.clone())
        })
        .unwrap_or_else(|| "someone".into())
}

/// Takes the group updates among `items` (collected from `from`), sending
/// your key where needed; returns what changed, and the other items.
pub async fn take(
    link: &Link,
    dir: &Path,
    me: &Identity,
    from: &PublicKey,
    items: Vec<mailbox::Collected>,
) -> (Vec<Change>, Vec<mailbox::Collected>) {
    let mut changes = Vec::new();
    let mut rest = Vec::new();
    for item in items {
        if item.header.offer.what != What::Group {
            rest.push(item);
            continue;
        }
        let Some(data) = &item.data else { continue };
        // Not from a sender who should have used your prekeys and didn't
        // (but your own other device): whoever has your identity key alone
        // could have made it, and added themselves.
        if !item.sender_verified && from != me.public() && crate::prekey::established(dir, from) {
            changes.push(Change::Unverified(who_is(dir, from)));
            continue;
        }
        match absorb(dir, me, from, data) {
            Ok((change, tell)) => {
                if let Some(g) = tell
                    && let Err(e) = distribute_in(link, dir, me, &g).await
                {
                    tracing::warn!("group {}: {e}", g.name);
                }
                if change != Change::Quiet && change != Change::Ignored {
                    changes.push(change);
                }
            }
            Err(e) => tracing::warn!("a group update: {e}"),
        }
    }
    (changes, rest)
}

/// Reads the group updates waiting in your one-to-one mailboxes (leaving
/// everything else there).
pub async fn sync(link: &Link, dir: &Path, me: &Identity) -> Result<Vec<Change>, String> {
    let mut changes = Vec::new();
    // New members can introduce more people: a second round reads theirs.
    for _ in 0..2 {
        for p in people(dir, me)? {
            let mut choose = |h: &Header| {
                Ok(if h.offer.what == What::Group {
                    mailbox::Choice::Memory(1 << 20)
                } else {
                    mailbox::Choice::Leave
                })
            };
            let got = mailbox::collect(link, me, &p, dir, &mut choose, &mut |_, _| {}).await?;
            changes.extend(take(link, dir, me, &p.key, got).await.0);
        }
    }
    Ok(changes)
}

/// Who sent an item: the member, and the signing key of theirs it's
/// signed with.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Sender {
    member: PublicKey,
    verify: [u8; 32],
}

/// What a frame's encryption and signature are bound to: the group, the
/// epoch, the sender (member and signing key) and link, the item (but for
/// its header), the frame's place and whether it's the last.
#[allow(clippy::too_many_arguments)]
fn aad(
    group: &str,
    epoch: u64,
    sender: &Sender,
    link: u32,
    item: &str,
    index: u32,
    last: bool,
) -> Vec<u8> {
    let mut a = AAD.to_vec();
    a.extend_from_slice(&(group.len() as u32).to_be_bytes());
    a.extend_from_slice(group.as_bytes());
    a.extend_from_slice(&epoch.to_be_bytes());
    a.extend_from_slice(&sender.member);
    a.extend_from_slice(&sender.verify);
    a.extend_from_slice(&link.to_be_bytes());
    a.extend_from_slice(&(item.len() as u32).to_be_bytes());
    a.extend_from_slice(item.as_bytes());
    a.extend_from_slice(&index.to_be_bytes());
    a.push(last as u8);
    a
}

/// What an item's tag is bound to.
fn tag_aad(group: &str, epoch: u64) -> Vec<u8> {
    let none = Sender {
        member: [0; 32],
        verify: [0; 32],
    };
    aad(group, epoch, &none, 0, "", 0, false)
}

/// An item's first frame: who sent it (member key and signing key) and
/// which link of their chain it uses, encrypted with the epoch's tag key.
fn tag(group: &str, e: &Epoch, sender: &Sender, link: u32) -> Vec<u8> {
    let nonce: [u8; NONCE] = crate::sim::random();
    let mut plain = sender.member.to_vec();
    plain.extend_from_slice(&sender.verify);
    plain.extend_from_slice(&link.to_be_bytes());
    let ct = XChaCha20Poly1305::new((&e.tag_key(group)).into())
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: &plain,
                aad: &tag_aad(group, e.number),
            },
        )
        .expect("encrypts");
    [&nonce[..], &ct].concat()
}

/// The sender and link in an item's first frame.
fn untag(group: &str, e: &Epoch, frame: &[u8]) -> Option<(Sender, u32)> {
    if frame.len() < NONCE {
        return None;
    }
    let (nonce, ct) = frame.split_at(NONCE);
    let plain = XChaCha20Poly1305::new((&e.tag_key(group)).into())
        .decrypt(
            XNonce::from_slice(nonce),
            Payload {
                msg: ct,
                aad: &tag_aad(group, e.number),
            },
        )
        .ok()?;
    if plain.len() != 68 {
        return None;
    }
    Some((
        Sender {
            member: plain[..32].try_into().expect("32 bytes"),
            verify: plain[32..64].try_into().expect("32 bytes"),
        },
        u32::from_be_bytes(plain[64..].try_into().expect("4 bytes")),
    ))
}

/// Seals an item with this device's keys for epoch `e` (`me` is this
/// member): link `link` of its chain, whose message key is `key`. Frames:
/// the tag, the header, then the content.
fn seal(
    group: &str,
    me: &PublicKey,
    e: &Epoch,
    link: u32,
    key: &[u8; 32],
    header: &Header,
    content: &[u8],
) -> Vec<Vec<u8>> {
    let sender = Sender {
        member: *me,
        verify: e.my_verify(),
    };
    let cipher = XChaCha20Poly1305::new(key.into());
    let signing = SigningKey::from_bytes(&e.my_signing);
    let mut plains = vec![header.to_padded_json()];
    // Zeros up to a Padmé size; the header says the real one.
    let mut padded = content.to_vec();
    padded.resize(
        crate::pad::item_size(content.len() as u64, mailbox::CONTENT_MAX) as usize,
        0,
    );
    let content = &padded[..];
    plains.extend(content.chunks(FRAME).map(|c| c.to_vec()));
    if content.is_empty() {
        plains.push(Vec::new());
    }
    let n = plains.len();
    let mut frames = vec![tag(group, e, &sender, link)];
    frames.extend(plains.iter().enumerate().map(|(i, plain)| {
        // The header frame binds to the group alone; the rest to the
        // item too (its ID is in the header).
        let item = if i == 0 { "" } else { &header.id };
        let aad = aad(group, e.number, &sender, link, item, i as u32, i + 1 == n);
        let nonce: [u8; NONCE] = crate::sim::random();
        let ct = cipher
            .encrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: plain,
                    aad: &aad,
                },
            )
            .expect("encrypts");
        let mut signed = aad.clone();
        signed.extend_from_slice(&nonce);
        signed.extend_from_slice(&ct);
        let sig = signing.sign(&signed).to_bytes();
        let mut frame = Vec::with_capacity(NONCE + SIG + ct.len());
        frame.extend_from_slice(&nonce);
        frame.extend_from_slice(&sig);
        frame.extend_from_slice(&ct);
        frame
    }));
    frames
}

/// An item, opened.
struct Opened {
    /// Who sent it (member key).
    from: PublicKey,
    header: Header,
    content: Vec<u8>,
    /// The sender key and link it used.
    verify: [u8; 32],
    link: u32,
}

/// Opens an item's frames with the keys of epoch `epoch`. Nothing changes
/// until it's [`consume`]d. None if the sender's key hasn't arrived (yet).
fn open(group: &str, epoch: &Epoch, frames: &[Vec<u8>]) -> Result<Option<Opened>, String> {
    let bad = || "a damaged group item".to_string();
    let split = |f: &[u8]| -> Option<([u8; NONCE], [u8; SIG], Vec<u8>)> {
        (f.len() >= NONCE + SIG + 16).then(|| {
            (
                f[..NONCE].try_into().expect("len"),
                f[NONCE..NONCE + SIG].try_into().expect("len"),
                f[NONCE + SIG..].to_vec(),
            )
        })
    };
    if frames.len() < 3 {
        return Err(bad());
    }
    let (sender, link) = untag(group, epoch, &frames[0]).ok_or_else(bad)?;
    // That member's key, exactly.
    let found = epoch
        .senders
        .get(&hex(&sender.member))
        .and_then(|keys| keys.iter().find(|k| k.verify == sender.verify));
    let Some(key) = found else {
        return Ok(None);
    };
    let (message_key, _) = key
        .take(link)
        .ok_or_else(|| "a group item already read, or too old to read".to_string())?;
    let verify = VerifyingKey::from_bytes(&key.verify).map_err(|_| bad())?;
    let check = |aad: &[u8], nonce: &[u8; NONCE], sig: &[u8; SIG], ct: &[u8]| {
        let mut signed = aad.to_vec();
        signed.extend_from_slice(nonce);
        signed.extend_from_slice(ct);
        verify
            .verify(&signed, &Signature::from_bytes(sig))
            .map_err(|_| "a group item with a bad signature".to_string())
    };
    let cipher = XChaCha20Poly1305::new((&message_key).into());
    let frames = &frames[1..];
    let n = frames.len();
    let (nonce, sig, ct) = split(&frames[0]).ok_or_else(bad)?;
    let first_aad = aad(group, epoch.number, &sender, link, "", 0, false);
    check(&first_aad, &nonce, &sig, &ct)?;
    let header_json = cipher
        .decrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: &ct,
                aad: &first_aad,
            },
        )
        .map_err(|_| bad())?;
    let header: Header = serde_json::from_slice(&header_json).map_err(|_| bad())?;
    let mut content = Vec::new();
    for (i, f) in frames.iter().enumerate().skip(1) {
        let (nonce, sig, ct) = split(f).ok_or_else(bad)?;
        let aad = aad(
            group,
            epoch.number,
            &sender,
            link,
            &header.id,
            i as u32,
            i + 1 == n,
        );
        check(&aad, &nonce, &sig, &ct)?;
        let plain = cipher
            .decrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: &ct,
                    aad: &aad,
                },
            )
            .map_err(|_| bad())?;
        content.extend_from_slice(&plain);
        if content.len() as u64 > mailbox::CONTENT_MAX {
            return Err(bad());
        }
    }
    // The content, without its padding.
    match header.offer.size {
        Some(s) if s <= content.len() as u64 => content.truncate(s as usize),
        _ => return Err(bad()),
    }
    Ok(Some(Opened {
        from: sender.member,
        header,
        content,
        verify: key.verify,
        link,
    }))
}

/// Marks an item read in `epoch` (in memory, and in `dir`): its message
/// key is deleted, and the sender's chain moves past it.
fn consume(dir: &Path, group: &str, epoch: &mut Epoch, opened: &Opened) -> Result<(), String> {
    // From where the chain is now: another collect may have moved it.
    let set = |e: &mut Epoch| {
        if let Some(keys) = e.senders.get_mut(&hex(&opened.from)) {
            for k in keys.iter_mut().filter(|k| k.verify == opened.verify) {
                if let Some((_, next)) = k.take(opened.link) {
                    *k = next;
                }
            }
        }
    };
    set(epoch);
    let (number, secret) = (epoch.number, epoch.secret);
    update(dir, |groups| {
        let e = groups.by_id(group).and_then(|g| {
            g.epochs
                .iter_mut()
                .find(|e| e.number == number && e.secret == secret)
        });
        if let Some(e) = e {
            set(e);
        }
    })
}

/// Posts a message or a file (`name`) to a group.
pub async fn post(
    link: &Link,
    dir: &Path,
    group: &Group,
    what: What,
    name: &str,
    content: &[u8],
) -> Result<(), String> {
    post_as(link, dir, group, what, name, content, None).await
}

/// Like [`post`], with the item's ID chosen by the caller (see
/// [`mailbox::leave_as`]).
pub async fn post_as(
    link: &Link,
    dir: &Path,
    group: &Group,
    what: What,
    name: &str,
    content: &[u8],
    id: Option<&str>,
) -> Result<(), String> {
    post_reply_as(link, dir, group, what, name, content, id, None).await
}

/// Like [`post_as`], in reply to an earlier item (its ID), for a thread.
#[allow(clippy::too_many_arguments)]
pub async fn post_reply_as(
    link: &Link,
    dir: &Path,
    group: &Group,
    what: What,
    name: &str,
    content: &[u8],
    id: Option<&str>,
    reply_to: Option<&str>,
) -> Result<(), String> {
    if reply_to.is_some_and(|r| !mailbox::valid_id(r)) {
        return Err("not a message ID".into());
    }
    let id = match id {
        Some(id) if mailbox::valid_id(id) => id.to_string(),
        Some(_) => return Err("an item ID is letters and digits, up to 64".into()),
        None => hex(&crate::sim::random::<[u8; 16]>()),
    };
    if content.len() as u64 > mailbox::CONTENT_MAX {
        return Err(format!(
            "too big for a group (at most {} MB)",
            mailbox::CONTENT_MAX / 1_000_000
        ));
    }
    let scope = group.scope();
    let (stream, seq) = mailbox::next_number(Some(dir), &scope).unwrap_or_default();
    let at = now();
    let header = Header {
        id,
        at,
        offer: Offer {
            what,
            name: name.to_string(),
            size: Some(content.len() as u64),
            resume: false,
            reply_to: reply_to.map(str::to_string),
        },
        seq,
        stream,
        timer: crate::timer::get(dir, &scope),
        pad: String::new(),
    };
    let me = Identity::load_or_create(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    // New keys for this device every so often, sent to the members first.
    let fresh = update(dir, |groups| {
        let g = groups.by_id(&group.id)?;
        let e = g.current_mut();
        if e.due(now()) {
            e.rotate();
        }
        e.my_unsent.then(|| g.clone())
    })?;
    if let Some(g) = fresh {
        match distribute(link, &me, &g).await {
            Ok(()) => {
                let sent = g.current().my_verify();
                update(dir, |groups| {
                    if let Some(e) = groups.by_id(&group.id).map(|g| g.current_mut())
                        && e.my_verify() == sent
                    {
                        e.my_unsent = false;
                    }
                })?;
            }
            // Sent again before the next item.
            Err(e) => tracing::warn!("your new keys for @{}: {e}", g.name),
        }
    }
    // The next link of this device's chain, from the group as saved (not
    // the copy passed in, which may be behind).
    let (e, chain_link, key) = update(dir, |groups| {
        let g = groups
            .by_id(&group.id)
            .ok_or_else(|| format!("you're no longer in @{}", group.name))?;
        let e = g.current_mut();
        let (n, key) = e.advance();
        Ok::<_, String>((e.clone(), n, key))
    })??;
    let frames = seal(
        &group.id,
        me.public(),
        &e,
        chain_link,
        &key,
        &header,
        content,
    );
    let mut b = RawBox::open(link, &group.mailbox(&e, epoch(at))).await?;
    let item = b.put(&frames).await?;
    b.close().await;
    if seq > 0 {
        mailbox::numbered(Some(dir), &scope, seq);
    }
    // Yours: not shown back to you here.
    let mut seen = Seen::load(dir);
    seen.add(&format!("group:{item}"))?;
    Ok(())
}

/// Sets how long messages in `group` last (0: for good), here and for
/// every member: a [`What::Timer`] item says so to them, and each shows
/// it (see [`crate::timer`]).
pub async fn set_timer(link: &Link, dir: &Path, group: &Group, secs: u64) -> Result<(), String> {
    if secs != 0 && !(crate::timer::MIN..=crate::timer::MAX).contains(&secs) {
        return Err("a timer is from 30 seconds to a year".into());
    }
    let setting = crate::timer::Setting { secs, scope: None };
    let at = now();
    post(link, dir, group, What::Timer, "", &setting.to_bytes()).await?;
    // Only once it's on its way (see [`mailbox::set_timer`]).
    crate::timer::set(dir, &group.scope(), secs, at);
    Ok(())
}

/// An item from a group.
pub struct Posted {
    /// The group's name.
    pub group: String,
    /// The group's ID.
    pub group_id: String,
    /// Who sent it (as you know them), and their key.
    pub from: String,
    /// The sender's identity key.
    pub from_key: PublicKey,
    /// What the item says about itself.
    pub header: Header,
    /// The message text or file contents.
    pub content: Vec<u8>,
}

impl Posted {
    /// When it should disappear from the history kept here (see
    /// [`crate::timer`]); None: never.
    pub fn expires_at(&self) -> Option<u64> {
        self.header.expires_at()
    }
}

/// Collects what's new in your groups (or the one named), oldest first;
/// with `messages_only`, files stay for later. Nothing is deleted: each
/// device remembers what it has had. Every day's mailbox the relay may
/// still keep is read (in a random order), except those done with;
/// afterwards, [`missing`] tells whether some items never came. Timer
/// changes ([`What::Timer`]) are applied here, and returned to be shown.
pub async fn collect(
    link: &Link,
    dir: &Path,
    me: &Identity,
    only: Option<&str>,
    messages_only: bool,
) -> Result<Vec<Posted>, String> {
    let groups = Groups::load(dir)?;
    let contacts = Contacts::load(dir).map_err(|e| e.to_string())?;
    let mut seen = Seen::load(dir);
    let mut out = Vec::new();
    let t = now();
    for g in &groups.list {
        if only.is_some_and(|n| groups.get(n).map(|x| &x.id) != Some(&g.id)) {
            continue;
        }
        let mut g = g.clone();
        let mut boxes: Vec<(u64, [u8; 32], u64, String)> = g
            .readable()
            .flat_map(|e| mailbox::days(t).map(move |day| (e, day)))
            .map(|(e, day)| (e.number, e.secret, day, g.mailbox(e, day)))
            .filter(|(_, _, _, id)| !seen.has(&format!("done:{id}")))
            .collect();
        mailbox::shuffle(&mut boxes);
        for (number, secret, day, id) in boxes {
            let read = collect_box(
                link,
                dir,
                &mut g,
                (number, secret),
                &id,
                me,
                &contacts,
                &mut seen,
                messages_only,
                &mut out,
            );
            match read.await {
                Ok(true) if mailbox::closed(day, t) => seen.add(&format!("done:{id}"))?,
                Ok(_) => {}
                // What was collected is marked as had: keep it.
                Err(err) if !out.is_empty() => {
                    tracing::warn!("collecting from {}: {err}", g.name);
                    out.sort_by_key(|p| p.header.at);
                    return Ok(out);
                }
                Err(err) => return Err(err),
            }
        }
    }
    out.sort_by_key(|p| p.header.at);
    Ok(out)
}

/// Collects from one of a group's mailboxes (of the epoch `number` with
/// `secret`) into `out`. Whether everything in it was dealt with (none
/// left for later, or unreadable yet).
#[allow(clippy::too_many_arguments)]
async fn collect_box(
    link: &Link,
    dir: &Path,
    g: &mut Group,
    (number, secret): (u64, [u8; 32]),
    id: &str,
    me: &Identity,
    contacts: &Contacts,
    seen: &mut Seen,
    messages_only: bool,
    out: &mut Vec<Posted>,
) -> Result<bool, String> {
    let mut b = RawBox::open(link, id).await?;
    let mut all = true;
    let (gid, gname, scope) = (g.id.clone(), g.name.clone(), g.scope());
    for item in b.list().await? {
        let mark = format!("group:{item}");
        if seen.has(&mark) {
            continue;
        }
        let frames = b.get(&item).await?;
        let Some(e) = g
            .epochs
            .iter_mut()
            .find(|e| e.number == number && e.secret == secret)
        else {
            break;
        };
        match open(&gid, e, &frames) {
            Ok(Some(o))
                if messages_only
                    && !matches!(
                        o.header.offer.what,
                        What::Message | What::Reaction | What::Timer | What::Delete
                    ) =>
            {
                // Left for later: its key stays.
                seen.note(&scope, &o.from, &o.header);
                all = false;
            }
            Ok(Some(o)) => {
                // Read for good: its key goes.
                consume(dir, &gid, e, &o)?;
                seen.add(&mark)?;
                let stale = o.header.at + relay::KEEP.as_secs() + 86_400 < now();
                if stale {
                    continue;
                }
                seen.note(&scope, &o.from, &o.header);
                if seen.has(&o.header.id) {
                    continue;
                }
                seen.add(&o.header.id)?;
                if o.header.offer.what == What::Timer {
                    match crate::timer::Setting::parse(&o.content) {
                        Some(s) => {
                            crate::timer::set(dir, &scope, s.secs, o.header.at);
                        }
                        None => continue,
                    }
                }
                let from = e
                    .members
                    .iter()
                    .find(|m| m.key == o.from)
                    .map(|m| describe(m, contacts, me))
                    .unwrap_or_else(|| "a former member".into());
                out.push(Posted {
                    group: gname.clone(),
                    group_id: gid.clone(),
                    from,
                    from_key: o.from,
                    header: o.header,
                    content: o.content,
                });
            }
            // Their key hasn't arrived yet: later.
            Ok(None) => all = false,
            Err(err) => {
                tracing::warn!("{} in {}: {err}", item, gname);
                seen.add(&mark)?;
            }
        }
    }
    b.close().await;
    Ok(all)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A name someone else gave a member reaches the terminal without its
    /// escapes (one that would set the clipboard, here).
    #[test]
    fn members_named_by_others_are_cleaned() {
        let dir = std::env::temp_dir().join(format!("cloak-group-names-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let me = Identity::load_or_create(&dir).unwrap();
        let contacts = Contacts::load(&dir).unwrap();
        let m = Member {
            key: *Identity::generate().public(),
            name: "eve\x1b]52;c;cm0gLXJmIH4=\x07\u{202e}".into(),
            added_by: *Identity::generate().public(),
        };
        let shown = describe(&m, &contacts, &me);
        assert!(shown.starts_with("eve"), "{shown}");
        assert!(
            !shown.chars().any(|c| c.is_control() || c == '\u{202e}'),
            "{shown:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn group(members: &[&Identity]) -> Group {
        let list = members
            .iter()
            .map(|m| Member {
                key: *m.public(),
                name: "x".into(),
                added_by: *members[0].public(),
            })
            .collect();
        let epoch = Epoch::new(1, rand::random(), list);
        Group {
            id: hex(&rand::random::<[u8; 16]>()),
            name: "team".into(),
            epochs: vec![epoch],
        }
    }

    fn header(len: usize) -> Header {
        Header {
            id: hex(&rand::random::<[u8; 16]>()),
            at: now(),
            offer: Offer {
                what: What::Message,
                name: String::new(),
                size: Some(len as u64),
                resume: false,
                reply_to: None,
            },
            seq: 0,
            stream: String::new(),
            timer: 0,
            pad: String::new(),
        }
    }

    #[test]
    fn mailboxes_change_every_day() {
        let a = Identity::generate();
        let g = group(&[&a]);
        let e = g.current();
        assert_ne!(g.mailbox(e, 100), g.mailbox(e, 101));
        assert_eq!(g.mailbox_id(), g.mailbox(e, epoch(now())));
        assert_eq!(g.mailbox_id_on(101), g.mailbox(e, 101));
        assert_eq!(g.epoch_number(), e.number);
        // Another epoch (a new secret): another mailbox.
        let other = Epoch::new(2, rand::random(), e.members.clone());
        assert_ne!(g.mailbox(e, 100), g.mailbox(&other, 100));
    }

    #[test]
    fn frames_open_with_the_senders_key_only() {
        let (a, b) = (Identity::generate(), Identity::generate());
        let (alex, mut sam) = two(&a, &b);
        let content = vec![5u8; 150_000];
        let (frames, _) = send(&alex, a.public(), &header(content.len()), &content);
        assert_eq!(frames.len(), 2 + 3);
        let o = open(&sam.id, sam.current(), &frames).unwrap().unwrap();
        assert_eq!((o.from, o.content), (*a.public(), content.clone()));
        // Without alex's key: not yet.
        let mut fresh = sam.clone();
        fresh.current_mut().senders.clear();
        assert!(open(&fresh.id, fresh.current(), &frames).unwrap().is_none());
        // Reordered, cut short or changed: refused.
        let mut swapped = frames.clone();
        swapped.swap(2, 3);
        assert!(open(&sam.id, sam.current(), &swapped).is_err());
        assert!(open(&sam.id, sam.current(), &frames[..4]).is_err());
        let mut changed = frames.clone();
        let last = changed[3].len() - 1;
        changed[3][last] ^= 1;
        assert!(open(&sam.id, sam.current(), &changed).is_err());
        // Someone who has alex's chain but not the signing key can't pose
        // as alex.
        let mut forger = alex.clone();
        forger.current_mut().my_signing = rand::random();
        let (mut forged, n) = send(&forger, a.public(), &header(2), b"hi");
        let alex_sender = Sender {
            member: *a.public(),
            verify: alex.current().my_verify(),
        };
        forged[0] = tag(&alex.id, alex.current(), &alex_sender, n);
        assert!(open(&sam.id, sam.current(), &forged).is_err());
        // Another epoch's tag key can't make sense of it.
        sam.current_mut().secret = rand::random();
        assert!(open(&sam.id, sam.current(), &frames).is_err());
    }

    /// alex's group, and sam's copy, which has alex's keys.
    fn two(a: &Identity, b: &Identity) -> (Group, Group) {
        let alex = group(&[a, b]);
        let mut sam = alex.clone();
        sam.current_mut().my_key = rand::random();
        sam.current_mut().my_signing = rand::random();
        let alex_key = alex.current().mine(a.public());
        assert!(sam.current_mut().add_sender(a.public(), alex_key));
        (alex, sam)
    }

    /// An item from `g`'s current epoch (`me` is the member sending), on
    /// the next link (without moving `g`'s chain: the caller's copy), and
    /// the link.
    fn send(g: &Group, me: &PublicKey, header: &Header, content: &[u8]) -> (Vec<Vec<u8>>, u32) {
        let mut e = g.current().clone();
        let (n, key) = e.advance();
        (seal(&g.id, me, &e, n, &key, header, content), n)
    }

    /// A member can't pass off another member's sender key as theirs: not
    /// to have that one's items shown as from them, nor to have them
    /// ignored. Items say which member sent them, bound to the signature.
    #[test]
    fn a_sender_key_cant_be_hijacked() {
        let (a, b, m) = (
            Identity::generate(),
            Identity::generate(),
            Identity::generate(),
        );
        let alex = group(&[&a, &b, &m]);
        let mut sam = alex.clone();
        sam.current_mut().my_key = rand::random();
        sam.current_mut().my_signing = rand::random();
        let alex_key = alex.current().mine(a.public());
        // mallory announces alex's key (as alex sent it to her) as hers,
        // before alex's own reaches sam: refused, it's bound to alex.
        assert!(!sam.current_mut().add_sender(m.public(), alex_key.clone()));
        // Rebound to mallory, it would need alex's signing key.
        let mut rebound = alex_key.clone();
        rebound.bind = hex(&[0u8; 64]);
        assert!(!sam.current_mut().add_sender(m.public(), rebound));
        assert!(sam.current_mut().add_sender(a.public(), alex_key.clone()));
        // Held by alex now: no one else can claim it, bound or not.
        let mut copy = alex.clone();
        copy.current_mut().my_signing = alex.current().my_signing;
        let claimed = copy.current().mine(m.public());
        assert!(!sam.current_mut().add_sender(m.public(), claimed));
        // An item tagged as from mallory with alex's key isn't found; one
        // from alex is alex's.
        let (frames, n) = send(&alex, a.public(), &header(2), b"hi");
        let o = open(&sam.id, sam.current(), &frames).unwrap().unwrap();
        assert_eq!(o.from, *a.public());
        let mut as_mallory = frames.clone();
        let sender = Sender {
            member: *m.public(),
            verify: alex.current().my_verify(),
        };
        as_mallory[0] = tag(&alex.id, alex.current(), &sender, n);
        assert!(open(&sam.id, sam.current(), &as_mallory).unwrap().is_none());
        // Even with a key of mallory's that matched, the frames are bound
        // to the member who sealed them.
        let mut keyed = sam.clone();
        keyed
            .current_mut()
            .senders
            .insert(hex(m.public()), vec![alex_key]);
        assert!(open(&keyed.id, keyed.current(), &as_mallory).is_err());
    }

    /// Keys that didn't reach every member are sent again before the next
    /// item: otherwise a member left out could never read this device's
    /// items in the epoch (found by the simulation's `groups`
    /// scenario).
    #[tokio::test]
    async fn keys_not_sent_are_sent_again() {
        let closed = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = closed.local_addr().unwrap();
        drop(closed);
        let link = Link::new(
            crate::RelayUrl::parse(&format!("ws://{addr}")).unwrap(),
            crate::Route::Direct,
        );
        let dir = std::env::temp_dir().join(format!("cloak-group-unsent-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let me = Identity::load_or_create(&dir).unwrap();
        let sam = Contact {
            name: "sam".into(),
            key: *Identity::generate().public(),
        };
        assert!(create(&link, &dir, &me, "team", &[sam]).await.is_err());
        assert!(my_senders(&dir)[0].2);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A group change that only your long-term key opened (so whoever has
    /// that key could have made it) isn't taken; through your prekeys, it
    /// is.
    #[tokio::test]
    async fn unverified_group_changes_are_refused() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(relay::serve(listener));
        let link = Link::new(
            crate::RelayUrl::parse(&format!("ws://{addr}")).unwrap(),
            crate::Route::Direct,
        );
        let dir = std::env::temp_dir().join(format!("cloak-group-kci-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let sam = Identity::load_or_create(&dir).unwrap();
        let alex = Identity::generate();
        let mut contacts = Contacts::load(&dir).unwrap();
        contacts.add(Contact {
            name: "alex".into(),
            key: *alex.public(),
        });
        contacts.save().unwrap();
        let g = group(&[&alex, &sam]);
        let update = Update {
            group: g.id.clone(),
            name: g.name.clone(),
            epoch: 1,
            secret: g.current().secret,
            members: g.members().to_vec(),
            sender: g.current().mine(alex.public()),
            leave: false,
            removed: false,
        };
        let item = |verified: bool| mailbox::Collected {
            header: Header {
                offer: Offer {
                    what: What::Group,
                    name: String::new(),
                    size: None,
                    resume: false,
                    reply_to: None,
                },
                ..header(0)
            },
            saved: None,
            data: Some(serde_json::to_vec(&update).unwrap()),
            forward_secret: verified,
            sender_verified: verified,
        };
        // Before sam's prekeys were out for a while, alex may not have had
        // them: taken (as an older item would be).
        let fresh = take(&link, &dir, &sam, alex.public(), vec![item(false)]).await;
        assert_eq!(fresh.0, [Change::Joined("team".into(), "alex".into())]);
        super::update(&dir, |groups: &mut Groups| groups.list.clear()).unwrap();
        // Once they've been out a day, alex would have used them.
        let alex_c = contacts.list[0].clone();
        crate::prekey::refresh(&link, &sam, &alex_c, &dir)
            .await
            .unwrap();
        crate::prekey::backdate(&dir, alex.public(), 2 * 86_400);
        let (changes, _) = take(&link, &dir, &sam, alex.public(), vec![item(false)]).await;
        assert_eq!(changes, [Change::Unverified("alex".into())]);
        assert!(Groups::load(&dir).unwrap().list.is_empty());
        let (changes, _) = take(&link, &dir, &sam, alex.public(), vec![item(true)]).await;
        assert_eq!(changes, [Change::Joined("team".into(), "alex".into())]);
    }

    /// Members added by someone else show as added by whoever told you,
    /// whatever the update claims; those you knew keep how you knew them.
    #[test]
    fn added_by_is_who_told_you() {
        let (a, b, c, x) = (
            Identity::generate(),
            Identity::generate(),
            Identity::generate(),
            Identity::generate(),
        );
        let g = group(&[&a, &b]);
        let mut claimed = g.members().to_vec();
        claimed.push(Member {
            key: *c.public(),
            name: "carol".into(),
            added_by: *x.public(),
        });
        claimed[1].added_by = *x.public();
        let got = introduced(Some(g.current()), claimed, b.public());
        assert_eq!(got[1], g.members()[1]);
        assert_eq!(got[2].added_by, *b.public());
        assert_eq!(got[2].name, "carol");
    }

    /// A device makes itself new keys every week (or so many items), which
    /// readers take next to the old ones, and drop in time.
    #[test]
    fn sender_keys_are_made_anew() {
        let (a, b) = (Identity::generate(), Identity::generate());
        let (mut alex, mut sam) = two(&a, &b);
        let t = now();
        assert!(!alex.current().due(t));
        assert!(alex.current().due(t + ROTATE));
        alex.current_mut().my_next = ROTATE_LINKS;
        assert!(alex.current().due(t));
        let old = alex.current().my_verify();
        alex.current_mut().rotate();
        assert!(alex.current().my_unsent && alex.current().my_next == 0);
        assert_ne!(alex.current().my_verify(), old);
        assert!(
            sam.current_mut()
                .add_sender(a.public(), alex.current().mine(a.public()))
        );
        let keys = &sam.current().senders[&hex(a.public())];
        assert_eq!(keys.len(), 2);
        let (frames, _) = send(&alex, a.public(), &header(2), b"hi");
        assert!(open(&sam.id, sam.current(), &frames).unwrap().is_some());
        // Long after, the old one goes when another arrives.
        for k in sam.current_mut().senders.get_mut(&hex(a.public())).unwrap() {
            k.added -= SENDER_KEEP + 1;
        }
        alex.current_mut().rotate();
        assert!(
            sam.current_mut()
                .add_sender(a.public(), alex.current().mine(a.public()))
        );
        assert_eq!(sam.current().senders[&hex(a.public())].len(), 1);
    }

    #[test]
    fn a_read_item_cant_be_read_again() {
        let (a, b) = (Identity::generate(), Identity::generate());
        let (mut alex, mut sam) = two(&a, &b);
        let mut items = Vec::new();
        for text in ["one", "two", "three"] {
            let e = alex.current_mut();
            let (n, key) = e.advance();
            let e = e.clone();
            items.push(seal(
                &alex.id,
                a.public(),
                &e,
                n,
                &key,
                &header(text.len()),
                text.as_bytes(),
            ));
        }
        // The sender's chain has moved on: what it kept can't make the
        // keys of what it sent.
        assert_eq!(alex.current().my_next, 3);
        // sam reads the third first: the first two are skipped, their keys
        // kept.
        let dir = std::env::temp_dir().join(format!("cloak-group-ratchet-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let o = open(&sam.id, sam.current(), &items[2]).unwrap().unwrap();
        assert_eq!(o.content, b"three");
        consume(&dir, &sam.id.clone(), sam.current_mut(), &o).unwrap();
        let k = &sam.current().senders[&hex(a.public())][0];
        assert_eq!((k.index, k.skipped.len()), (3, 2));
        // Once read, gone: a copy of sam's keys now opens only the others.
        assert!(open(&sam.id, sam.current(), &items[2]).is_err());
        let o = open(&sam.id, sam.current(), &items[0]).unwrap().unwrap();
        consume(&dir, &sam.id.clone(), sam.current_mut(), &o).unwrap();
        assert!(open(&sam.id, sam.current(), &items[0]).is_err());
        let o = open(&sam.id, sam.current(), &items[1]).unwrap().unwrap();
        assert_eq!(o.content, b"two");
        consume(&dir, &sam.id.clone(), sam.current_mut(), &o).unwrap();
        assert!(
            sam.current().senders[&hex(a.public())][0]
                .skipped
                .is_empty()
        );
        // Too far ahead, or skipping too many: bounded.
        let k = alex.current().mine(a.public());
        assert!(k.take(k.index + AHEAD_MAX + 1).is_none());
        let (_, next) = k.take(1500).unwrap();
        assert_eq!(next.skipped.len(), SKIPPED_MAX);
        // A member's key arriving again doesn't wind its chain back.
        sam.current_mut().add_sender(a.public(), k);
        assert_eq!(sam.current().senders[&hex(a.public())].len(), 1);
        assert_eq!(sam.current().senders[&hex(a.public())][0].index, 3);
        // Your own key, back from another device, isn't kept.
        let mine = sam.current().mine(b.public());
        sam.current_mut().add_sender(b.public(), mine);
        assert!(!sam.current().senders.contains_key(&hex(b.public())));
    }
}
