//! Groups: messages and files for several contacts at once, live or
//! offline, through one mailbox on the relay.
//!
//! - **Members** are introduced by whoever adds them: you get their keys
//!   from that member, and see them as "added by …" until you pair with
//!   them yourself. An invite to a new group is taken only from one of
//!   your contacts; changes only from a current member.
//! - **Epochs.** Every change of members starts a new epoch, with a new
//!   group secret (which names the group's mailbox, a new name every day)
//!   and new keys, so whoever was removed can't read on. The state goes to
//!   each member over
//!   the one-to-one mailboxes ([`Content::Group`]), and each member then
//!   sends every other its own **sender key** for the epoch the same way.
//! - **Items** in the group mailbox are frames, each encrypted with the
//!   sender's key (XChaCha20-Poly1305) and signed with their signing key
//!   (Ed25519), so one member can't pose as another. The frames are bound
//!   to their item, their order and the last one, and nothing outside the
//!   encryption says who sent them. Members read items without deleting
//!   them; the relay expires them after 7 days (and drops the oldest when
//!   the mailbox fills: like all mailboxes, it's best effort).
//! - **Forward secrecy** only from one epoch to the next: members keep an
//!   epoch's keys while it's read (until 8 days after it ends), so whoever
//!   gets them meanwhile reads all of that epoch's items. The keys travel
//!   in one-to-one items, which are forward secret and post-quantum when
//!   the recipient has prekeys (see [`crate::mailbox`]).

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
const AAD: &[u8] = b"cloak-send group v1";

/// Someone in a group.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Member {
    #[serde(with = "hex_key")]
    pub key: PublicKey,
    /// What whoever added them calls them.
    pub name: String,
    /// Who added them.
    #[serde(with = "hex_key")]
    pub added_by: PublicKey,
}

/// A member's keys for one epoch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct SenderKey {
    #[serde(with = "hex_key")]
    key: [u8; 32],
    #[serde(with = "hex_key")]
    verify: [u8; 32],
}

#[derive(Clone, Serialize, Deserialize)]
struct Epoch {
    number: u64,
    #[serde(with = "hex_key")]
    secret: [u8; 32],
    members: Vec<Member>,
    #[serde(with = "hex_key")]
    my_key: [u8; 32],
    #[serde(with = "hex_key")]
    my_signing: [u8; 32],
    /// Everyone's keys, by member key (hex); several for linked devices.
    senders: BTreeMap<String, Vec<SenderKey>>,
    /// When a newer epoch replaced it.
    #[serde(default)]
    ended: Option<u64>,
}

impl Epoch {
    fn new(number: u64, secret: [u8; 32], members: Vec<Member>) -> Epoch {
        Epoch {
            number,
            secret,
            members,
            my_key: rand::random(),
            my_signing: rand::random(),
            senders: BTreeMap::new(),
            ended: None,
        }
    }

    fn mine(&self) -> SenderKey {
        SenderKey {
            key: self.my_key,
            verify: SigningKey::from_bytes(&self.my_signing)
                .verifying_key()
                .to_bytes(),
        }
    }

    fn has(&self, key: &PublicKey) -> bool {
        self.members.iter().any(|m| &m.key == key)
    }

    fn add_sender(&mut self, member: &PublicKey, key: SenderKey) {
        let keys = self.senders.entry(hex(member)).or_default();
        if !keys.contains(&key) {
            keys.push(key);
        }
    }
}

/// A group, as this device knows it.
#[derive(Clone, Serialize, Deserialize)]
pub struct Group {
    /// Random, the same for every member.
    pub id: String,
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
        self.mailbox(self.current(), epoch(now()))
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
    pub list: Vec<Group>,
}

impl Groups {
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
    format!("{} (via {by})", m.name)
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

async fn send_update(link: &Link, me: &Identity, group: &Group, leave: bool) -> Result<(), String> {
    let e = group.current();
    let update = Update {
        group: group.id.clone(),
        name: group.name.clone(),
        epoch: e.number,
        secret: e.secret,
        members: e.members.clone(),
        sender: e.mine(),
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
    let mut groups = Groups::load(dir)?;
    if groups.get(name).is_some() {
        return Err(format!("you already have a group called {name}"));
    }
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
    let mut epoch = Epoch::new(1, rand::random(), list);
    let mine = epoch.mine();
    epoch.add_sender(me.public(), mine);
    let group = Group {
        id: hex(&rand::random::<[u8; 16]>()),
        name: name.to_string(),
        epochs: vec![epoch],
    };
    groups.list.push(group.clone());
    groups.save()?;
    distribute(link, me, &group).await?;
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
    let mut groups = Groups::load(dir)?;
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
    new_epoch(group, me, members);
    let group = group.clone();
    groups.save()?;
    distribute(link, me, &group).await?;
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

fn new_epoch(group: &mut Group, me: &Identity, members: Vec<Member>) {
    let number = group.current().number + 1;
    group.current_mut().ended = Some(now());
    let mut epoch = Epoch::new(number, rand::random(), members);
    let mine = epoch.mine();
    epoch.add_sender(me.public(), mine);
    group.epochs.push(epoch);
    prune(group);
}

/// Drops epochs whose mailboxes have surely expired.
fn prune(group: &mut Group) {
    let limit = now().saturating_sub(relay::KEEP.as_secs() + 86_400);
    group.epochs.retain(|e| e.ended.is_none_or(|t| t > limit));
}

/// Leaves a group: tells the others (who start a new epoch without you)
/// and forgets it.
pub async fn leave(link: &Link, dir: &Path, me: &Identity, name: &str) -> Result<(), String> {
    let mut groups = Groups::load(dir)?;
    let group = groups
        .get(name)
        .ok_or_else(|| format!("no group called {name}"))?
        .clone();
    let told = send_update(link, me, &group, true).await;
    groups.list.retain(|g| g.id != group.id);
    groups.save()?;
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
    let u: Update = serde_json::from_slice(data).map_err(|_| "a bad group update".to_string())?;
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
    let mut groups = Groups::load(dir)?;
    let Some(group) = groups.by_id(&u.group) else {
        // An invite: from a contact (or your other device), with you in it.
        let trusted = from == me.public() || contacts.list.iter().any(|c| &c.key == from);
        let in_it = u.members.iter().any(|m| &m.key == me.public());
        if !trusted || !in_it || u.leave || u.members.len() > MEMBERS_MAX {
            return Ok((Change::Ignored, None));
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
        let mut epoch = Epoch::new(u.epoch, u.secret, u.members.clone());
        epoch.add_sender(from, u.sender);
        let mine = epoch.mine();
        epoch.add_sender(me.public(), mine);
        let group = Group {
            id: u.group.clone(),
            name: name.clone(),
            epochs: vec![epoch],
        };
        groups.list.push(group.clone());
        groups.save()?;
        return Ok((Change::Joined(name, who(from)), Some(group)));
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
            groups.save()?;
            return Ok((Change::Quiet, None));
        }
        return Ok((Change::Ignored, None));
    }
    if u.removed {
        if u.epoch > cur.number && !u.members.iter().any(|m| &m.key == me.public()) {
            groups.list.retain(|g| g.id != u.group);
            groups.save()?;
            return Ok((Change::Removed(name), None));
        }
        return Ok((Change::Ignored, None));
    }
    if u.leave {
        if from == me.public() || !cur.has(from) {
            return Ok((Change::Ignored, None));
        }
        let members = cur
            .members
            .iter()
            .filter(|m| &m.key != from)
            .cloned()
            .collect();
        new_epoch(group, me, members);
        let group = group.clone();
        groups.save()?;
        return Ok((Change::Left(name, who(from)), Some(group)));
    }
    let newer = (u.epoch, u.secret) > (cur.number, cur.secret);
    if newer {
        if !u.members.iter().any(|m| &m.key == me.public()) {
            groups.list.retain(|g| g.id != u.group);
            groups.save()?;
            return Ok((Change::Removed(name), None));
        }
        if u.members.len() > MEMBERS_MAX {
            return Ok((Change::Ignored, None));
        }
        group.current_mut().ended = Some(now());
        let mut epoch = Epoch::new(u.epoch, u.secret, u.members);
        epoch.add_sender(from, u.sender);
        let mine = epoch.mine();
        epoch.add_sender(me.public(), mine);
        group.epochs.push(epoch);
        prune(group);
        let group = group.clone();
        groups.save()?;
        return Ok((Change::Members(name), Some(group)));
    }
    // A key for the current epoch, or an older one.
    if let Some(e) = group
        .epochs
        .iter_mut()
        .find(|e| e.number == u.epoch && e.secret == u.secret)
    {
        e.add_sender(from, u.sender);
        groups.save()?;
    }
    Ok((Change::Quiet, None))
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
        match absorb(dir, me, from, data) {
            Ok((change, tell)) => {
                if let Some(g) = tell
                    && let Err(e) = distribute(link, me, &g).await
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

fn aad(group: &str, epoch: u64, item: &str, index: u32, last: bool) -> Vec<u8> {
    let mut a = AAD.to_vec();
    a.extend_from_slice(group.as_bytes());
    a.extend_from_slice(&epoch.to_be_bytes());
    a.extend_from_slice(item.as_bytes());
    a.extend_from_slice(&index.to_be_bytes());
    a.push(last as u8);
    a
}

/// Seals frames: the header first, then the content.
fn seal(group: &Group, header: &Header, content: &[u8]) -> Vec<Vec<u8>> {
    let e = group.current();
    let cipher = XChaCha20Poly1305::new((&e.my_key).into());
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
    plains
        .iter()
        .enumerate()
        .map(|(i, plain)| {
            // The header frame binds to the group alone; the rest to the
            // item too (its ID is in the header).
            let item = if i == 0 { "" } else { &header.id };
            let aad = aad(&group.id, e.number, item, i as u32, i + 1 == n);
            let nonce: [u8; NONCE] = rand::random();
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
        })
        .collect()
}

/// Opens an item's frames: who sent it (member key), its header and
/// content. None if no key you have opens it (yet).
fn open(
    group: &Group,
    epoch: &Epoch,
    frames: &[Vec<u8>],
) -> Result<Option<(PublicKey, Header, Vec<u8>)>, String> {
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
    let n = frames.len();
    if n < 2 {
        return Err(bad());
    }
    let (nonce, sig, ct) = split(&frames[0]).ok_or_else(bad)?;
    let first_aad = aad(&group.id, epoch.number, "", 0, false);
    // Whose key opens it.
    let mut found = None;
    'search: for (member, keys) in &epoch.senders {
        for k in keys {
            let cipher = XChaCha20Poly1305::new((&k.key).into());
            if let Ok(plain) = cipher.decrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: &ct,
                    aad: &first_aad,
                },
            ) {
                found = Some((member.clone(), k.clone(), plain));
                break 'search;
            }
        }
    }
    let Some((member, key, header_json)) = found else {
        return Ok(None);
    };
    let verify = VerifyingKey::from_bytes(&key.verify).map_err(|_| bad())?;
    let check = |aad: &[u8], nonce: &[u8; NONCE], sig: &[u8; SIG], ct: &[u8]| {
        let mut signed = aad.to_vec();
        signed.extend_from_slice(nonce);
        signed.extend_from_slice(ct);
        verify
            .verify(&signed, &Signature::from_bytes(sig))
            .map_err(|_| "a group item with a bad signature".to_string())
    };
    check(&first_aad, &nonce, &sig, &ct)?;
    let header: Header = serde_json::from_slice(&header_json).map_err(|_| bad())?;
    let cipher = XChaCha20Poly1305::new((&key.key).into());
    let mut content = Vec::new();
    for (i, f) in frames.iter().enumerate().skip(1) {
        let (nonce, sig, ct) = split(f).ok_or_else(bad)?;
        let aad = aad(&group.id, epoch.number, &header.id, i as u32, i + 1 == n);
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
    let mut key_bytes = [0u8; 32];
    for (i, b) in key_bytes.iter_mut().enumerate() {
        *b = u8::from_str_radix(&member[i * 2..i * 2 + 2], 16).map_err(|_| bad())?;
    }
    Ok(Some((key_bytes, header, content)))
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
        None => hex(&rand::random::<[u8; 16]>()),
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
        pad: String::new(),
    };
    let frames = seal(group, &header, content);
    let mut b = RawBox::open(link, &group.mailbox(group.current(), epoch(at))).await?;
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

/// An item from a group.
pub struct Posted {
    /// The group's name.
    pub group: String,
    /// The group's ID.
    pub group_id: String,
    /// Who sent it (as you know them), and their key.
    pub from: String,
    pub from_key: PublicKey,
    pub header: Header,
    pub content: Vec<u8>,
}

/// Collects what's new in your groups (or the one named), oldest first;
/// with `messages_only`, files stay for later. Nothing is deleted: each
/// device remembers what it has had. Every day's mailbox the relay may
/// still keep is read (in a random order), except those done with;
/// afterwards, [`missing`] tells whether some items never came.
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
        let mut boxes: Vec<(&Epoch, u64, String)> = g
            .readable()
            .flat_map(|e| mailbox::days(t).map(move |day| (e, day)))
            .map(|(e, day)| (e, day, g.mailbox(e, day)))
            .filter(|(_, _, id)| !seen.has(&format!("done:{id}")))
            .collect();
        mailbox::shuffle(&mut boxes);
        for (e, day, id) in boxes {
            let read = collect_box(
                link,
                g,
                e,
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

/// Collects from one of a group's mailboxes into `out`. Whether everything
/// in it was dealt with (none left for later, or unreadable yet).
#[allow(clippy::too_many_arguments)]
async fn collect_box(
    link: &Link,
    g: &Group,
    e: &Epoch,
    id: &str,
    me: &Identity,
    contacts: &Contacts,
    seen: &mut Seen,
    messages_only: bool,
    out: &mut Vec<Posted>,
) -> Result<bool, String> {
    let mut b = RawBox::open(link, id).await?;
    let mut all = true;
    for item in b.list().await? {
        let mark = format!("group:{item}");
        if seen.has(&mark) {
            continue;
        }
        let frames = b.get(&item).await?;
        match open(g, e, &frames) {
            Ok(Some((key, header, _)))
                if messages_only
                    && !matches!(header.offer.what, What::Message | What::Reaction) =>
            {
                seen.note(&g.scope(), &key, &header);
                all = false;
            }
            Ok(Some((key, header, content))) => {
                seen.add(&mark)?;
                let stale = header.at + relay::KEEP.as_secs() + 86_400 < now();
                if stale {
                    continue;
                }
                seen.note(&g.scope(), &key, &header);
                if seen.has(&header.id) {
                    continue;
                }
                seen.add(&header.id)?;
                let from = e
                    .members
                    .iter()
                    .find(|m| m.key == key)
                    .map(|m| describe(m, contacts, me))
                    .unwrap_or_else(|| "a former member".into());
                out.push(Posted {
                    group: g.name.clone(),
                    group_id: g.id.clone(),
                    from,
                    from_key: key,
                    header,
                    content,
                });
            }
            // Their key hasn't arrived yet: later.
            Ok(None) => all = false,
            Err(err) => {
                tracing::warn!("{} in {}: {err}", item, g.name);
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
        // Another epoch (a new secret): another mailbox.
        let other = Epoch::new(2, rand::random(), e.members.clone());
        assert_ne!(g.mailbox(e, 100), g.mailbox(&other, 100));
    }

    #[test]
    fn frames_open_with_the_senders_key_only() {
        let (a, b) = (Identity::generate(), Identity::generate());
        let alex = group(&[&a, &b]);
        let mut sam = alex.clone();
        sam.current_mut().my_key = rand::random();
        sam.current_mut().my_signing = rand::random();
        // sam knows alex's key.
        let alex_key = alex.current().mine();
        sam.current_mut().add_sender(a.public(), alex_key);
        let content = vec![5u8; 150_000];
        let frames = seal(&alex, &header(content.len()), &content);
        assert_eq!(frames.len(), 1 + 3);
        let (from, _, got) = open(&sam, sam.current(), &frames).unwrap().unwrap();
        assert_eq!((from, got), (*a.public(), content.clone()));
        // Without alex's key: not yet.
        let fresh = group(&[&a, &b]);
        assert!(open(&fresh, fresh.current(), &frames).unwrap().is_none());
        // Reordered, cut short or changed: refused.
        let mut swapped = frames.clone();
        swapped.swap(1, 2);
        assert!(open(&sam, sam.current(), &swapped).is_err());
        assert!(open(&sam, sam.current(), &frames[..3]).is_err());
        let mut changed = frames.clone();
        let last = changed[2].len() - 1;
        changed[2][last] ^= 1;
        assert!(open(&sam, sam.current(), &changed).is_err());
        // Someone who has alex's encryption key but not the signing key
        // can't pose as alex.
        let mut forger = alex.clone();
        forger.current_mut().my_signing = rand::random();
        let forged = seal(&forger, &header(2), b"hi");
        assert!(open(&sam, sam.current(), &forged).is_err());
    }
}
