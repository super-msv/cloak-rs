//! Prekeys: forward secrecy and post-quantum keys for mailbox items, in
//! the manner of Signal's X3DH and PQXDH, simplified for one relay of
//! plain mailboxes.
//!
//! - Each person keeps, for each contact, a **prekey box** on the relay:
//!   a mailbox only the two of them can find (named from their shared
//!   secret, like the others, new every week). In it they leave prekeys
//!   for that contact: an X25519 key and an ML-KEM-768 key each, made at
//!   random, sealed with a key from the pair's shared secret (so the relay
//!   can't put in its own). Up to [`ONE_TIME`] **one-time** ones, and one
//!   **weekly** one, made again every week.
//! - **Devices.** Each device has its own ID and its own prekeys, all in
//!   the same box. A prekey says which device it's from, and lists the
//!   owner's devices as that device knows them (devices learn about each
//!   other from each other's prekeys in the box). A device that linked
//!   another, until it has seen the new one's prekeys, says so (`open`).
//! - A sender takes, for each of the recipient's devices, a one-time
//!   prekey out of the box (a few, keeping the rest), or else that
//!   device's weekly one. An item then has a key slot for each (see
//!   [`crate::mailbox`]). A device listed with no prekey (not online for
//!   over a week), or a device just linked, gets a slot for the long-term
//!   key; with no prekeys at all, the long-term key alone, as before: no
//!   forward secrecy.
//! - A slot for a prekey carries the prekey's ID, a fresh X25519 key `E`
//!   and an ML-KEM ciphertext, then a Noise `Kpsk0` message (sender's key
//!   to the recipient's long-term key). Its PSK is HKDF-SHA256 over
//!   DH(E, prekey), DH(sender, prekey) and the ML-KEM secret: so reading
//!   it takes the prekey's secrets as well as the long-term key; posing as
//!   the sender takes the sender's key or the prekey's secret, not just
//!   the recipient's (no key-compromise impersonation); and breaking
//!   X25519 alone isn't enough.
//! - The recipient deletes a one-time prekey's secrets once the item that
//!   used it is gone from the relay (or, on linked devices, read), and
//!   weekly ones' (and unused ones') once whatever was made with them
//!   would have expired from the relay. After that, nobody can read those
//!   items, not even with the long-term key.
//! - Weekly prekeys also carry the owner's post-quantum age key (see
//!   [`crate::seal`]), so a sender learns it.
//!
//! The secrets are in `prekeys.json` in the contacts folder (encrypted,
//! like the other files there), with the one-time prekeys taken from
//! contacts and not used yet, and what's known of contacts' devices.

use std::collections::{BTreeMap, HashSet};
use std::path::Path;

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use x25519_dalek::{PublicKey as XPublic, StaticSecret};

use crate::Link;
use crate::contacts::{Contact, EPOCH, Identity, PublicKey, derive, hex_key, pair_kdf};
use crate::mailbox::{RawBox, SLACK, hex, now};
use crate::{pq, relay};

/// One-time prekeys kept in a contact's box per device, topped up to this
/// many.
pub(crate) const ONE_TIME: usize = 10;
/// One-time prekeys' secrets kept per contact at most, used or not: past
/// that, no new ones (senders use the weekly one).
const ONE_TIME_MAX: usize = 100;
/// How many one-time prekeys a sender takes at once from each device (it
/// keeps the rest for its next items).
const TAKE: usize = 3;
/// How long after it's made a sender may use a one-time prekey.
const ONE_TIME_LIFE: u64 = 14 * EPOCH;
/// How long after it's made a sender may use a weekly prekey.
const WEEKLY_LIFE: u64 = 8 * EPOCH;
/// The names of prekey boxes change every week.
const WEEK: u64 = 7 * EPOCH;
/// How often to check one's boxes, unless a prekey was used meanwhile.
const REFRESH: u64 = 12 * 3600;
/// How often a sender reads a contact's box again for their devices.
const RECHECK: u64 = 3600;
/// A device not seen leaving prekeys for this long is no longer sent to.
pub(crate) const DEVICE_KEEP: u64 = 30 * EPOCH;
/// Most devices an item has a prekey slot for.
pub(crate) const DEVICES_MAX: usize = 8;
/// What a slot to a prekey starts with: the prekey's ID, the sender's
/// fresh X25519 key and the ML-KEM ciphertext.
pub(crate) const PREFIX: usize = 16 + 32 + pq::CIPHERTEXT;
const AAD: &[u8] = b"cloak-send prekey v2";

/// A prekey as senders see it.
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct Prekey {
    id: String,
    /// One-time (else weekly).
    #[serde(default)]
    one: bool,
    #[serde(with = "hex_key")]
    x: [u8; 32],
    /// The ML-KEM-768 public key, in hex.
    kem: String,
    /// Senders don't use it after this (Unix seconds).
    until: u64,
    /// The owner's device it's from.
    #[serde(default)]
    device: String,
    /// The owner's devices, as that device knows them: ID, and when last
    /// seen leaving prekeys.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    devices: BTreeMap<String, u64>,
    /// A device was just linked, and not seen yet: senders add a slot for
    /// the long-term key.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    open: bool,
    /// The owner's post-quantum age key (weekly prekeys).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    age: String,
}

impl Prekey {
    /// When it was made.
    fn made(&self) -> u64 {
        self.until
            .saturating_sub(if self.one { ONE_TIME_LIFE } else { WEEKLY_LIFE })
    }
}

/// A prekey as its owner keeps it.
#[derive(Clone, Serialize, Deserialize)]
struct Secret {
    id: String,
    #[serde(default)]
    one: bool,
    #[serde(with = "hex_key")]
    x: [u8; 32],
    /// The ML-KEM-768 seed, in hex.
    kem: String,
    made: u64,
    until: u64,
    /// The relay item it was left as.
    item: String,
}

impl Secret {
    fn new(one: bool, t: u64) -> Secret {
        let (seed, _) = pq::generate();
        Secret {
            id: hex(&rand::random::<[u8; 16]>()),
            one,
            x: rand::random(),
            kem: hex(&seed),
            made: t,
            until: t + if one { ONE_TIME_LIFE } else { WEEKLY_LIFE },
            item: hex(&rand::random::<[u8; 16]>()),
        }
    }

    fn seed(&self) -> Option<[u8; 64]> {
        unhex(&self.kem)?.try_into().ok()
    }

    fn public(&self, device: &str) -> Option<Prekey> {
        Some(Prekey {
            id: self.id.clone(),
            one: self.one,
            x: XPublic::from(&StaticSecret::from(self.x)).to_bytes(),
            kem: hex(&pq::public_of(&self.seed()?)),
            until: self.until,
            device: device.to_string(),
            devices: BTreeMap::new(),
            open: false,
            age: String::new(),
        })
    }

    /// Whether whatever a sender made with it is gone from the relay.
    fn expired(&self, t: u64) -> bool {
        self.until + relay::KEEP.as_secs() + SLACK < t
    }
}

/// What's in `prekeys.json`.
#[derive(Default, Serialize, Deserialize)]
struct Store {
    /// This device's ID: random, made once.
    #[serde(default)]
    device: String,
    /// This identity's other devices, by ID: when each was last seen
    /// leaving prekeys.
    #[serde(default)]
    devices: BTreeMap<String, u64>,
    /// Since when a device linked from here hasn't been seen.
    #[serde(default)]
    linking: Option<u64>,
    /// Mine, by contact (their key, in hex).
    #[serde(default)]
    mine: BTreeMap<String, Mine>,
    /// One-time prekeys taken from contacts' boxes, not used yet.
    #[serde(default)]
    theirs: BTreeMap<String, Vec<Prekey>>,
    /// Contacts' devices, as last read from their boxes.
    #[serde(default)]
    rosters: BTreeMap<String, Roster>,
}

#[derive(Default, Serialize, Deserialize)]
struct Mine {
    #[serde(default)]
    keys: Vec<Secret>,
    /// When the box was last checked.
    #[serde(default)]
    checked: u64,
    /// A one-time prekey was used since.
    #[serde(default)]
    used: bool,
    /// Items in the box from this identity's other devices, already read.
    #[serde(default)]
    read: Vec<String>,
    /// What the newest prekey left says about linking a device.
    #[serde(default)]
    open: bool,
}

/// A contact's devices, as a sender knows them.
#[derive(Default, Serialize, Deserialize)]
struct Roster {
    /// When their box was last read.
    checked: u64,
    /// Device IDs, and when each was last seen.
    devices: BTreeMap<String, u64>,
    /// Their newest weekly prekey per device.
    weekly: Vec<Prekey>,
    /// One of their devices was linked and not seen yet.
    open: bool,
    /// Their post-quantum age key.
    #[serde(default)]
    age: String,
}

impl Roster {
    /// The devices worth sending to.
    fn live(&self, t: u64) -> impl Iterator<Item = &String> {
        self.devices
            .iter()
            .filter(move |(_, seen)| *seen + DEVICE_KEEP > t)
            .map(|(d, _)| d)
    }

    /// Takes in what a prekey says about its owner's devices.
    fn learn(&mut self, p: &Prekey, t: u64) {
        let made = p.made().min(t);
        let e = self.devices.entry(p.device.clone()).or_insert(made);
        *e = (*e).max(made);
        for (d, seen) in &p.devices {
            if valid_device(d) {
                let e = self.devices.entry(d.clone()).or_insert(*seen);
                *e = (*e).max((*seen).min(t));
            }
        }
    }
}

fn valid_device(d: &str) -> bool {
    !d.is_empty() && d.len() <= 32 && d.bytes().all(|b| b.is_ascii_alphanumeric())
}

/// One writer of `prekeys.json` at a time, in this process.
static STORE: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Runs `f` on the store in `dir`, and saves it (minus what's expired) if
/// it changed.
fn update<R>(dir: &Path, f: impl FnOnce(&mut Store) -> R) -> Result<R, String> {
    let _lock = STORE.lock().unwrap_or_else(|e| e.into_inner());
    let path = dir.join("prekeys.json");
    let text = match crate::contacts::read_secret(&path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        // Not overwritten: the secrets in it may still be needed.
        Err(e) => return Err(format!("{}: {e}", path.display())),
    };
    let mut store: Store = serde_json::from_str(&text).unwrap_or_default();
    if store.device.is_empty() {
        store.device = hex(&rand::random::<[u8; 8]>());
    }
    let t = now();
    for m in store.mine.values_mut() {
        m.keys.retain(|k| !k.expired(t));
    }
    for list in store.theirs.values_mut() {
        list.retain(|p| p.until > t);
    }
    store.theirs.retain(|_, list| !list.is_empty());
    for r in store.rosters.values_mut() {
        r.devices.retain(|_, seen| *seen + DEVICE_KEEP > t);
        r.weekly.retain(|p| p.until > t);
    }
    store.rosters.retain(|_, r| r.checked + DEVICE_KEEP > t);
    store.devices.retain(|_, seen| *seen + DEVICE_KEEP > t);
    if store.linking.is_some_and(|l| l + DEVICE_KEEP < t) {
        store.linking = None;
    }
    let out = f(&mut store);
    let new = serde_json::to_string(&store).expect("json");
    if new != text {
        crate::contacts::write_secret(&path, &new)
            .map_err(|e| format!("{}: {e}", path.display()))?;
    }
    Ok(out)
}

fn unhex(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) || !text.is_ascii() {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).ok())
        .collect()
}

/// The box where `owner` leaves prekeys for `reader` in week `week`; `me`
/// is one of the two, `other` the other.
fn box_id(
    me: &Identity,
    other: &PublicKey,
    owner: &PublicKey,
    reader: &PublicKey,
    week: u64,
) -> String {
    hex(&derive(
        &pair_kdf(me, other),
        b"cloak-send prekeys",
        &[owner, reader, &week.to_be_bytes()],
    ))
}

/// The key `owner`'s prekeys for `reader` are sealed with.
fn box_key(me: &Identity, other: &PublicKey, owner: &PublicKey, reader: &PublicKey) -> [u8; 32] {
    derive(
        &pair_kdf(me, other),
        b"cloak-send prekeys key",
        &[owner, reader],
    )
}

fn seal(key: &[u8; 32], prekey: &Prekey) -> Vec<u8> {
    let nonce: [u8; 24] = rand::random();
    let plain = serde_json::to_vec(prekey).expect("json");
    let sealed = XChaCha20Poly1305::new(key.into())
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: &plain,
                aad: AAD,
            },
        )
        .expect("encryption");
    [&nonce[..], &sealed].concat()
}

fn unseal(key: &[u8; 32], data: &[u8]) -> Option<Prekey> {
    if data.len() < 24 {
        return None;
    }
    let (nonce, sealed) = data.split_at(24);
    let plain = XChaCha20Poly1305::new(key.into())
        .decrypt(
            XNonce::from_slice(nonce),
            Payload {
                msg: sealed,
                aad: AAD,
            },
        )
        .ok()?;
    let p: Prekey = serde_json::from_slice(&plain).ok()?;
    valid_device(&p.device).then_some(p)
}

/// This device's ID (made the first time).
pub(crate) fn device(dir: &Path) -> Result<String, String> {
    update(dir, |s| s.device.clone())
}

/// Notes that a device was just linked from this one: until it's seen,
/// this device's prekeys say so, and senders add a slot for the long-term
/// key, so the new device can read what's sent meanwhile. Every box is
/// checked again at the next collect.
pub(crate) fn linking(dir: &Path) -> Result<(), String> {
    update(dir, |s| {
        s.linking = Some(now());
        for m in s.mine.values_mut() {
            m.checked = 0;
        }
    })
}

/// Keeps the prekeys this device leaves for `them` topped up, in the box
/// in `dir`'s keeping: a new weekly one when the last is a week old (or
/// gone from the box), and one-time ones up to [`ONE_TIME`]. Learns about
/// this identity's other devices from theirs. Checks at most every
/// [`REFRESH`], unless one was used, the week changed, or a device is
/// being linked.
pub(crate) async fn refresh(
    link: &Link,
    me: &Identity,
    them: &Contact,
    dir: &Path,
) -> Result<(), String> {
    let t = now();
    let week = t / WEEK;
    let who = hex(&them.key);
    let (device, keys, checked, used, read, linking, known, said_open) = update(dir, |s| {
        let m = s.mine.entry(who.clone()).or_default();
        (
            s.device.clone(),
            m.keys.clone(),
            m.checked,
            m.used,
            m.read.clone(),
            s.linking,
            s.devices.keys().cloned().collect::<HashSet<String>>(),
            m.open,
        )
    })?;
    if linking.is_none() && !used && checked / WEEK == week && t < checked + REFRESH {
        return Ok(());
    }
    let key = box_key(me, &them.key, me.public(), &them.key);
    let mut b = RawBox::open(link, &box_id(me, &them.key, me.public(), &them.key, week)).await?;
    let listed: Vec<String> = b.list().await?;
    let mine_items: HashSet<&str> = keys.iter().map(|k| k.item.as_str()).collect();
    // What this identity's other devices left: who they are.
    let mut others = Roster::default();
    let mut now_read = Vec::new();
    for item in &listed {
        if mine_items.contains(item.as_str()) {
            continue;
        }
        if !read.contains(item) {
            let chunks = b.get(item).await?;
            if let Some(p) = chunks.first().and_then(|c| unseal(&key, c))
                && p.device != device
            {
                others.learn(&p, t);
            }
        }
        now_read.push(item.clone());
    }
    others.devices.remove(&device);
    // A device linked from here has shown up (or is being linked): say so
    // with a new weekly prekey (senders go by each device's newest).
    let linked_now = linking.is_some() && others.devices.keys().any(|d| !known.contains(d));
    let open = linking.is_some() && !linked_now;
    let listed: HashSet<&String> = listed.iter().collect();
    let there = |k: &&Secret| listed.contains(&k.item);
    let mut new = Vec::new();
    if open != said_open
        || !keys
            .iter()
            .filter(there)
            .any(|k| !k.one && k.made + WEEK > t)
    {
        new.push(Secret::new(false, t));
    }
    let left = keys.iter().filter(there).filter(|k| k.one).count();
    let kept = keys.iter().filter(|k| k.one).count();
    let more = ONE_TIME
        .saturating_sub(left)
        .min(ONE_TIME_MAX.saturating_sub(kept));
    new.extend((0..more).map(|_| Secret::new(true, t)));
    // Kept before they're left, so a sender never gets one without its
    // secret here. And the devices learned about.
    let (devices, open) = update(dir, |s| {
        s.mine
            .entry(who.clone())
            .or_default()
            .keys
            .extend(new.iter().cloned());
        for (d, seen) in others.devices {
            if d == s.device {
                continue;
            }
            let e = s.devices.entry(d).or_insert(seen);
            *e = (*e).max(seen);
        }
        if linked_now {
            s.linking = None;
        }
        let mut devices = s.devices.clone();
        devices.insert(s.device.clone(), t);
        (devices, s.linking.is_some())
    })?;
    let age = crate::seal::pq_recipient(me);
    for k in &new {
        let item = unhex(&k.item)
            .and_then(|i| i.try_into().ok())
            .expect("16 bytes");
        let mut public = k.public(&device).expect("a valid seed");
        public.devices = devices.clone();
        public.open = open;
        if !k.one {
            public.age = age.clone();
        }
        b.put_as(item, &[seal(&key, &public)]).await?;
    }
    b.close().await;
    update(dir, |s| {
        let m = s.mine.entry(who).or_default();
        m.checked = t;
        m.used = false;
        m.read = now_read;
        if !new.is_empty() {
            m.open = open;
        }
    })
}

/// Who an item goes to: a prekey for each of the recipient's devices that
/// has one, and whether it needs a slot for their long-term key too (for
/// devices without one, or when no prekeys are known).
pub(crate) struct Targets {
    pub(crate) prekeys: Vec<Prekey>,
    pub(crate) long_term: bool,
}

/// The prekeys of `to`'s devices for the next item: for each device, a
/// one-time one taken before (kept in `me`'s folder), else a few taken
/// from their box (this week's and last week's), else its weekly one.
/// Their box is read again when a device has none kept, or every
/// [`RECHECK`] (for new devices).
pub(crate) async fn take(link: &Link, me: &Identity, to: &Contact) -> Result<Targets, String> {
    let t = now();
    let who = hex(&to.key);
    // Sending to your own other devices: not to this one.
    let own = match me.dir() {
        Some(dir) if &to.key == me.public() => Some(device(dir)?),
        _ => None,
    };
    let fresh = match me.dir() {
        Some(dir) => update(dir, |s| {
            let r = s.rosters.get(&who)?;
            if t >= r.checked + RECHECK {
                return None;
            }
            // A one-time prekey kept for each of their devices.
            let kept = s.theirs.get(&who)?;
            let live: Vec<&String> = r.live(t).filter(|d| Some(*d) != own.as_ref()).collect();
            let all_kept =
                !live.is_empty() && live.iter().all(|d| kept.iter().any(|p| &p.device == *d));
            all_kept.then(|| pick(s, &who, own.as_deref(), t))
        })?,
        None => None,
    };
    if let Some(targets) = fresh {
        return Ok(targets);
    }
    // Without a folder to keep them in, one at a time.
    let want = if me.dir().is_some() { TAKE } else { 1 };
    let key = box_key(me, &to.key, &to.key, me.public());
    let mut roster = Roster {
        checked: t,
        ..Roster::default()
    };
    let mut ones: Vec<Prekey> = Vec::new();
    let mut have: BTreeMap<String, usize> = match me.dir() {
        Some(dir) => update(dir, |s| {
            let mut n = BTreeMap::new();
            for p in s.theirs.get(&who).into_iter().flatten() {
                *n.entry(p.device.clone()).or_default() += 1;
            }
            n
        })?,
        None => BTreeMap::new(),
    };
    let week = t / WEEK;
    // Whether each device's newest prekey says it's linking another.
    let mut open: BTreeMap<String, (u64, bool)> = BTreeMap::new();
    for w in [week, week - 1] {
        let mut b = RawBox::open(link, &box_id(me, &to.key, &to.key, me.public(), w)).await?;
        for item in b.list().await? {
            let chunks = b.get(&item).await?;
            // Anything else in the box isn't from them: left alone.
            let Some(p) = chunks.first().and_then(|c| unseal(&key, c)) else {
                continue;
            };
            if p.until <= t {
                continue;
            }
            roster.learn(&p, t);
            let o = open.entry(p.device.clone()).or_default();
            if p.made() >= o.0 {
                *o = (p.made(), p.open);
            }
            if p.one {
                let n = have.entry(p.device.clone()).or_default();
                if *n < want && Some(&p.device) != own.as_ref() {
                    b.delete(&item).await?;
                    *n += 1;
                    ones.push(p);
                }
            } else {
                if !p.age.is_empty()
                    && roster
                        .weekly
                        .iter()
                        .filter(|w| !w.age.is_empty())
                        .all(|w| w.until < p.until)
                {
                    roster.age = p.age.clone();
                }
                match roster.weekly.iter_mut().find(|w| w.device == p.device) {
                    Some(w) if w.until >= p.until => {}
                    Some(w) => *w = p,
                    None => roster.weekly.push(p),
                }
            }
        }
        b.close().await;
    }
    roster.open = open.values().any(|(_, o)| *o);
    match me.dir() {
        Some(dir) => update(dir, |s| {
            s.theirs.entry(who.clone()).or_default().extend(ones);
            let old = s.rosters.remove(&who).unwrap_or_default();
            // Devices seen before, not in the box now (offline a while),
            // are still sent to, by the long-term key.
            for (d, seen) in old.devices {
                let e = roster.devices.entry(d).or_insert(seen);
                *e = (*e).max(seen);
            }
            if roster.age.is_empty() {
                roster.age = old.age;
            }
            s.rosters.insert(who.clone(), roster);
            pick(s, &who, own.as_deref(), t)
        }),
        None => {
            // One item, no keeping: each device's one-time prekey, else
            // its weekly one.
            let mut s = Store::default();
            s.theirs.insert(who.clone(), ones);
            s.rosters.insert(who.clone(), roster);
            Ok(pick(&mut s, &who, None, t))
        }
    }
}

/// Takes a prekey for each of `who`'s live devices (but `own`) from what's
/// kept.
fn pick(s: &mut Store, who: &str, own: Option<&str>, t: u64) -> Targets {
    let Some(r) = s.rosters.get(who) else {
        return Targets {
            prekeys: Vec::new(),
            long_term: true,
        };
    };
    let mut prekeys = Vec::new();
    let mut long_term = r.open;
    let devices: Vec<String> = r
        .live(t)
        .filter(|d| Some(d.as_str()) != own)
        .cloned()
        .collect();
    for d in &devices {
        if prekeys.len() >= DEVICES_MAX {
            long_term = true;
            break;
        }
        let kept = s.theirs.get_mut(who).and_then(|l| {
            let i = l.iter().position(|p| &p.device == d)?;
            Some(l.remove(i))
        });
        let weekly = || {
            r.weekly
                .iter()
                .find(|p| &p.device == d && p.until > t)
                .cloned()
        };
        match kept.or_else(weekly) {
            Some(p) => prekeys.push(p),
            None => long_term = true,
        }
    }
    // No prekeys: their long-term key alone.
    if prekeys.is_empty() {
        long_term = true;
    }
    Targets { prekeys, long_term }
}

/// A contact's post-quantum age key, as their prekeys gave it (see
/// [`crate::seal::pq_recipient`]). None until a prekey box of theirs has
/// been read (sending them something does).
pub fn age_recipient(dir: &Path, key: &PublicKey) -> Option<String> {
    update(dir, |s| s.rosters.get(&hex(key)).map(|r| r.age.clone()))
        .ok()
        .flatten()
        .filter(|a| !a.is_empty())
}

/// What a sender needs for a slot to `prekey`: what goes before the Noise
/// message ([`PREFIX`] bytes), and the Noise PSK. None if the prekey is
/// damaged.
pub(crate) fn to_prekey(
    me: &Identity,
    to: &PublicKey,
    prekey: &Prekey,
) -> Option<(Vec<u8>, [u8; 32])> {
    let id = unhex(&prekey.id).filter(|i| i.len() == 16)?;
    let kem = unhex(&prekey.kem)?;
    let (ct, kem_secret) = pq::encapsulate(&kem)?;
    let e = StaticSecret::from(rand::random::<[u8; 32]>());
    let e_public = XPublic::from(&e).to_bytes();
    let p = XPublic::from(prekey.x);
    let dh1 = e.diffie_hellman(&p);
    let dh2 = StaticSecret::from(*me.secret()).diffie_hellman(&p);
    let psk = psk(
        [dh1.as_bytes(), dh2.as_bytes(), &kem_secret],
        [me.public(), to, &prekey.x, &e_public],
    );
    Some(([&id[..], &e_public, &ct].concat(), psk))
}

/// What a recipient makes of a slot's prefix.
pub(crate) enum Found {
    /// The PSK, and the prekey's ID if it was a one-time one (delete it
    /// once the item is gone).
    Key([u8; 32], Option<String>),
    /// Not one of the prekeys kept here (expired, or another device's).
    Unknown,
}

/// The PSK for a slot from `from` with this prefix, by the prekeys kept
/// in `dir`.
pub(crate) fn from_prekey(
    dir: &Path,
    me: &Identity,
    from: &PublicKey,
    prefix: &[u8],
) -> Result<Found, String> {
    let (id, rest) = prefix.split_at(16);
    let (e_public, ct) = rest.split_at(32);
    let id = hex(id);
    let secret = update(dir, |s| {
        s.mine
            .get(&hex(from))
            .and_then(|m| m.keys.iter().find(|k| k.id == id).cloned())
    })?;
    let Some(secret) = secret else {
        return Ok(Found::Unknown);
    };
    let Some(kem_secret) = secret.seed().and_then(|s| pq::decapsulate(&s, ct)) else {
        return Ok(Found::Unknown);
    };
    let e_public: [u8; 32] = e_public.try_into().expect("32 bytes");
    let x = StaticSecret::from(secret.x);
    let dh1 = x.diffie_hellman(&XPublic::from(e_public));
    let dh2 = x.diffie_hellman(&XPublic::from(*from));
    let x_public = XPublic::from(&x).to_bytes();
    let psk = psk(
        [dh1.as_bytes(), dh2.as_bytes(), &kem_secret],
        [from, me.public(), &x_public, &e_public],
    );
    Ok(Found::Key(psk, secret.one.then_some(id)))
}

/// HKDF-SHA256 over the X25519 and ML-KEM secrets, bound to who sends,
/// who receives, the prekey and the sender's fresh key.
fn psk(secrets: [&[u8; 32]; 3], keys: [&[u8; 32]; 4]) -> [u8; 32] {
    let ikm: Vec<u8> = secrets.iter().flat_map(|s| s.iter().copied()).collect();
    let mut info = b"cloak-send prekey psk".to_vec();
    for k in keys {
        info.extend_from_slice(k);
    }
    let mut out = [0u8; 32];
    Hkdf::<Sha256>::new(Some(AAD), &ikm)
        .expand(&info, &mut out)
        .expect("32 bytes is a valid length");
    out
}

/// Forgets the one-time prekey `id` that `from` used, now that its item
/// is gone (or read, on linked devices): what was sent with it can't be
/// read any more. The box is topped up at the next check.
pub(crate) fn used(dir: &Path, from: &PublicKey, id: &str) -> Result<(), String> {
    update(dir, |s| {
        if let Some(m) = s.mine.get_mut(&hex(from)) {
            m.keys.retain(|k| k.id != id);
            m.used = true;
        }
    })
}

#[cfg(test)]
pub(crate) fn one_time_kept(dir: &Path, from: &PublicKey) -> (usize, usize) {
    update(dir, |s| {
        s.mine.get(&hex(from)).map_or((0, 0), |m| {
            let ones = m.keys.iter().filter(|k| k.one).count();
            (ones, m.keys.len() - ones)
        })
    })
    .unwrap()
}
