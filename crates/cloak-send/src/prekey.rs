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
//! - A sender takes a few one-time prekeys out of the box (deleting them
//!   there), keeps them, and uses each for one item. When there are none,
//!   it uses the weekly one; when there isn't one either (the recipient
//!   hasn't been online for a week, or is on several devices), it falls
//!   back to the long-term key alone, as before: no forward secrecy.
//! - An item to a prekey carries the prekey's ID, a fresh X25519 key `E`
//!   and an ML-KEM ciphertext, then a Noise `Kpsk0` message (sender's key
//!   to the recipient's long-term key). Its PSK is HKDF-SHA256 over
//!   DH(E, prekey), DH(sender, prekey) and the ML-KEM secret: so reading it
//!   takes the prekey's secrets as well as the long-term key; posing as the
//!   sender takes the sender's key or the prekey's secret, not just the
//!   recipient's (no key-compromise impersonation); and breaking X25519
//!   alone isn't enough.
//! - The recipient deletes a one-time prekey's secrets once the item that
//!   used it is gone from the relay, and weekly ones' (and unused ones')
//!   once whatever was made with them would have expired from the relay.
//!   After that, nobody can read those items, not even with the long-term
//!   key.
//!
//! The secrets are in `prekeys.json` in the contacts folder (encrypted,
//! like the other files there), with the one-time prekeys taken from
//! contacts and not used yet.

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

/// One-time prekeys kept in a contact's box, topped up to this many.
pub(crate) const ONE_TIME: usize = 10;
/// One-time prekeys' secrets kept per contact at most, used or not: past
/// that, no new ones (senders use the weekly one).
const ONE_TIME_MAX: usize = 100;
/// How many one-time prekeys a sender takes at once (it keeps the rest
/// for its next items).
const TAKE: usize = 3;
/// How long after it's made a sender may use a one-time prekey.
const ONE_TIME_LIFE: u64 = 14 * EPOCH;
/// How long after it's made a sender may use a weekly prekey.
const WEEKLY_LIFE: u64 = 8 * EPOCH;
/// The names of prekey boxes change every week.
const WEEK: u64 = 7 * EPOCH;
/// How often to check one's boxes, unless a prekey was used meanwhile.
const REFRESH: u64 = 12 * 3600;
/// What an item to a prekey starts with, after its first byte: the
/// prekey's ID, the sender's fresh X25519 key and the ML-KEM ciphertext.
pub(crate) const PREFIX: usize = 16 + 32 + pq::CIPHERTEXT;
const AAD: &[u8] = b"cloak-send prekey v1";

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

    fn public(&self) -> Option<Prekey> {
        Some(Prekey {
            id: self.id.clone(),
            one: self.one,
            x: XPublic::from(&StaticSecret::from(self.x)).to_bytes(),
            kem: hex(&pq::public_of(&self.seed()?)),
            until: self.until,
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
    /// Mine, by contact (their key, in hex).
    #[serde(default)]
    mine: BTreeMap<String, Mine>,
    /// One-time prekeys taken from contacts' boxes, not used yet.
    #[serde(default)]
    theirs: BTreeMap<String, Vec<Prekey>>,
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
    let t = now();
    for m in store.mine.values_mut() {
        m.keys.retain(|k| !k.expired(t));
    }
    for list in store.theirs.values_mut() {
        list.retain(|p| p.until > t);
    }
    store.theirs.retain(|_, list| !list.is_empty());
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
    serde_json::from_slice(&plain).ok()
}

/// Keeps the prekeys `me` leaves for `them` topped up, in the box in
/// `dir`'s keeping: a new weekly one when the last is a week old (or gone
/// from the box), and one-time ones up to [`ONE_TIME`]. Checks at most
/// every [`REFRESH`], unless one was used or the week changed. A linked
/// identity has none (its devices don't share prekeys): it takes down what
/// this device left, and senders fall back to the long-term key.
pub(crate) async fn refresh(
    link: &Link,
    me: &Identity,
    them: &Contact,
    dir: &Path,
) -> Result<(), String> {
    let t = now();
    let week = t / WEEK;
    let who = hex(&them.key);
    let (keys, checked, used) = update(dir, |s| {
        let m = s.mine.entry(who.clone()).or_default();
        (m.keys.clone(), m.checked, m.used)
    })?;
    if me.linked() {
        if checked == 0 {
            return Ok(());
        }
        let mine: HashSet<&str> = keys.iter().map(|k| k.item.as_str()).collect();
        for w in [week, week - 1] {
            let mut b =
                RawBox::open(link, &box_id(me, &them.key, me.public(), &them.key, w)).await?;
            for item in b.list().await? {
                if mine.contains(item.as_str()) {
                    b.delete(&item).await?;
                }
            }
            b.close().await;
        }
        return update(dir, |s| s.mine.entry(who).or_default().checked = 0);
    }
    if !used && checked / WEEK == week && t < checked + REFRESH {
        return Ok(());
    }
    let mut b = RawBox::open(link, &box_id(me, &them.key, me.public(), &them.key, week)).await?;
    let listed: HashSet<String> = b.list().await?.into_iter().collect();
    let there = |k: &&Secret| listed.contains(&k.item);
    let mut new = Vec::new();
    if !keys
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
    // secret here.
    update(dir, |s| {
        s.mine
            .entry(who.clone())
            .or_default()
            .keys
            .extend(new.iter().cloned())
    })?;
    let key = box_key(me, &them.key, me.public(), &them.key);
    for k in &new {
        let item = unhex(&k.item)
            .and_then(|i| i.try_into().ok())
            .expect("16 bytes");
        let public = k.public().expect("a valid seed");
        b.put_as(item, &[seal(&key, &public)]).await?;
    }
    b.close().await;
    update(dir, |s| {
        let m = s.mine.entry(who).or_default();
        m.checked = t;
        m.used = false;
    })
}

/// A prekey of `to`'s for the next item: one taken before (kept in
/// `me`'s folder), else a few one-time ones taken from their box (this
/// week's, then last week's), else their weekly one. None: they have
/// none, so the item can only be to their long-term key.
pub(crate) async fn take(
    link: &Link,
    me: &Identity,
    to: &Contact,
) -> Result<Option<Prekey>, String> {
    let t = now();
    let who = hex(&to.key);
    if let Some(dir) = me.dir() {
        let kept = update(dir, |s| s.theirs.get_mut(&who).and_then(|l| l.pop()))?;
        if kept.is_some() {
            return Ok(kept);
        }
    }
    // Without a folder to keep them in, one at a time.
    let want = if me.dir().is_some() { TAKE } else { 1 };
    let key = box_key(me, &to.key, &to.key, me.public());
    let mut ones = Vec::new();
    let mut weekly: Option<Prekey> = None;
    let week = t / WEEK;
    for w in [week, week - 1] {
        let mut b = RawBox::open(link, &box_id(me, &to.key, &to.key, me.public(), w)).await?;
        for item in b.list().await? {
            if ones.len() >= want {
                break;
            }
            let chunks = b.get(&item).await?;
            // Anything else in the box isn't from them: left alone.
            let Some(p) = chunks.first().and_then(|c| unseal(&key, c)) else {
                continue;
            };
            if p.until <= t {
                continue;
            }
            if p.one {
                b.delete(&item).await?;
                ones.push(p);
            } else if weekly.as_ref().is_none_or(|w| p.until > w.until) {
                weekly = Some(p);
            }
        }
        b.close().await;
        if !ones.is_empty() {
            break;
        }
    }
    let first = ones.pop();
    if let (Some(dir), false) = (me.dir(), ones.is_empty()) {
        update(dir, |s| s.theirs.entry(who).or_default().extend(ones))?;
    }
    Ok(first.or(weekly))
}

/// What a sender needs for an item to `prekey`: what goes before the
/// Noise message ([`PREFIX`] bytes), and the Noise PSK. None if the
/// prekey is damaged.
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

/// What a recipient makes of an item's prefix.
pub(crate) enum Found {
    /// The PSK, and the prekey's ID if it was a one-time one (delete it
    /// once the item is gone).
    Key([u8; 32], Option<String>),
    /// Not one of the prekeys kept here (expired, or another device's).
    Unknown,
}

/// The PSK for an item from `from` with this prefix, by the prekeys kept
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
/// is gone: what was sent with it can't be read any more. The box is
/// topped up at the next check.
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
