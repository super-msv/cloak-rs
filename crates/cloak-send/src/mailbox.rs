//! Offline delivery: leave files and messages for a contact in a mailbox
//! on the relay, for them to collect when they're next online.
//!
//! - Each direction between two contacts has its own mailbox, named from
//!   their X25519 shared secret (by HKDF, see [`crate::contacts`]): only
//!   the two of them can find it, and the name says nothing about who they
//!   are. The name changes every UTC day ([`EPOCH`]): senders leave items
//!   in today's, and readers check every day's the relay may still keep.
//! - Each item is encrypted with a random content key, and carries that
//!   key in one or more **slots**: one-way Noise handshake messages from
//!   the sender's key to the recipient's (which authenticate the sender,
//!   and only the recipient can read). A slot for each of the recipient's
//!   devices that left prekeys for the sender is `Kpsk0`, with a PSK from
//!   one of them, an X25519 key of the sender's own and ML-KEM-768:
//!   forward secret and post-quantum. A slot to the long-term key alone,
//!   `K`, is neither: it's there when the recipient has no prekeys, or one
//!   of their devices hasn't (see [`crate::prekey`]). A sender that knows
//!   a device has prekeys keeps using its last weekly one until it
//!   expires, whatever the relay does, and says so when it can't
//!   ([`Delivery`]).
//! - **Who sent it.** A prekey slot can only be made with the sender's key
//!   or the prekey's secret: not with the recipient's long-term key alone.
//!   A long-term slot can (Noise `K` authenticates by DH(sender,
//!   recipient), which the recipient's key computes too). So an item read
//!   through a long-term slot is marked as from an unverified sender
//!   ([`Collected::sender_verified`]), and refused outright once the
//!   reading device has had prekeys out for the sender for longer than
//!   the relay keeps items (a genuine sender would have used them): a
//!   stolen identity key alone can't pose as a contact to a device that's
//!   in regular use. Group changes aren't taken from unverified senders.
//! - **Deniable.** Nothing in an item is signed: the recipient can tell it
//!   came from the sender, but can't prove it to anyone else (they could
//!   have made it themselves). Group items, in contrast, carry Ed25519
//!   signatures (see [`crate::group`]).
//! - After the slots, a [`Header`], then the content in encrypted chunks
//!   and a SHA-256 checksum of it, as in a live transfer.
//! - Best effort: a full mailbox, or a relay out of room, drops the oldest
//!   items first (see [`relay`]).
//! - The relay keeps items for [`relay::KEEP`]; the recipient deletes each
//!   one once it's saved, and remembers the ones it has seen, so a relay
//!   can't hand the same item over twice.
//! - Each sending device numbers the items it leaves for each recipient
//!   (in the encrypted header), so the recipient can tell when the relay
//!   dropped or held some back ([`missing`]).
//!
//! An item's first chunk: a version byte, then the slots, encrypted
//! (XChaCha20-Poly1305, a random nonce in front) with a key from the
//! pair's shared secret, so the relay sees neither how many devices the
//! recipient has, nor which kinds of slot there are, nor prekey IDs. There
//! are always nine (`SLOTS_MAX`), each the same size: a byte saying which kind
//! (`EMPTY`, `LONG_TERM` or `PREKEY`), its length, and for a prekey
//! its ID, the sender's fresh X25519 key and the ML-KEM ciphertext (all in
//! the Noise prologue), then the Noise message, padded. Then the header,
//! encrypted with the content key (XChaCha20-Poly1305, nonce 0). Each
//! later chunk is encrypted the same way, numbered from 1.

use std::collections::HashMap;
use std::path::Path;

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use futures_util::{SinkExt, StreamExt};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio_tungstenite::tungstenite::Message;

use crate::Link;
pub use crate::contacts::EPOCH;
use crate::contacts::{Contact, Identity, PublicKey, derive, epoch, pair_kdf};
use crate::net::{self, Ws};
use crate::relay;
use crate::session::{FRAME_MAX, Kind};
use crate::transfer::{self, Offer, Progress, Sink, Source, Target, What};

const ONE_WAY: &str = "Noise_K_25519_ChaChaPoly_SHA256";
const ONE_WAY_PSK: &str = "Noise_Kpsk0_25519_ChaChaPoly_SHA256";
const PROLOGUE: &[u8] = b"cloak-send mailbox v4";
/// The item format: 5 pads every frame inside (the type, the content,
/// zeros, and how many zeros in 2 bytes), and cuts the content and its
/// padding into frames at fixed places, so the relay sees chunk sizes that
/// follow from the padded size alone. Items in format 4 (0.7) are still
/// read.
const VERSION: u8 = 5;
/// What the content key encrypts is bound to (with the format, so an item
/// can't be passed off as the other format).
const ITEM_AAD: &[u8] = b"cloak-send item v5";
const ITEM_AAD_V4: &[u8] = b"cloak-send item v4";
/// What the slots are encrypted with is bound to.
const SLOTS_AAD: &[u8] = b"cloak-send slots v4";
/// No slot: filler.
const EMPTY: u8 = 0;
/// A slot to the recipient's long-term key alone: no forward secrecy.
const LONG_TERM: u8 = 1;
/// A slot to one of the recipient's prekeys (and their long-term key).
const PREKEY: u8 = 2;
/// Slots in every item, used or not, so the relay can't count the
/// recipient's devices.
const SLOTS_MAX: usize = crate::prekey::DEVICES_MAX + 1;
/// A slot's body, the same size whatever its kind: a prekey slot's prefix
/// and a one-way Noise message (an ephemeral key, and the 32-byte content
/// key with its tag).
const SLOT_BODY: usize = crate::prekey::PREFIX + 32 + 32 + 16;
/// A slot: its kind, its body's length and the body (padded).
const SLOT: usize = 1 + 2 + SLOT_BODY;
/// Room for the header, Noise's overhead and the checksum in an item.
const OVERHEAD: u64 = 64 * 1024;
/// Largest content an item can carry.
pub const CONTENT_MAX: u64 = relay::ITEM_MAX - OVERHEAD - (relay::ITEM_MAX / FRAME_MAX as u64) * 19;

/// Whether `id` can name an item: letters and digits, up to 64.
pub fn valid_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= 64 && id.bytes().all(|b| b.is_ascii_alphanumeric())
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub(crate) fn now() -> u64 {
    crate::sim::now()
}

/// How far off a clock may be, or how long an upload may take, around the
/// change of day: readers check the next day's mailbox this early, and keep
/// checking the last day's this long after it ends.
pub(crate) const SLACK: u64 = 2 * 3600;

/// The mailbox for items from `from` to `to` on epoch `day`; `me` is one
/// of the two.
pub(crate) fn mailbox_id(
    me: &Identity,
    other: &PublicKey,
    from: &PublicKey,
    to: &PublicKey,
    day: u64,
) -> String {
    hex(&derive(
        &pair_kdf(me, other),
        b"cloak-send mailbox",
        &[from, to, &day.to_be_bytes()],
    ))
}

/// The epochs whose mailboxes may hold something at `now`: back as far as
/// the relay keeps items, and the next one if a sender's clock is ahead.
pub(crate) fn days(now: u64) -> std::ops::RangeInclusive<u64> {
    epoch(now.saturating_sub(relay::KEEP.as_secs() + SLACK))..=epoch(now + SLACK)
}

/// Whether nothing new can arrive in epoch `day`'s mailboxes any more.
pub(crate) fn closed(day: u64, now: u64) -> bool {
    (day + 1) * EPOCH + SLACK < now
}

/// When a watcher on epoch `day`'s mailbox stops watching it: at a random
/// time in the first hours of the next day, its own for each watcher, so
/// the relay doesn't see all of someone's watches change at once.
fn rollover(day: u64) -> u64 {
    (day + 1) * EPOCH + crate::sim::random_range(0..SLACK)
}

/// A short random pause between checking one mailbox and the next, so the
/// relay doesn't see all of one person's mailboxes opened in one burst.
pub async fn gap() {
    let ms = crate::sim::random_range(200..1500);
    tokio::time::sleep(std::time::Duration::from_millis(ms)).await;
}

/// Puts `list` in a random order (which mailboxes to check first).
pub fn shuffle<T>(list: &mut [T]) {
    use rand::seq::SliceRandom;
    list.shuffle(&mut crate::sim::rng());
}

/// What a mailbox item says about itself (encrypted, like the rest).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Header {
    /// Random: recognizes an item handed over twice.
    pub id: String,
    /// When it was sent (Unix seconds, by the sender's clock).
    pub at: u64,
    /// What it is: a file, a message, a reaction…
    #[serde(flatten)]
    pub offer: Offer,
    /// The sending device's number for it, counting up from 1 for each
    /// recipient (or group), so the recipient sees gaps. 0: not numbered.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub seq: u64,
    /// Which of the sender's devices numbered it (random, one per device).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub stream: String,
    /// The sender's disappearing-messages timer for the conversation when
    /// it was sent, in seconds (0: off): it disappears that long after
    /// [`at`](Header::at) (see [`crate::timer`], [`Header::expires_at`]).
    #[serde(default, skip_serializing_if = "is_zero")]
    pub timer: u64,
    /// Rounds the header's size up (see [`crate::pad`]).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub pad: String,
}

fn is_zero(n: &u64) -> bool {
    *n == 0
}

/// This device's numbering of what it leaves, kept in `sent.json`.
#[derive(Default, Serialize, Deserialize)]
struct Sent {
    /// Random, made once per device (linked devices each have their own).
    stream: String,
    /// The next number, by recipient: `c:KEY` or `g:GROUP`.
    next: HashMap<String, u64>,
}

/// One writer of `sent.json` at a time, in this process.
static SENT: std::sync::Mutex<()> = std::sync::Mutex::new(());

impl Sent {
    fn path(dir: &Path) -> std::path::PathBuf {
        dir.join("sent.json")
    }

    fn load(dir: &Path) -> Sent {
        crate::contacts::read_secret(&Sent::path(dir))
            .ok()
            .and_then(|t| serde_json::from_str(&t).ok())
            .unwrap_or_default()
    }

    fn save(&self, dir: &Path) -> Result<(), String> {
        let path = Sent::path(dir);
        crate::contacts::write_secret(&path, &serde_json::to_string(self).expect("json"))
            .map_err(|e| format!("{}: {e}", path.display()))
    }
}

/// The stream and number for the next item this device leaves for
/// `scope`, counted in `dir` (None: not numbered).
pub(crate) fn next_number(dir: Option<&Path>, scope: &str) -> Option<(String, u64)> {
    let dir = dir?;
    let _lock = SENT.lock().unwrap_or_else(|e| e.into_inner());
    let mut sent = Sent::load(dir);
    if sent.stream.is_empty() {
        sent.stream = hex(&crate::sim::random::<[u8; 8]>());
        if let Err(e) = sent.save(dir) {
            tracing::warn!("numbering items: {e}");
            return None;
        }
    }
    let n = sent.next.get(scope).copied().unwrap_or(1).max(1);
    Some((sent.stream, n))
}

/// Records that number `n` went out to `scope` (once it did: a failed
/// item's number is used again, so it isn't taken for a lost one).
pub(crate) fn numbered(dir: Option<&Path>, scope: &str, n: u64) {
    let Some(dir) = dir else { return };
    let _lock = SENT.lock().unwrap_or_else(|e| e.into_inner());
    let mut sent = Sent::load(dir);
    let next = sent.next.entry(scope.to_string()).or_insert(1);
    *next = (*next).max(n + 1);
    if let Err(e) = sent.save(dir) {
        tracing::warn!("numbering items: {e}");
    }
}

/// Moves this device's numbering for `old` to `new` (a contact's key
/// changed, see [`crate::rotate`]): it goes on from where it was.
pub(crate) fn rename_scope(dir: &Path, old: &str, new: &str) {
    let _lock = SENT.lock().unwrap_or_else(|e| e.into_inner());
    let mut sent = Sent::load(dir);
    if let Some(n) = sent.next.remove(old) {
        let e = sent.next.entry(new.to_string()).or_insert(1);
        *e = (*e).max(n);
        if let Err(e) = sent.save(dir) {
            tracing::warn!("numbering items: {e}");
        }
    }
}

/// The numbering scope of items between contacts, by the other's key.
pub(crate) fn contact_scope(key: &PublicKey) -> String {
    format!("c:{}", hex(key))
}

impl Header {
    /// The header as JSON, padded to a multiple of 256 bytes.
    pub(crate) fn to_padded_json(&self) -> Vec<u8> {
        let mut h = self.clone();
        h.pad.clear();
        let plain = serde_json::to_vec(&h).expect("json").len();
        h.pad = crate::pad::header_pad(plain, |p| {
            let mut t = h.clone();
            t.pad = p.to_string();
            serde_json::to_vec(&t).expect("json").len()
        });
        serde_json::to_vec(&h).expect("json")
    }
}

/// What to leave.
pub enum Content<'a> {
    /// A file, folder or stream.
    Source(&'a Source),
    /// A text message.
    Message(&'a str),
    /// A group's state and the sender's key for it (see [`crate::group`]).
    Group(&'a [u8]),
    /// A reaction (see [`crate::reaction`]).
    Reaction(&'a crate::reaction::Reaction),
    /// Your messages, deleted for everyone (see [`crate::unsend`]).
    Unsend(&'a crate::unsend::Unsend),
    /// A message in reply to another one (its ID), for a thread.
    Reply(&'a str, &'a str),
    /// A change of the disappearing-messages timer (see [`set_timer`]).
    Timer(&'a crate::timer::Setting),
    /// A change of the sender's identity key (see [`crate::rotate`]).
    Rotate(&'a [u8]),
}

/// A connection to a mailbox.
struct Mailbox {
    ws: Ws,
}

#[derive(Deserialize)]
struct Reply {
    error: Option<String>,
    #[serde(default)]
    items: Vec<Listed>,
}

#[derive(Deserialize)]
struct Listed {
    id: String,
}

fn ws_error(e: impl std::fmt::Display) -> String {
    format!("the relay connection failed: {e}")
}

/// How long the relay may stay silent while a command waits on it: past
/// this the connection is taken for dead (a tunnel that moved, a relay
/// gone without closing it), not waited on for good.
const QUIET: std::time::Duration = std::time::Duration::from_secs(60);

fn silent() -> String {
    "the relay stopped answering".into()
}

impl Mailbox {
    async fn open(link: &Link, id: &str) -> Result<Mailbox, String> {
        let ws = net::connect_mailbox(&link.relay, &link.route, id)
            .await
            .map_err(|e| e.to_string())?;
        Ok(Mailbox { ws })
    }

    async fn command(&mut self, op: &str, item: &str) -> Result<(), String> {
        let text = serde_json::json!({ "op": op, "id": item }).to_string();
        tokio::time::timeout(QUIET, self.ws.send(Message::text(text)))
            .await
            .map_err(|_| silent())?
            .map_err(ws_error)
    }

    /// The next reply.
    async fn reply(&mut self) -> Result<Reply, String> {
        loop {
            let next = tokio::time::timeout(QUIET, self.ws.next());
            match next.await.map_err(|_| silent())? {
                Some(Ok(Message::Text(text))) => {
                    let reply: Reply = serde_json::from_str(&text)
                        .map_err(|_| "a bad reply from the relay".to_string())?;
                    return match reply.error {
                        Some(e) => Err(format!("the relay says: {e}")),
                        None => Ok(reply),
                    };
                }
                Some(Ok(Message::Binary(_))) => return Err("unexpected data from the relay".into()),
                Some(Ok(Message::Close(_))) | None => {
                    return Err("the relay closed the connection".into());
                }
                Some(Ok(_)) => {}
                Some(Err(e)) => return Err(ws_error(e)),
            }
        }
    }

    async fn call(&mut self, op: &str, item: &str) -> Result<Reply, String> {
        self.command(op, item).await?;
        self.reply().await
    }

    async fn chunk(&mut self, item: &[u8; 16], data: &[u8]) -> Result<(), String> {
        let mut frame = Vec::with_capacity(16 + data.len());
        frame.extend_from_slice(item);
        frame.extend_from_slice(data);
        tokio::time::timeout(QUIET, self.ws.send(Message::binary(frame)))
            .await
            .map_err(|_| silent())?
            .map_err(ws_error)
    }

    /// The next chunk of an item being fetched, or None at its end.
    async fn next_chunk(&mut self) -> Result<Option<Vec<u8>>, String> {
        loop {
            let next = tokio::time::timeout(QUIET, self.ws.next());
            match next.await.map_err(|_| silent())? {
                Some(Ok(Message::Binary(data))) => return Ok(Some(data.to_vec())),
                Some(Ok(Message::Text(text))) => {
                    return match serde_json::from_str::<Reply>(&text) {
                        Ok(Reply { error: Some(e), .. }) => Err(format!("the relay says: {e}")),
                        _ => Ok(None),
                    };
                }
                Some(Ok(Message::Close(_))) | None => {
                    return Err("the relay closed the connection".into());
                }
                Some(Ok(_)) => {}
                Some(Err(e)) => return Err(ws_error(e)),
            }
        }
    }

    async fn close(mut self) {
        let _ = self.ws.close(None).await;
    }
}

fn noise_error(e: snow::Error) -> String {
    format!("encryption: {e}")
}

/// The content key's cipher, numbering what it seals (the header 0, the
/// chunks after it from 1).
pub(crate) struct Frames {
    cipher: XChaCha20Poly1305,
    n: u64,
    /// Format 5: padding inside each frame.
    padded: bool,
}

impl Frames {
    fn new(key: &[u8; 32]) -> Frames {
        Frames::of(key, VERSION)
    }

    /// For an item in format `version` (4 or 5).
    fn of(key: &[u8; 32], version: u8) -> Frames {
        Frames {
            cipher: XChaCha20Poly1305::new(key.into()),
            n: 0,
            padded: version >= 5,
        }
    }

    fn aad(&self) -> &'static [u8] {
        if self.padded { ITEM_AAD } else { ITEM_AAD_V4 }
    }

    /// Seals `plain` with `extra` zeros of padding inside (format 5).
    fn seal_padded(&mut self, plain: &[u8], extra: usize) -> Vec<u8> {
        let mut p = Vec::with_capacity(plain.len() + extra + 2);
        p.extend_from_slice(plain);
        p.resize(plain.len() + extra, 0);
        p.extend_from_slice(&(extra as u16).to_be_bytes());
        self.seal_raw(&p)
    }

    fn nonce(&mut self) -> XNonce {
        let mut nonce = [0u8; 24];
        nonce[16..].copy_from_slice(&self.n.to_be_bytes());
        self.n += 1;
        nonce.into()
    }

    fn seal(&mut self, plain: &[u8]) -> Vec<u8> {
        if self.padded {
            return self.seal_padded(plain, 0);
        }
        self.seal_raw(plain)
    }

    fn seal_raw(&mut self, plain: &[u8]) -> Vec<u8> {
        let nonce = self.nonce();
        let aad = self.aad();
        self.cipher
            .encrypt(&nonce, Payload { msg: plain, aad })
            .expect("encrypts")
    }

    /// The frame's content (its padding taken off, in format 5).
    fn open(&mut self, sealed: &[u8]) -> Option<Vec<u8>> {
        let nonce = self.nonce();
        let aad = self.aad();
        let mut plain = self
            .cipher
            .decrypt(&nonce, Payload { msg: sealed, aad })
            .ok()?;
        if self.padded {
            let n = plain.len().checked_sub(2)?;
            let pad = u16::from_be_bytes([plain[n], plain[n + 1]]) as usize;
            plain.truncate(n.checked_sub(pad)?);
        }
        Some(plain)
    }
}

/// A slot: the content key for `to`, by a one-way Noise message from `me`
/// (to a prekey when there's a `psk`, whose `prefix` goes in front).
fn slot(
    me: &Identity,
    to: &PublicKey,
    mode: u8,
    prefix: &[u8],
    psk: Option<&[u8; 32]>,
    content_key: &[u8; 32],
) -> Result<Vec<u8>, String> {
    let builder = match psk {
        Some(psk) => snow::Builder::new(ONE_WAY_PSK.parse().expect("valid Noise name"))
            .psk(0, psk)
            .map_err(noise_error)?,
        None => snow::Builder::new(ONE_WAY.parse().expect("valid Noise name")),
    };
    let prologue = [PROLOGUE, &[mode], prefix].concat();
    let mut noise = builder
        .local_private_key(me.secret())
        .and_then(|b| b.remote_public_key(to))
        .and_then(|b| b.prologue(&prologue))
        .and_then(|b| b.build_initiator())
        .map_err(noise_error)?;
    let mut out = vec![0u8; 1024];
    let n = noise
        .write_message(content_key, &mut out)
        .map_err(noise_error)?;
    let body = [prefix, &out[..n]].concat();
    assert!(body.len() <= SLOT_BODY, "a slot fits");
    let len = u16::try_from(body.len()).expect("a slot is small");
    let mut slot = [&[mode][..], &len.to_be_bytes(), &body].concat();
    slot.resize(SLOT, 0);
    Ok(slot)
}

/// The key an item's slots are encrypted with, for items from `from` to
/// `to` (`me` is one of the two).
fn slots_key(me: &Identity, other: &PublicKey, from: &PublicKey, to: &PublicKey) -> [u8; 32] {
    derive(&pair_kdf(me, other), b"cloak-send item slots", &[from, to])
}

/// The slots, as they go in an item: [`SLOTS_MAX`] of them (empty ones
/// added), encrypted with `key`.
fn seal_slots(key: &[u8; 32], mut slots: Vec<Vec<u8>>) -> Vec<u8> {
    slots.resize(SLOTS_MAX, vec![EMPTY; SLOT]);
    let nonce: [u8; 24] = crate::sim::random();
    let sealed = XChaCha20Poly1305::new(key.into())
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: &slots.concat(),
                aad: SLOTS_AAD,
            },
        )
        .expect("encrypts");
    [&nonce[..], &sealed].concat()
}

/// How long the slots are in an item.
const SEALED_SLOTS: usize = 24 + SLOTS_MAX * SLOT + 16;

/// How an item was left.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Delivery {
    /// Only their prekeys can open it: forward secret and post-quantum.
    pub forward_secret: bool,
    /// Why not, if not.
    pub why: Option<crate::prekey::Why>,
}

impl Delivery {
    /// A warning to show about it, if there's reason to (prekeys were
    /// expected, and none could be used): about `name`.
    pub fn warning(&self, name: &str) -> Option<String> {
        let why = self.why.filter(|w| w.warn())?;
        Some(format!(
            "not forward secret: {} (it can be read with their long-term key alone)",
            why.describe(name)
        ))
    }
}

/// Leaves `content` in `to`'s mailbox. Fails if it's larger than
/// [`CONTENT_MAX`] (that needs a live transfer). A reason to warn (see
/// [`Delivery::warning`]) is logged; [`leave_checked`] returns it.
pub async fn leave(
    link: &Link,
    me: &Identity,
    to: &Contact,
    content: Content<'_>,
    progress: Progress<'_>,
) -> Result<(), String> {
    leave_as(link, me, to, content, None, progress).await
}

/// Like [`leave`], with the item's ID chosen by the caller (letters and
/// digits, up to 64), so it can be referred to later (by a reaction).
pub async fn leave_as(
    link: &Link,
    me: &Identity,
    to: &Contact,
    content: Content<'_>,
    id: Option<&str>,
    progress: Progress<'_>,
) -> Result<(), String> {
    let d = leave_checked(link, me, to, content, id, false, progress).await?;
    if let Some(w) = d.warning(&to.name) {
        tracing::warn!("{w}");
    }
    Ok(())
}

/// Like [`leave_as`], saying how it went. With `require_fs`, refuses (and
/// leaves nothing) if it wouldn't be forward secret.
pub async fn leave_checked(
    link: &Link,
    me: &Identity,
    to: &Contact,
    content: Content<'_>,
    id: Option<&str>,
    require_fs: bool,
    progress: Progress<'_>,
) -> Result<Delivery, String> {
    put(link, me, to, content, id, now(), require_fs, progress).await
}

/// Leaves an item as if at time `at` (in that day's mailbox).
#[allow(clippy::too_many_arguments)]
async fn put(
    link: &Link,
    me: &Identity,
    to: &Contact,
    content: Content<'_>,
    id: Option<&str>,
    at: u64,
    require_fs: bool,
    progress: Progress<'_>,
) -> Result<Delivery, String> {
    let too_big = || {
        format!(
            "too big to leave in a mailbox (at most {} MB): send it while they're online",
            CONTENT_MAX / 1_000_000
        )
    };
    let (offer, mut reader): (Offer, std::pin::Pin<Box<dyn tokio::io::AsyncRead + Send>>) =
        match content {
            Content::Source(source) => (
                source.offer().map_err(|e| e.to_string())?,
                source.reader().await.map_err(|e| e.to_string())?,
            ),
            Content::Message(text) | Content::Reply(text, _) => (
                Offer {
                    what: What::Message,
                    name: String::new(),
                    size: Some(text.len() as u64),
                    resume: false,
                    reply_to: match content {
                        Content::Reply(_, to) if valid_id(to) => Some(to.to_string()),
                        Content::Reply(..) => return Err("not a message ID".into()),
                        _ => None,
                    },
                },
                Box::pin(std::io::Cursor::new(text.as_bytes().to_vec())),
            ),
            Content::Group(data) => (
                Offer {
                    what: What::Group,
                    name: String::new(),
                    size: Some(data.len() as u64),
                    resume: false,
                    reply_to: None,
                },
                Box::pin(std::io::Cursor::new(data.to_vec())),
            ),
            Content::Reaction(r) => {
                let data = r.to_bytes();
                (
                    Offer {
                        what: What::Reaction,
                        name: String::new(),
                        size: Some(data.len() as u64),
                        resume: false,
                        reply_to: None,
                    },
                    Box::pin(std::io::Cursor::new(data)),
                )
            }
            Content::Unsend(u) => {
                let data = u.to_bytes();
                (
                    Offer {
                        what: What::Delete,
                        name: String::new(),
                        size: Some(data.len() as u64),
                        resume: false,
                        reply_to: None,
                    },
                    Box::pin(std::io::Cursor::new(data)),
                )
            }
            Content::Rotate(data) => (
                Offer {
                    what: What::Rotate,
                    name: String::new(),
                    size: Some(data.len() as u64),
                    resume: false,
                    reply_to: None,
                },
                Box::pin(std::io::Cursor::new(data.to_vec())),
            ),
            Content::Timer(s) => {
                let data = s.to_bytes();
                (
                    Offer {
                        what: What::Timer,
                        name: String::new(),
                        size: Some(data.len() as u64),
                        resume: false,
                        reply_to: None,
                    },
                    Box::pin(std::io::Cursor::new(data)),
                )
            }
        };
    if offer.size.is_some_and(|s| s > CONTENT_MAX) {
        return Err(too_big());
    }
    let id = match id {
        Some(id) if valid_id(id) => id.to_string(),
        Some(_) => return Err("an item ID is letters and digits, up to 64".into()),
        None => hex(&crate::sim::random::<[u8; 16]>()),
    };
    let scope = contact_scope(&to.key);
    let (stream, seq) = next_number(me.dir(), &scope).unwrap_or_default();
    let timer = match (&content, me.dir()) {
        (Content::Timer(s), _) => s.secs,
        (_, Some(dir)) => crate::timer::get(dir, &scope),
        (_, None) => 0,
    };
    let header = Header {
        id,
        at,
        offer,
        seq,
        stream,
        timer,
        pad: String::new(),
    };
    let total = header.offer.size;
    let header_json = header.to_padded_json();
    if header_json.len() > 4352 {
        return Err("the name is too long".into());
    }
    // A slot for each of their devices' prekeys, and one for their
    // long-term key if a device has none.
    let targets = crate::prekey::take(link, me, to).await?;
    let content_key: [u8; 32] = crate::sim::random();
    let mut slots = Vec::new();
    let mut why = targets.why;
    for p in &targets.prekeys {
        match crate::prekey::to_prekey(me, &to.key, p) {
            Some((prefix, psk)) => slots.push(slot(
                me,
                &to.key,
                PREKEY,
                &prefix,
                Some(&psk),
                &content_key,
            )?),
            None => {
                why.get_or_insert(crate::prekey::Why::NewDevice);
            }
        }
    }
    if slots.is_empty() {
        why.get_or_insert(crate::prekey::Why::NoPrekeys);
    }
    let delivery = Delivery {
        forward_secret: why.is_none(),
        why,
    };
    if require_fs && let Some(why) = why {
        return Err(format!(
            "not sent: it wouldn't be forward secret, because {}",
            why.describe(&to.name)
        ));
    }
    if why.is_some() {
        slots.push(slot(me, &to.key, LONG_TERM, &[], None, &content_key)?);
    }
    let mut frames = Frames::new(&content_key);
    let mut first = vec![VERSION];
    first.extend(seal_slots(
        &slots_key(me, &to.key, me.public(), &to.key),
        slots,
    ));
    first.extend(frames.seal(&header_json));

    let item: [u8; 16] = crate::sim::random();
    let item_hex = hex(&item);
    let name = mailbox_id(me, &to.key, me.public(), &to.key, epoch(at));
    let mut mailbox = Mailbox::open(link, &name).await?;
    mailbox.call("put", &item_hex).await?;
    mailbox.chunk(&item, &first).await?;

    // The content, then zeros up to a Padmé size (so the relay can't tell
    // a reaction from a message, or one file from another of nearly the
    // same size), cut into frames of FRAME_MAX bytes: the last piece of
    // content is padded inside its frame, so no frame's size depends on
    // anything but the padded size.
    let mut plain = vec![0u8; FRAME_MAX + 1];
    let mut hash = Sha256::new();
    let mut sent = 0u64;
    let mut padding = None;
    loop {
        plain[0] = Kind::Data as u8;
        let got = transfer::read_full(&mut reader, &mut plain[1..])
            .await
            .map_err(|e| e.to_string())?;
        if got == 0 {
            break;
        }
        sent += got as u64;
        if sent > CONTENT_MAX {
            let _ = mailbox.call("delete", &item_hex).await;
            return Err(too_big());
        }
        hash.update(&plain[1..1 + got]);
        let mut extra = 0;
        if got < FRAME_MAX {
            let left = crate::pad::item_size(sent, CONTENT_MAX) - sent;
            extra = left.min((FRAME_MAX - got) as u64) as usize;
            padding = Some(left - extra as u64);
        }
        mailbox
            .chunk(&item, &frames.seal_padded(&plain[..1 + got], extra))
            .await?;
        progress(sent, total);
    }
    if total.is_some_and(|t| t != sent) {
        let _ = mailbox.call("delete", &item_hex).await;
        return Err(format!(
            "it changed while sending ({sent} of {} bytes)",
            total.unwrap()
        ));
    }
    let mut padding = padding.unwrap_or_else(|| crate::pad::item_size(sent, CONTENT_MAX) - sent);
    while padding > 0 {
        let n = padding.min(FRAME_MAX as u64) as usize;
        mailbox
            .chunk(&item, &frames.seal_padded(&[Kind::Pad as u8], n))
            .await?;
        padding -= n as u64;
    }
    let mut end = vec![Kind::End as u8];
    end.extend_from_slice(&hash.finalize());
    mailbox.chunk(&item, &frames.seal(&end)).await?;
    mailbox.call("end", &item_hex).await?;
    mailbox.close().await;
    if seq > 0 {
        numbered(me.dir(), &scope, seq);
    }
    Ok(delivery)
}

/// A group mailbox, by its ID: items of raw chunks that every member
/// reads (nobody deletes them; the relay expires them).
pub(crate) struct RawBox(Mailbox);

impl RawBox {
    pub(crate) async fn open(link: &Link, id: &str) -> Result<RawBox, String> {
        Ok(RawBox(Mailbox::open(link, id).await?))
    }

    /// Leaves an item made of `chunks`; its ID.
    pub(crate) async fn put(&mut self, chunks: &[Vec<u8>]) -> Result<String, String> {
        let item: [u8; 16] = crate::sim::random();
        self.put_as(item, chunks).await?;
        Ok(hex(&item))
    }

    /// Leaves an item made of `chunks`, with this ID.
    pub(crate) async fn put_as(
        &mut self,
        item: [u8; 16],
        chunks: &[Vec<u8>],
    ) -> Result<(), String> {
        let item_hex = hex(&item);
        self.0.call("put", &item_hex).await?;
        for c in chunks {
            self.0.chunk(&item, c).await?;
        }
        self.0.call("end", &item_hex).await?;
        Ok(())
    }

    pub(crate) async fn delete(&mut self, item: &str) -> Result<(), String> {
        self.0.call("delete", item).await.map(|_| ())
    }

    /// The complete items' IDs, oldest first.
    pub(crate) async fn list(&mut self) -> Result<Vec<String>, String> {
        Ok(self
            .0
            .call("list", "")
            .await?
            .items
            .into_iter()
            .map(|i| i.id)
            .collect())
    }

    /// An item's chunks.
    pub(crate) async fn get(&mut self, item: &str) -> Result<Vec<Vec<u8>>, String> {
        self.0.command("get", item).await?;
        let mut chunks = Vec::new();
        while let Some(c) = self.0.next_chunk().await? {
            chunks.push(c);
        }
        Ok(chunks)
    }

    pub(crate) async fn close(self) {
        self.0.close().await;
    }
}

/// Told by the relay when `from` leaves something new. Open it before
/// collecting, then wait with [`changed`](Watcher::changed): nothing that
/// arrives in between is missed. Idle, it costs the relay nothing.
/// Waits on an optional watcher (at `pace`): without one, a while (to try
/// opening one again).
pub(crate) async fn changed(
    watcher: &mut Option<Watcher>,
    limit: std::time::Duration,
    pace: Pace,
) -> bool {
    match watcher {
        Some(w) => w.changed(limit, pace).await,
        None => {
            let secs = crate::sim::random_range(20..40);
            tokio::time::sleep(std::time::Duration::from_secs(secs)).await;
            false
        }
    }
}

/// How long to wait on a watcher before checking anyway, on average.
pub const RECHECK: std::time::Duration = std::time::Duration::from_secs(600);

/// [`RECHECK`], randomly a quarter more or less, so checks don't come
/// like clockwork.
pub fn recheck() -> std::time::Duration {
    RECHECK.mul_f64(crate::sim::random_range(0.75..1.25))
}

/// The most a notification is acted on after it comes, by default: see
/// [`fetch_delay`].
pub const FETCH_DELAY: std::time::Duration = std::time::Duration::from_secs(60);

/// Set by [`set_fetch_delay`], in ms; `u64::MAX`: not set.
static FETCH_DELAY_MS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(u64::MAX);

/// Sets the most a notification waits before it's acted on (see
/// [`fetch_delay`]), over `CLOAK_SEND_FETCH_DELAY`. Zero: at once.
pub fn set_fetch_delay(max: std::time::Duration) {
    FETCH_DELAY_MS.store(
        max.as_millis().min(u64::MAX as u128 - 1) as u64,
        std::sync::atomic::Ordering::Relaxed,
    );
}

/// The most a notification waits in an open chat: see [`Pace::Chat`].
pub const CHAT_FETCH_DELAY: std::time::Duration = std::time::Duration::from_secs(3);

/// How soon a [`Watcher`] acts on the relay saying something arrived.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Pace {
    /// Collecting in the background: a random 3 seconds to a minute (see
    /// [`fetch_delay`]), so the fetch can't be matched to the watching
    /// connection by its timing.
    Background,
    /// A chat on screen, someone waiting for the reply: 0 to 3 seconds
    /// ([`CHAT_FETCH_DELAY`], or less if [`set_fetch_delay`] or
    /// `CLOAK_SEND_FETCH_DELAY` says less). The timing then says a little
    /// more, but a live conversation already shows the relay when two
    /// people are talking.
    Chat,
}

/// How long to wait between the relay saying something arrived and
/// fetching it, at `pace`. In the background: random, from a few seconds
/// up to [`FETCH_DELAY`] (or what [`set_fetch_delay`] or
/// `CLOAK_SEND_FETCH_DELAY`, in seconds, says), so the fetch can't be
/// matched to the watching connection by its timing.
pub fn fetch_delay(pace: Pace) -> std::time::Duration {
    use std::time::Duration;
    let set = FETCH_DELAY_MS.load(std::sync::atomic::Ordering::Relaxed);
    let max = if set != u64::MAX {
        Duration::from_millis(set)
    } else {
        std::env::var("CLOAK_SEND_FETCH_DELAY")
            .ok()
            .and_then(|v| v.trim().parse::<f64>().ok())
            .filter(|s| s.is_finite() && *s >= 0.0)
            .map_or(FETCH_DELAY, |s| Duration::from_secs_f64(s.min(3600.0)))
    };
    if max.is_zero() {
        return max;
    }
    match pace {
        Pace::Background => {
            let min = Duration::from_secs(3).min(max / 2);
            max.mul_f64(crate::sim::random_range(0.0..1.0)).max(min)
        }
        Pace::Chat => max
            .min(CHAT_FETCH_DELAY)
            .mul_f64(crate::sim::random_range(0.0..1.0)),
    }
}

/// Watches a contact's or group's mailbox: today's (see [`EPOCH`]). Each
/// watcher moves on to the next day's at its own random time, so the relay
/// doesn't see all of someone's watches change at midnight: the next day's
/// mailbox is watched from a random time in the last hours of the day, and
/// today's until a random time in the first hours of the next (senders'
/// clocks differ), so nothing left around midnight waits for a recheck.
pub struct Watcher {
    link: Link,
    ws: Option<Ws>,
    /// When to stop watching it (Unix seconds).
    until: u64,
    /// The next day's mailbox.
    next: Option<Next>,
    /// The mailbox ID for a day.
    ids: Option<std::sync::Arc<dyn Fn(u64) -> String + Send + Sync>>,
    /// News that came, to be told at this time (after its fetch delay):
    /// kept here so a wait that's dropped meanwhile doesn't lose it.
    news: Option<tokio::time::Instant>,
}

/// The next day's mailbox of a [`Watcher`].
struct Next {
    day: u64,
    id: String,
    /// When to start watching it, and stop.
    from: u64,
    until: u64,
    ws: Option<Ws>,
}

impl Next {
    fn new(day: u64, id: String) -> Next {
        Next {
            day,
            id,
            from: (day * EPOCH).saturating_sub(crate::sim::random_range(0..SLACK)),
            until: rollover(day),
            ws: None,
        }
    }
}

/// What a [`Watcher`] was waiting for when it woke.
enum Woke {
    News,
    Ended,
    NextEnded,
    Timer,
}

impl Watcher {
    /// Starts watching for live items from `from`, through `link`.
    pub async fn open(link: &Link, me: &Identity, from: &Contact) -> Result<Watcher, String> {
        let (me, key) = (me.clone(), from.key);
        Watcher::open_days(
            link,
            std::sync::Arc::new(move |day| mailbox_id(&me, &key, &key, me.public(), day)),
        )
        .await
    }

    /// Starts watching a group's current mailboxes (see
    /// [`crate::group::Group::mailbox_id_on`]). They change when its
    /// members do ([`crate::group::Group::epoch_number`]): open a new
    /// watcher then.
    pub async fn open_group(link: &Link, group: &crate::group::Group) -> Result<Watcher, String> {
        let group = group.clone();
        Watcher::open_days(
            link,
            std::sync::Arc::new(move |day| group.mailbox_id_on(day)),
        )
        .await
    }

    /// Watches today's mailbox of `ids` (its ID for a day), and the next
    /// day's around the change of day.
    async fn open_days(
        link: &Link,
        ids: std::sync::Arc<dyn Fn(u64) -> String + Send + Sync>,
    ) -> Result<Watcher, String> {
        let day = epoch(now());
        let mut w = Watcher::watch(link, &ids(day), rollover(day)).await?;
        w.next = Some(Next::new(day + 1, ids(day + 1)));
        w.ids = Some(ids);
        Ok(w)
    }

    async fn watch(link: &Link, id: &str, until: u64) -> Result<Watcher, String> {
        let ws = net::watch_mailbox(&link.relay, &link.route, id)
            .await
            .map_err(|e| e.to_string())?;
        Ok(Watcher {
            link: link.clone(),
            ws: Some(ws),
            until,
            next: None,
            ids: None,
            news: None,
        })
    }

    /// Whether it's still connected and on today's mailbox (else open a
    /// new one).
    pub fn is_open(&self) -> bool {
        self.ws.is_some()
            && (now() < self.until || self.next.as_ref().is_some_and(|n| n.ws.is_some()))
    }

    /// Waits until something may have arrived (then collect), at most
    /// `limit`. False if the connection ended, or the day did and there's
    /// no next day's watch: collect, then open a new one.
    ///
    /// When the relay says something arrived, it waits a random
    /// [`fetch_delay`] at `pace` before saying so.
    pub async fn changed(&mut self, limit: std::time::Duration, pace: Pace) -> bool {
        use std::time::Duration;
        let deadline = tokio::time::Instant::now() + limit;
        loop {
            if let Some(at) = self.news {
                tokio::time::sleep_until(at).await;
                self.news = None;
                return true;
            }
            let t = now();
            // Today's watch is over: the next day's takes over.
            if t >= self.until {
                match self.next.take() {
                    Some(n) if n.ws.is_some() => {
                        self.ws = n.ws;
                        self.until = n.until;
                        self.next = self
                            .ids
                            .as_ref()
                            .map(|ids| Next::new(n.day + 1, ids(n.day + 1)));
                        // A new day: worth a look.
                        return true;
                    }
                    _ => {
                        self.ws = None;
                        return false;
                    }
                }
            }
            if let Some(n) = self.next.as_mut()
                && n.ws.is_none()
                && t >= n.from
            {
                match net::watch_mailbox(&self.link.relay, &self.link.route, &n.id).await {
                    Ok(ws) => n.ws = Some(ws),
                    // Tried again a little later.
                    Err(_) => n.from = t + crate::sim::random_range(30..90),
                }
            }
            let Some(ws) = self.ws.as_mut() else {
                return false;
            };
            // Wake for the end of today's watch, or the start of the next.
            let mut wake = self.until;
            if let Some(n) = self.next.as_ref().filter(|n| n.ws.is_none()) {
                wake = wake.min(n.from);
            }
            let timer =
                tokio::time::Instant::now() + Duration::from_secs(wake.saturating_sub(t).max(1));
            let woke = {
                let next_ws = self.next.as_mut().and_then(|n| n.ws.as_mut());
                wait(ws, next_ws, deadline.min(timer)).await
            };
            match woke {
                Woke::News => {
                    self.news = Some(tokio::time::Instant::now() + fetch_delay(pace));
                }
                Woke::Ended => {
                    self.ws = None;
                    return false;
                }
                Woke::NextEnded => {
                    if let Some(n) = self.next.as_mut() {
                        n.ws = None;
                        n.from = now() + crate::sim::random_range(30..90);
                    }
                }
                Woke::Timer if tokio::time::Instant::now() >= deadline => return true,
                Woke::Timer => {}
            }
        }
    }
}

/// Waits on a watch (and the next day's, if open) until news, either one
/// ends, or `until`. Keeps them alive with pings meanwhile.
async fn wait(ws: &mut Ws, mut next: Option<&mut Ws>, until: tokio::time::Instant) -> Woke {
    enum Event {
        Timer,
        Ping,
        Today(Option<Result<Message, tokio_tungstenite::tungstenite::Error>>),
        Next(Option<Result<Message, tokio_tungstenite::tungstenite::Error>>),
    }
    let deadline = tokio::time::sleep_until(until);
    tokio::pin!(deadline);
    let mut ping = tokio::time::interval(std::time::Duration::from_secs(45));
    ping.tick().await;
    loop {
        let event = {
            let next_msg = async {
                match next.as_mut() {
                    Some(n) => n.next().await,
                    None => std::future::pending().await,
                }
            };
            tokio::select! {
                () = &mut deadline => Event::Timer,
                _ = ping.tick() => Event::Ping,
                msg = ws.next() => Event::Today(msg),
                msg = next_msg => Event::Next(msg),
            }
        };
        match event {
            Event::Timer => return Woke::Timer,
            Event::Ping => {
                if ws.send(Message::Ping(Vec::new().into())).await.is_err() {
                    return Woke::Ended;
                }
                if let Some(n) = next.as_mut()
                    && n.send(Message::Ping(Vec::new().into())).await.is_err()
                {
                    return Woke::NextEnded;
                }
            }
            Event::Today(msg) => match msg {
                Some(Ok(Message::Text(_))) => return Woke::News,
                Some(Ok(Message::Close(_))) | Some(Err(_)) | None => return Woke::Ended,
                Some(Ok(_)) => {}
            },
            Event::Next(msg) => match msg {
                Some(Ok(Message::Text(_))) => return Woke::News,
                Some(Ok(Message::Close(_))) | Some(Err(_)) | None => return Woke::NextEnded,
                Some(Ok(_)) => {}
            },
        }
    }
}

/// What to do with an item, once its header is read.
pub enum Choice {
    /// Save it here.
    Save(Target),
    /// Keep it in memory, up to this many bytes.
    Memory(u64),
    /// Leave it in the mailbox for later.
    Leave,
    /// Delete it unread.
    Discard,
}

/// An item collected from a mailbox.
pub struct Collected {
    /// What the item says about itself.
    pub header: Header,
    /// Where it was saved ([`Choice::Save`]).
    pub saved: Option<Target>,
    /// Its content ([`Choice::Memory`]).
    pub data: Option<Vec<u8>>,
    /// Sent to your prekeys only: forward secret, and post-quantum. False
    /// when it could be read with your long-term key alone (it had a slot
    /// for it).
    pub forward_secret: bool,
    /// Read through one of your prekeys, so only the sender (or whoever
    /// has that prekey's secret) could have made it. False when read with
    /// your long-term key: whoever has your identity key could have made
    /// it as well. Show it as "sender unverified".
    pub sender_verified: bool,
}

impl Collected {
    /// When it should disappear from the history kept here (see
    /// [`crate::timer`]); None: never.
    pub fn expires_at(&self) -> Option<u64> {
        self.header.expires_at()
    }
}

/// Sets how long messages between you and `to` last (0: for good), here
/// and on their side: a [`What::Timer`] item tells them (and your other
/// devices), and each side shows it (see [`crate::timer`]). If it can't
/// be sent, nothing changes here either. `dir` is the contacts folder.
pub async fn set_timer(
    link: &Link,
    me: &Identity,
    to: &Contact,
    dir: &Path,
    secs: u64,
) -> Result<(), String> {
    if secs != 0 && !(crate::timer::MIN..=crate::timer::MAX).contains(&secs) {
        return Err("a timer is from 30 seconds to a year".into());
    }
    let scope = contact_scope(&to.key);
    let me = me.clone().in_dir(dir);
    let at = now();
    let setting = crate::timer::Setting { secs, scope: None };
    leave(link, &me, to, Content::Timer(&setting), &mut |_, _| {}).await?;
    // Only once it's on its way: a change they never get would leave the
    // two sides disagreeing.
    crate::timer::set(dir, &scope, secs, at);
    if me.linked() {
        let you = Contact {
            name: "you".into(),
            key: *me.public(),
        };
        let setting = crate::timer::Setting {
            secs,
            scope: Some(scope),
        };
        if let Err(e) = leave(link, &me, &you, Content::Timer(&setting), &mut |_, _| {}).await {
            tracing::warn!("telling your other devices: {e}");
        }
    }
    Ok(())
}

/// Takes a timer change that `from` left (applied to their conversation,
/// or, from your own other device, to the one it names).
fn take_timer(dir: &Path, me: &Identity, from: &Contact, c: &Collected) {
    let Some(s) = c.data.as_deref().and_then(crate::timer::Setting::parse) else {
        return;
    };
    let scope = match &s.scope {
        Some(scope) if &from.key == me.public() && scope.starts_with("c:") => scope.clone(),
        _ => contact_scope(&from.key),
    };
    crate::timer::set(dir, &scope, s.secs, c.header.at);
}

/// What this side has already collected, kept in `seen.json`: item IDs,
/// mailboxes done with, and how far each sender's numbering got.
pub(crate) struct Seen {
    path: std::path::PathBuf,
    file: SeenFile,
    /// While a collect is under way ([`Seen::held`]): what it noted, kept
    /// in memory and written only by [`Seen::commit`], when it hands the
    /// items over. A collect that's dropped halfway (the program quits,
    /// a `select!` gives up on it) then leaves no item marked as arrived
    /// that never reached anyone: it's fetched again if it's still on the
    /// relay, or else reported missing.
    held: Option<Vec<Held>>,
}

/// A change to the seen record, held until the collect hands over.
enum Held {
    Add(String),
    Note {
        scope: String,
        sender: PublicKey,
        seq: u64,
        stream: String,
    },
}

#[derive(Default, Serialize, Deserialize)]
struct SeenFile {
    /// Item IDs (and `box:`, `group:`, `done:` marks), with when they were
    /// added: forgotten once the relay would have dropped what they mark.
    #[serde(default)]
    ids: HashMap<String, u64>,
    /// Each sender device's numbering, by `SCOPE/SENDER/STREAM`.
    #[serde(default)]
    streams: HashMap<String, Stream>,
    /// Items found missing and not yet reported, by scope.
    #[serde(default)]
    missing: HashMap<String, u64>,
}

#[derive(Default, Serialize, Deserialize)]
struct Stream {
    /// The highest number seen.
    top: u64,
    /// The lowest (0: as `top`, in files from before it was kept).
    #[serde(default)]
    bottom: u64,
    /// Numbers below it that haven't arrived (the most recent few).
    #[serde(default)]
    gaps: std::collections::BTreeSet<u64>,
    /// When it last changed.
    at: u64,
}

/// Gaps remembered per sender device, at most.
const GAPS_MAX: usize = 256;
/// How long a sender device's numbering is remembered after its last item.
const STREAM_KEEP: u64 = 400 * 86_400;

impl Seen {
    pub(crate) fn load(dir: &Path) -> Seen {
        let path = dir.join("seen.json");
        let text = crate::contacts::read_secret(&path).ok();
        let file = text
            .as_deref()
            .and_then(|t| {
                // As it was: the IDs alone.
                let old = serde_json::from_str(t).ok().map(|ids| SeenFile {
                    ids,
                    ..SeenFile::default()
                });
                old.or_else(|| serde_json::from_str(t).ok())
            })
            .unwrap_or_default();
        Seen {
            path,
            file,
            held: None,
        }
    }

    /// Loaded, and holding its changes until [`Seen::commit`].
    pub(crate) fn held(dir: &Path) -> Seen {
        Seen {
            held: Some(Vec::new()),
            ..Seen::load(dir)
        }
    }

    /// Writes the held changes: onto the record as it is on disk now (what
    /// else was noted meanwhile stays).
    pub(crate) fn commit(&mut self) -> Result<(), String> {
        let Some(held) = self.held.take() else {
            return Ok(());
        };
        if held.is_empty() {
            return Ok(());
        }
        let mut now = Seen {
            held: None,
            ..Seen::load(self.path.parent().unwrap_or(Path::new(".")))
        };
        now.path = self.path.clone();
        for h in held {
            match h {
                Held::Add(id) => now.insert(&id),
                Held::Note {
                    scope,
                    sender,
                    seq,
                    stream,
                } => now.count(&scope, &sender, seq, &stream),
            }
        }
        let r = now.save();
        self.file = now.file;
        r
    }

    pub(crate) fn has(&self, id: &str) -> bool {
        self.file.ids.contains_key(id)
    }

    pub(crate) fn add(&mut self, id: &str) -> Result<(), String> {
        self.insert(id);
        match &mut self.held {
            Some(held) => {
                held.push(Held::Add(id.to_string()));
                Ok(())
            }
            None => self.save(),
        }
    }

    fn insert(&mut self, id: &str) {
        let limit = now().saturating_sub(relay::KEEP.as_secs() + 86_400);
        self.file.ids.retain(|_, &mut at| at > limit);
        self.file.ids.insert(id.to_string(), now());
    }

    fn save(&self) -> Result<(), String> {
        crate::contacts::write_secret(
            &self.path,
            &serde_json::to_string(&self.file).expect("json"),
        )
        .map_err(|e| format!("{}: {e}", self.path.display()))
    }

    /// Notes an item's number, from `sender` in `scope` (a contact's or a
    /// group's): a number past the next one leaves a gap, counted as
    /// missing until it arrives (or it's reported). The first number from
    /// a device is taken as it is: what came before may simply be older
    /// than this side (a new device), or expired. A lower one coming later
    /// (from another day's mailbox, read after) leaves gaps the same way.
    pub(crate) fn note(&mut self, scope: &str, sender: &PublicKey, header: &Header) {
        let stream_ok = !header.stream.is_empty()
            && header.stream.len() <= 32
            && header.stream.bytes().all(|b| b.is_ascii_alphanumeric());
        if header.seq == 0 || !stream_ok {
            return;
        }
        self.count(scope, sender, header.seq, &header.stream);
        match &mut self.held {
            Some(held) => held.push(Held::Note {
                scope: scope.to_string(),
                sender: *sender,
                seq: header.seq,
                stream: header.stream.clone(),
            }),
            None => {
                if let Err(e) = self.save() {
                    tracing::warn!("{e}");
                }
            }
        }
    }

    /// [`Seen::note`]'s counting, in memory.
    fn count(&mut self, scope: &str, sender: &PublicKey, n: u64, stream: &str) {
        let t = now();
        let f = &mut self.file;
        f.streams.retain(|_, s| s.at + STREAM_KEEP > t);
        let key = format!("{scope}/{}/{stream}", hex(sender));
        let Some(s) = f.streams.get_mut(&key) else {
            f.streams.insert(
                key,
                Stream {
                    top: n,
                    bottom: n,
                    gaps: Default::default(),
                    at: t,
                },
            );
            return;
        };
        let missing = f.missing.entry(scope.to_string()).or_insert(0);
        if s.bottom == 0 {
            s.bottom = s.top;
        }
        if n > s.top {
            *missing += n - s.top - 1;
            s.gaps
                .extend((s.top + 1).max(n.saturating_sub(GAPS_MAX as u64))..n);
            while s.gaps.len() > GAPS_MAX {
                s.gaps.pop_first();
            }
            s.top = n;
        } else if s.gaps.remove(&n) {
            // Late, but here.
            *missing = missing.saturating_sub(1);
        } else if n < s.bottom {
            // Earlier than anything seen yet: what's between is missing.
            *missing += s.bottom - n - 1;
            s.gaps
                .extend((n + 1).max(s.bottom.saturating_sub(GAPS_MAX as u64))..s.bottom);
            while s.gaps.len() > GAPS_MAX {
                s.gaps.pop_first();
            }
            s.bottom = n;
        } else {
            return;
        }
        s.at = t;
        if f.missing.get(scope) == Some(&0) {
            f.missing.remove(scope);
        }
    }

    /// How many items in `scope` were found missing since last asked.
    /// The gaps counted are forgotten with it: one of them arriving late
    /// after all mustn't take one off a gap found since (which would then
    /// never be reported).
    pub(crate) fn take_missing(&mut self, scope: &str) -> u64 {
        let n = self.file.missing.remove(scope).unwrap_or(0);
        if n > 0 {
            let prefix = format!("{scope}/");
            for (_, s) in self
                .file
                .streams
                .iter_mut()
                .filter(|(k, _)| k.starts_with(&prefix))
            {
                s.gaps.clear();
            }
            let _ = self.save();
        }
        n
    }
}

/// How many items from `from` you know didn't arrive (the relay dropped
/// them, or holds them back) since you last asked: show it as "some
/// messages may be missing". `dir` is the contacts folder. Counts only
/// what senders numbered (see [`Header::seq`]).
pub fn missing(dir: &Path, from: &PublicKey) -> u64 {
    Seen::load(dir).take_missing(&contact_scope(from))
}

/// Collects what `from` left for you, oldest first: `choose` decides what
/// happens to each. `dir` is where the seen items are remembered (the
/// contacts folder). Afterwards, [`missing`] tells whether some never
/// came. Timer changes ([`What::Timer`]) are always taken, applied, and
/// returned too, to be shown ([`crate::timer::notice`]); so are key
/// changes ([`What::Rotate`], see [`crate::rotate`]), whose data is then
/// what became of them, in words.
///
/// While this identity's previous key is kept (see [`crate::rotate`]),
/// what was left for it is collected too; and while a contact's earlier
/// key may still have items waiting, so is what they left from it.
pub async fn collect(
    link: &Link,
    me: &Identity,
    from: &Contact,
    dir: &Path,
    choose: &mut (dyn FnMut(&Header) -> Result<Choice, String> + Send),
    progress: Progress<'_>,
) -> Result<Vec<Collected>, String> {
    collect_with(link, me, from, dir, choose, progress, &Options::default()).await
}

/// Like [`collect`], as `options` say: only the mailboxes that can still
/// get something new, and stopping when asked.
///
/// # Examples
///
/// What came since the last [`collect`], as a [`Watcher`] says something
/// did: today's mailbox (and around midnight, the other day's) is enough.
///
/// ```no_run
/// # async fn run(link: cloak_send::Link, me: cloak_send::contacts::Identity, sam: cloak_send::contacts::Contact) -> Result<(), String> {
/// use cloak_send::mailbox::{self, Choice, Options};
///
/// let dir = std::path::Path::new("/home/me/.config/cloak/send");
/// let mut watcher = mailbox::Watcher::open(&link, &me, &sam).await?;
/// mailbox::collect(&link, &me, &sam, dir, &mut |_| Ok(Choice::Memory(1 << 20)), &mut |_, _| {}).await?;
/// while watcher.changed(mailbox::recheck(), mailbox::Pace::Chat).await {
///     let recent = Options { recent: true, ..Options::default() };
///     let new = mailbox::collect_with(&link, &me, &sam, dir, &mut |_| Ok(Choice::Memory(1 << 20)), &mut |_, _| {}, &recent)
///         .await?;
///     println!("{} new", new.len());
/// }
/// # Ok(()) }
/// ```
pub async fn collect_with(
    link: &Link,
    me: &Identity,
    from: &Contact,
    dir: &Path,
    choose: &mut (dyn FnMut(&Header) -> Result<Choice, String> + Send),
    progress: Progress<'_>,
    options: &Options,
) -> Result<Vec<Collected>, String> {
    collect_at(link, me, from, dir, choose, progress, now(), options).await
}

/// How [`collect_with`] goes about it.
#[derive(Clone, Default)]
pub struct Options {
    /// Only the mailboxes that can still get new items: today's, and
    /// around midnight the other day's (see [`EPOCH`]). Enough after a
    /// full [`collect`], for what a [`Watcher`] says arrived.
    pub recent: bool,
    /// Stops it: see [`Stop`].
    pub stop: Option<Stop>,
}

/// Asks a [`collect_with`] under way to stop: before its next item or
/// mailbox, never in the middle of an item (what's fetched is deleted
/// from the relay, so a collect that's dropped halfway can lose one).
/// It then returns what it has.
///
/// ```
/// use cloak_send::mailbox::{Options, Stop};
///
/// let stop = Stop::new();
/// let options = Options { stop: Some(stop.clone()), ..Options::default() };
/// // ...collect_with(..., &options) elsewhere, then:
/// stop.stop();
/// assert!(stop.is_stopped());
/// ```
#[derive(Clone)]
pub struct Stop(std::sync::Arc<tokio::sync::watch::Sender<bool>>);

impl Default for Stop {
    fn default() -> Self {
        Stop::new()
    }
}

impl Stop {
    /// Not stopped yet.
    pub fn new() -> Stop {
        Stop(std::sync::Arc::new(tokio::sync::watch::channel(false).0))
    }

    /// Asks to stop.
    pub fn stop(&self) {
        self.0.send_replace(true);
    }

    /// Whether it was asked to stop.
    pub fn is_stopped(&self) -> bool {
        *self.0.borrow()
    }

    /// Once it's asked to stop.
    pub(crate) async fn stopped(&self) {
        let _ = self.0.subscribe().wait_for(|s| *s).await;
    }
}

/// Whether `options` say to stop.
fn stopping(options: &Options) -> bool {
    options.stop.as_ref().is_some_and(Stop::is_stopped)
}

/// Leaves prekeys for `them` on the relay now, so that what they leave you
/// is forward secret (see [`Collected::forward_secret`]) from the start.
/// [`collect`] keeps them topped up; this is for right after pairing.
/// `dir` is the contacts folder, where their secrets are kept.
pub async fn publish_prekeys(
    link: &Link,
    me: &Identity,
    them: &Contact,
    dir: &Path,
) -> Result<(), String> {
    crate::prekey::refresh(link, me, them, dir).await
}

/// The key pairs items from `from` may have been left under: this key
/// and, while it's kept, the one it replaced (yourself under each, for
/// your other devices); and their earlier keys. With the mailboxes a
/// collect at `at` opens (with `recent`, only those that can still get
/// something), as (day, ID, pair): all but those done with.
#[allow(clippy::type_complexity)]
fn mailboxes(
    me: &Identity,
    from: &Contact,
    dir: &Path,
    seen: &Seen,
    at: u64,
    recent: bool,
) -> (Vec<(Identity, Contact)>, Vec<(u64, String, usize)>) {
    let mut pairs = vec![(me.clone(), from.clone())];
    if let Some(prev) = me.previous() {
        let them = if &from.key == me.public() {
            Contact {
                key: *prev.public(),
                ..from.clone()
            }
        } else {
            from.clone()
        };
        pairs.push((prev, them));
    }
    if &from.key != me.public() {
        for old in crate::rotate::older(dir, &from.key) {
            let them = Contact {
                key: old,
                ..from.clone()
            };
            pairs.push((me.clone(), them));
        }
    }
    let boxes = pairs
        .iter()
        .enumerate()
        .flat_map(|(n, (me, from))| {
            days(at).map(move |day| {
                let id = mailbox_id(me, &from.key, &from.key, me.public(), day);
                (day, id, n)
            })
        })
        .filter(|(day, _, _)| !recent || !closed(*day, at))
        .filter(|(_, id, _)| !seen.has(&format!("done:{id}")))
        .collect();
    (pairs, boxes)
}

/// Starts, all at once, the tunnels that collecting from each of `from`
/// (see [`collect`]) and watching them ([`Watcher::open`]) would go
/// through: each mailbox's own. Collecting opens mailboxes one at a time,
/// with pauses, and then doesn't wait for a tunnel each time. Only the VPN
/// servers see anything (a handshake each); the relay sees nothing.
/// `dir` is the contacts folder. Over Tor, or directly, it does nothing.
pub async fn prepare(link: &Link, me: &Identity, from: &[Contact], dir: &Path) {
    let seen = Seen::load(dir);
    let at = now();
    let ids: Vec<String> = from
        .iter()
        .flat_map(|c| mailboxes(me, c, dir, &seen, at, false).1)
        .map(|(_, id, _)| id)
        .collect();
    let ids: Vec<&str> = ids.iter().map(String::as_str).collect();
    net::prepare_mailboxes(&link.relay, &link.route, &ids).await;
}

/// Collects as if at time `at`: every day's mailbox that may still hold
/// something (with `options.recent`, that may still get something), in a
/// random order, except those done with.
#[allow(clippy::too_many_arguments)]
async fn collect_at(
    link: &Link,
    me: &Identity,
    from: &Contact,
    dir: &Path,
    choose: &mut (dyn FnMut(&Header) -> Result<Choice, String> + Send),
    progress: Progress<'_>,
    at: u64,
    options: &Options,
) -> Result<Vec<Collected>, String> {
    let mut seen = Seen::held(dir);
    let r = collect_held(
        link, me, from, dir, choose, progress, at, options, &mut seen,
    )
    .await;
    // Handed over now (a collect dropped before here marks nothing).
    if let Err(e) = seen.commit() {
        tracing::warn!("{e}");
    }
    r
}

/// [`collect_at`], its seen record held.
#[allow(clippy::too_many_arguments)]
async fn collect_held(
    link: &Link,
    me: &Identity,
    from: &Contact,
    dir: &Path,
    choose: &mut (dyn FnMut(&Header) -> Result<Choice, String> + Send),
    progress: Progress<'_>,
    at: u64,
    options: &Options,
    seen: &mut Seen,
) -> Result<Vec<Collected>, String> {
    // This key and, while it's kept, the one it replaced (yourself under
    // each, for your other devices); and their earlier keys.
    let (pairs, mut boxes) = mailboxes(me, from, dir, seen, at, options.recent);
    shuffle(&mut boxes);
    tracing::debug!("collecting from {}: {} mailboxes", from.name, boxes.len());
    // Your prekeys for them, kept up to date as you collect; meanwhile the
    // mailboxes' tunnels come up, all at once (they're opened one by one).
    let ids: Vec<&str> = boxes.iter().map(|(_, id, _)| id.as_str()).collect();
    let (refreshed, ()) = tokio::join!(
        crate::prekey::refresh(link, me, from, dir),
        crate::net::prepare_mailboxes(&link.relay, &link.route, &ids)
    );
    if let Err(e) = refreshed {
        tracing::warn!("prekeys for {}: {e}", from.name);
    }
    let mut collected = Vec::new();
    for (i, (day, id, n)) in boxes.into_iter().enumerate() {
        let (me, from) = (&pairs[n].0, &pairs[n].1);
        // Each on its own connection (and, through a VPN or Tor, its own
        // exit), with pauses: not all of them in one burst.
        if i > 0 {
            match &options.stop {
                Some(stop) => {
                    tokio::select! {
                        () = gap() => {}
                        () = stop.stopped() => {}
                    }
                }
                None => gap().await,
            }
        }
        if stopping(options) {
            tracing::debug!("collecting from {}: stopped", from.name);
            break;
        }
        match collect_box(
            link,
            me,
            from,
            &id,
            dir,
            seen,
            choose,
            progress,
            &mut collected,
            options,
        )
        .await
        {
            Ok(true) if closed(day, at) => seen.add(&format!("done:{id}"))?,
            Ok(_) => {}
            // What was collected already is gone from the relay: keep it.
            Err(e) if !collected.is_empty() => {
                tracing::warn!("collecting from {}: {e}", from.name);
                break;
            }
            Err(e) => return Err(e),
        }
    }
    collected.sort_by_key(|c| c.header.at);
    Ok(collected)
}

/// Collects from one mailbox into `collected`. Whether everything in it
/// was dealt with (none left for later, or unread).
#[allow(clippy::too_many_arguments)]
async fn collect_box(
    link: &Link,
    me: &Identity,
    from: &Contact,
    id: &str,
    dir: &Path,
    seen: &mut Seen,
    choose: &mut (dyn FnMut(&Header) -> Result<Choice, String> + Send),
    progress: Progress<'_>,
    collected: &mut Vec<Collected>,
    options: &Options,
) -> Result<bool, String> {
    let mut mailbox = Mailbox::open(link, id).await?;
    let listed = mailbox.call("list", "").await?.items;
    // Linked devices leave items for each other (they expire on the
    // relay), remembering which they've had.
    let linked = me.linked();
    let had = |id: &str| format!("box:{id}");
    let mut all = true;
    for item in listed {
        if linked && seen.has(&had(&item.id)) {
            continue;
        }
        // Between items: never halfway through one.
        if stopping(options) {
            all = false;
            break;
        }
        let (fetched, one_time) = fetch(
            &mut mailbox,
            me,
            from,
            &item.id,
            dir,
            seen,
            choose,
            progress,
        )
        .await?;
        let gone = !matches!(fetched, Fetched::Leave);
        match fetched {
            Fetched::Got(c) => {
                seen.add(&c.header.id)?;
                if c.header.offer.what == What::Timer {
                    take_timer(dir, me, from, &c);
                }
                let mut c = c;
                if c.header.offer.what == What::Rotate {
                    crate::rotate::take(dir, me, from, &mut c);
                }
                // Yours before anything else can fail: it's marked seen,
                // so if it were dropped now it would never be shown (nor
                // counted missing).
                collected.push(*c);
                if linked {
                    seen.add(&had(&item.id))?;
                } else {
                    mailbox.call("delete", &item.id).await?;
                }
            }
            Fetched::Seen if linked => seen.add(&had(&item.id))?,
            Fetched::Drop | Fetched::Seen => {
                mailbox.call("delete", &item.id).await?;
            }
            Fetched::Leave => all = false,
        }
        // Read for good: the prekey it was sent to goes, so it can't be
        // read again, not even with your long-term key.
        if let (Some(id), true) = (one_time, gone) {
            crate::prekey::used(dir, &from.key, &id)?;
        }
    }
    mailbox.close().await;
    Ok(all)
}

enum Fetched {
    Got(Box<Collected>),
    /// Had before (on this device).
    Seen,
    /// Delete it (seen before, unreadable, too old, or discarded).
    Drop,
    Leave,
}

/// An item's first chunk, opened.
pub(crate) enum First {
    Read {
        /// What the rest is encrypted with (the header was frame 0).
        frames: Box<Frames>,
        header: Box<Header>,
        /// Read through a prekey slot.
        prekey: bool,
        /// Readable by the long-term key alone too (a slot for it).
        long_term: bool,
        /// The one-time prekey it used, to forget once the item is gone.
        one_time: Option<String>,
    },
    /// Only for prekeys this device doesn't have: ones it deleted
    /// already, or another linked device's.
    Unknown,
    /// Only the long-term key opens it, though this device has had
    /// prekeys out for the sender long enough that they'd have been used:
    /// it could have been made with this identity's key alone (see
    /// [`crate::prekey::long_term_suspect`]).
    Suspect,
    /// Not from them, or damaged.
    Bad,
}

/// A slot: its kind and body.
type Slot = (u8, Vec<u8>);

/// The slots in an item's first chunk from `from` (opened with the pair's
/// key), and what follows them.
fn slots<'a>(me: &Identity, from: &Contact, chunk: &'a [u8]) -> Option<(Vec<Slot>, &'a [u8], u8)> {
    let (&version, rest) = chunk.split_first()?;
    if !(4..=VERSION).contains(&version) || rest.len() < SEALED_SLOTS {
        return None;
    }
    let (sealed, rest) = rest.split_at(SEALED_SLOTS);
    let (nonce, sealed) = sealed.split_at(24);
    let key = slots_key(me, &from.key, &from.key, me.public());
    let plain = XChaCha20Poly1305::new((&key).into())
        .decrypt(
            XNonce::from_slice(nonce),
            Payload {
                msg: sealed,
                aad: SLOTS_AAD,
            },
        )
        .ok()?;
    let mut out = Vec::new();
    for s in plain.chunks(SLOT) {
        let (&mode, r) = s.split_first()?;
        let len = u16::from_be_bytes(r.get(..2)?.try_into().ok()?) as usize;
        if mode != EMPTY {
            out.push((mode, r.get(2..2 + len)?.to_vec()));
        }
    }
    Some((out, rest, version))
}

/// Opens the first chunk of an item from `from`, with the prekeys kept in
/// `dir`: through a slot for one of them if there is one, else the slot
/// for the long-term key (unless that's suspect).
pub(crate) fn open_first(
    me: &Identity,
    from: &Contact,
    dir: &Path,
    chunk: &[u8],
) -> Result<First, String> {
    use crate::prekey::{Found, PREFIX};
    let Some((slots, header, version)) = slots(me, from, chunk) else {
        return Ok(First::Bad);
    };
    if slots.is_empty() {
        return Ok(First::Bad);
    }
    let long_term = slots.iter().any(|(m, _)| *m == LONG_TERM);
    let mut opened = None;
    for (mode, body) in &slots {
        if *mode != PREKEY || body.len() <= PREFIX {
            continue;
        }
        let (prefix, message) = body.split_at(PREFIX);
        if let Found::Key(psk, one_time) = crate::prekey::from_prekey(dir, me, &from.key, prefix)? {
            let b = snow::Builder::new(ONE_WAY_PSK.parse().expect("valid Noise name"))
                .psk(0, &psk)
                .map_err(noise_error)?;
            if let Some(key) = open_slot(b, me, from, PREKEY, prefix, message) {
                opened = Some((key, true, one_time));
                break;
            }
        }
    }
    if opened.is_none()
        && let Some((_, body)) = slots.iter().find(|(m, _)| *m == LONG_TERM)
    {
        let b = snow::Builder::new(ONE_WAY.parse().expect("valid Noise name"));
        match open_slot(b, me, from, LONG_TERM, &[], body) {
            Some(_) if crate::prekey::long_term_suspect(dir, &from.key)? => {
                return Ok(First::Suspect);
            }
            Some(key) => opened = Some((key, false, None)),
            None => return Ok(First::Bad),
        }
    }
    let Some((key, prekey, one_time)) = opened else {
        return Ok(if long_term {
            First::Bad
        } else {
            First::Unknown
        });
    };
    let mut frames = Frames::of(&key, version);
    let Some(header) = frames
        .open(header)
        .and_then(|h| serde_json::from_slice::<Header>(&h).ok())
    else {
        return Ok(First::Bad);
    };
    Ok(First::Read {
        frames: Box::new(frames),
        header: Box::new(header),
        prekey,
        long_term,
        one_time,
    })
}

/// Reads a slot's Noise message: the content key.
fn open_slot(
    builder: snow::Builder<'_>,
    me: &Identity,
    from: &Contact,
    mode: u8,
    prefix: &[u8],
    message: &[u8],
) -> Option<[u8; 32]> {
    let prologue = [PROLOGUE, &[mode], prefix].concat();
    let mut noise = builder
        .local_private_key(me.secret())
        .and_then(|b| b.remote_public_key(&from.key))
        .and_then(|b| b.prologue(&prologue))
        .and_then(|b| b.build_responder())
        .ok()?;
    let mut plain = vec![0u8; 1024];
    let n = noise.read_message(message, &mut plain).ok()?;
    plain[..n].try_into().ok()
}

/// Reads to the end of the item being fetched, so the next command
/// starts afresh.
async fn drain(mailbox: &mut Mailbox) -> Result<(), String> {
    while mailbox.next_chunk().await?.is_some() {}
    Ok(())
}

/// Fetches an item; and the one-time prekey it was sent to, if read.
#[allow(clippy::too_many_arguments)]
async fn fetch(
    mailbox: &mut Mailbox,
    me: &Identity,
    from: &Contact,
    item: &str,
    dir: &Path,
    seen: &mut Seen,
    choose: &mut (dyn FnMut(&Header) -> Result<Choice, String> + Send),
    progress: Progress<'_>,
) -> Result<(Fetched, Option<String>), String> {
    mailbox.command("get", item).await?;
    let Some(first) = mailbox.next_chunk().await? else {
        return Ok((Fetched::Drop, None));
    };
    let opened = match open_first(me, from, dir, &first) {
        Ok(o) => o,
        Err(e) => {
            drain(mailbox).await?;
            return Err(e);
        }
    };
    match opened {
        First::Read {
            frames,
            header,
            prekey,
            long_term,
            one_time,
        } => {
            let fetched = fetch_rest(
                mailbox,
                *frames,
                *header,
                (prekey && !long_term, prekey),
                from,
                seen,
                choose,
                progress,
            )
            .await?;
            Ok((fetched, one_time))
        }
        // Another device's to read: left for it.
        First::Unknown if me.linked() => {
            drain(mailbox).await?;
            Ok((Fetched::Seen, None))
        }
        First::Unknown => {
            tracing::warn!(
                "an item from {} to a prekey no longer kept here: deleted",
                from.name
            );
            drain(mailbox).await?;
            Ok((Fetched::Drop, None))
        }
        First::Suspect => {
            tracing::warn!(
                "an item said to be from {} that could have been made with your key alone \
                 (it didn't use your prekeys): refused. If this keeps happening, your key \
                 may have been stolen",
                from.name
            );
            drain(mailbox).await?;
            // Left for your other devices, in case one can read it
            // through its prekeys.
            Ok((
                if me.linked() {
                    Fetched::Seen
                } else {
                    Fetched::Drop
                },
                None,
            ))
        }
        First::Bad => {
            // Not from them (only they and you can find this mailbox, so
            // this would be the relay), or damaged.
            tracing::warn!(
                "an unreadable item in the mailbox from {}: deleted",
                from.name
            );
            drain(mailbox).await?;
            Ok((Fetched::Drop, None))
        }
    }
}

/// The rest of an item, once its header is read.
#[allow(clippy::too_many_arguments)]
async fn fetch_rest(
    mailbox: &mut Mailbox,
    mut frames: Frames,
    header: Header,
    (forward_secret, sender_verified): (bool, bool),
    from: &Contact,
    seen: &mut Seen,
    choose: &mut (dyn FnMut(&Header) -> Result<Choice, String> + Send),
    progress: Progress<'_>,
) -> Result<Fetched, String> {
    let stale = header.at + relay::KEEP.as_secs() + 86_400 < now();
    if stale {
        drain(mailbox).await?;
        return Ok(Fetched::Drop);
    }
    // Here, whatever becomes of it: not missing.
    seen.note(&contact_scope(&from.key), &from.key, &header);
    if seen.has(&header.id) {
        drain(mailbox).await?;
        return Ok(Fetched::Seen);
    }
    // A timer change, or a key change, is always taken (see [`collect`]).
    let chosen = if header.offer.what == What::Timer {
        Ok(Choice::Memory(4096))
    } else if header.offer.what == What::Rotate {
        Ok(Choice::Memory(16 * 1024))
    } else {
        choose(&header)
    };
    let choice = match chosen {
        Ok(c) => c,
        Err(e) => {
            drain(mailbox).await?;
            return Err(e);
        }
    };
    let mut sink = match &choice {
        Choice::Leave => {
            drain(mailbox).await?;
            return Ok(Fetched::Leave);
        }
        Choice::Discard => {
            drain(mailbox).await?;
            return Ok(Fetched::Drop);
        }
        Choice::Save(target) => match Sink::open(target).await {
            Ok(s) => s,
            Err(e) => {
                drain(mailbox).await?;
                return Err(e.to_string());
            }
        },
        Choice::Memory(limit) => {
            if header.offer.size.is_some_and(|s| s > *limit) {
                drain(mailbox).await?;
                return Err(format!("it's larger than the {limit} bytes allowed"));
            }
            Sink::Memory(Vec::new(), *limit)
        }
    };
    let result = async {
        let mut hash = Sha256::new();
        let mut got = 0u64;
        loop {
            let Some(chunk) = mailbox.next_chunk().await? else {
                return Err("the item ended early".to_string());
            };
            let plain = frames
                .open(&chunk)
                .ok_or_else(|| "the item is damaged".to_string())?;
            match plain.split_first() {
                Some((&k, data)) if k == Kind::Data as u8 => {
                    hash.update(data);
                    sink.write(data).await.map_err(|e| e.to_string())?;
                    got += data.len() as u64;
                    if header.offer.size.is_some_and(|s| got > s) {
                        return Err("it holds more than it says".into());
                    }
                    progress(got, header.offer.size);
                }
                Some((&k, _)) if k == Kind::Pad as u8 => {}
                Some((&k, sum)) if k == Kind::End as u8 => {
                    if sum != hash.finalize().as_slice() {
                        return Err("the checksum doesn't match: it was damaged".into());
                    }
                    if header.offer.size.is_some_and(|s| got != s) {
                        return Err("the item ended early".into());
                    }
                    break;
                }
                _ => return Err("the item is damaged".into()),
            }
        }
        // The relay's reply after the last chunk.
        if mailbox.next_chunk().await?.is_some() {
            return Err("more data after the end of the item".into());
        }
        Ok(())
    }
    .await;
    if result.is_err() {
        // Somewhere mid-item: start the connection's next command clean.
        let _ = drain(mailbox).await;
    }
    let data = match sink {
        Sink::Memory(ref data, _) => Some(data.clone()),
        _ => None,
    };
    let finished = sink.finish(result.is_ok()).await;
    result?;
    finished.map_err(|e| e.to_string())?;
    Ok(Fetched::Got(Box::new(Collected {
        header,
        saved: match choice {
            Choice::Save(t) => Some(t),
            _ => None,
        },
        data,
        forward_secret,
        sender_verified,
    })))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{RelayUrl, Route};

    async fn relay() -> Link {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(relay::serve(listener));
        Link::new(
            RelayUrl::parse(&format!("ws://{addr}")).unwrap(),
            Route::Direct,
        )
    }

    fn dir(name: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("cloak-box-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    /// Two people, each in a folder, and each as the other's contact.
    fn two(name: &str) -> (Identity, Contact, std::path::PathBuf, Identity, Contact) {
        let (da, ds) = (dir(&format!("{name}-alex")), dir(&format!("{name}-sam")));
        let alex = Identity::load_or_create(&da).unwrap();
        let sam = Identity::load_or_create(&ds).unwrap();
        let sam_c = Contact {
            name: "sam".into(),
            key: *sam.public(),
        };
        let alex_c = Contact {
            name: "alex".into(),
            key: *alex.public(),
        };
        (alex, sam_c, ds, sam, alex_c)
    }

    async fn say(link: &Link, me: &Identity, to: &Contact, text: &str, at: u64) {
        put(
            link,
            me,
            to,
            Content::Message(text),
            None,
            at,
            false,
            &mut |_, _| {},
        )
        .await
        .unwrap();
    }

    async fn read(link: &Link, me: &Identity, from: &Contact, d: &Path, at: u64) -> Vec<String> {
        let got = collect_at(
            link,
            me,
            from,
            d,
            &mut |_| Ok(Choice::Memory(1 << 20)),
            &mut |_, _| {},
            at,
            &Options::default(),
        )
        .await
        .unwrap();
        got.iter()
            .map(|c| String::from_utf8(c.data.clone().unwrap()).unwrap())
            .collect()
    }

    async fn read_with(
        link: &Link,
        me: &Identity,
        from: &Contact,
        d: &Path,
        at: u64,
        options: &Options,
    ) -> Vec<String> {
        let got = collect_at(
            link,
            me,
            from,
            d,
            &mut |_| Ok(Choice::Memory(1 << 20)),
            &mut |_, _| {},
            at,
            options,
        )
        .await
        .unwrap();
        got.iter()
            .map(|c| String::from_utf8(c.data.clone().unwrap()).unwrap())
            .collect()
    }

    /// `recent` looks only in the mailboxes that can still get something:
    /// what's in an older day's waits for a full collect.
    #[tokio::test]
    async fn recent_looks_only_where_new_items_can_come() {
        let link = relay().await;
        let (alex, sam_c, ds, sam, alex_c) = two("recent");
        // Noon: today's mailbox only (no other day's is still open).
        let t = epoch(now()) * EPOCH + EPOCH / 2;
        say(&link, &alex, &sam_c, "three days ago", t - 3 * EPOCH).await;
        say(&link, &alex, &sam_c, "today", t).await;
        let recent = Options {
            recent: true,
            ..Options::default()
        };
        assert_eq!(
            read_with(&link, &sam, &alex_c, &ds, t, &recent).await,
            ["today"]
        );
        assert!(
            read_with(&link, &sam, &alex_c, &ds, t, &recent)
                .await
                .is_empty()
        );
        assert_eq!(read(&link, &sam, &alex_c, &ds, t).await, ["three days ago"]);
        // Near midnight, the other day's too.
        let late = t + EPOCH / 2 - 600;
        say(&link, &alex, &sam_c, "tomorrow already", late + EPOCH).await;
        say(&link, &alex, &sam_c, "yesterday", late - EPOCH).await;
        assert_eq!(
            read_with(&link, &sam, &alex_c, &ds, late, &recent).await,
            ["tomorrow already"]
        );
    }

    /// A collect asked to stop takes no more items: what's left stays in
    /// the mailbox, for the next.
    #[tokio::test]
    async fn a_stopped_collect_leaves_the_rest() {
        let link = relay().await;
        let (alex, sam_c, ds, sam, alex_c) = two("stop");
        let t = now();
        say(&link, &alex, &sam_c, "one", t).await;
        say(&link, &alex, &sam_c, "two", t - EPOCH).await;
        let stop = Stop::new();
        stop.stop();
        let stopped = Options {
            recent: false,
            stop: Some(stop),
        };
        assert!(
            read_with(&link, &sam, &alex_c, &ds, t, &stopped)
                .await
                .is_empty()
        );
        let mut all = read(&link, &sam, &alex_c, &ds, t).await;
        all.sort();
        assert_eq!(all, ["one", "two"]);
    }

    /// Stopped while it pauses between mailboxes, it stops then (it
    /// doesn't open the rest, with their pauses), and keeps what it took.
    #[tokio::test]
    async fn stopping_ends_a_pause_between_mailboxes() {
        let link = relay().await;
        let (alex, sam_c, ds, sam, alex_c) = two("stop-gap");
        let t = now();
        say(&link, &alex, &sam_c, "kept", t).await;
        let stop = Stop::new();
        let options = Options {
            recent: false,
            stop: Some(stop.clone()),
        };
        let started = std::time::Instant::now();
        let stopping = async {
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            stop.stop();
        };
        let (got, ()) = tokio::join!(read_with(&link, &sam, &alex_c, &ds, t, &options), stopping);
        // A pause is at least 200 ms: all of them would take this long.
        let pauses = std::time::Duration::from_millis(200) * (days(t).count() as u32 - 1);
        assert!(started.elapsed() < pauses, "{:?}", started.elapsed());
        // Whatever it found before it stopped is returned, never lost.
        let rest = read(&link, &sam, &alex_c, &ds, t).await;
        assert_eq!([got, rest].concat(), ["kept"]);
    }

    #[test]
    fn names_change_every_day() {
        let (a, b) = (Identity::generate(), Identity::generate());
        let (pa, pb) = (*a.public(), *b.public());
        // Both sides find the same one, a different one each way.
        assert_eq!(
            mailbox_id(&a, &pb, &pa, &pb, 9),
            mailbox_id(&b, &pa, &pa, &pb, 9)
        );
        assert_ne!(
            mailbox_id(&a, &pb, &pa, &pb, 9),
            mailbox_id(&a, &pb, &pb, &pa, 9)
        );
        assert_ne!(
            mailbox_id(&a, &pb, &pa, &pb, 9),
            mailbox_id(&a, &pb, &pa, &pb, 10)
        );
    }

    #[test]
    fn watchers_switch_days_at_their_own_times() {
        let day = 20_000;
        let mut froms = std::collections::HashSet::new();
        for _ in 0..50 {
            let n = Next::new(day, String::new());
            assert!(n.from <= day * EPOCH && n.from >= day * EPOCH - SLACK);
            assert!(n.until >= (day + 1) * EPOCH && n.until < (day + 1) * EPOCH + SLACK);
            froms.insert(n.from);
        }
        assert!(froms.len() > 40, "spread over hours, not all at once");
    }

    #[test]
    fn fetch_delays_are_random_and_bounded() {
        use std::time::Duration;
        set_fetch_delay(Duration::from_secs(10));
        let delays: Vec<_> = (0..100).map(|_| fetch_delay(Pace::Background)).collect();
        assert!(
            delays
                .iter()
                .all(|d| *d >= Duration::from_secs(3) && *d <= Duration::from_secs(10))
        );
        assert!(delays.iter().any(|d| *d != delays[0]));
        // In an open chat: a few seconds at most, still random.
        let chat: Vec<_> = (0..100).map(|_| fetch_delay(Pace::Chat)).collect();
        assert!(chat.iter().all(|d| *d <= CHAT_FETCH_DELAY));
        assert!(chat.iter().any(|d| *d != chat[0]));
        // Never more than what's set.
        set_fetch_delay(Duration::from_secs(1));
        assert!((0..100).all(|_| fetch_delay(Pace::Chat) <= Duration::from_secs(1)));
        set_fetch_delay(Duration::ZERO);
        assert_eq!(fetch_delay(Pace::Background), Duration::ZERO);
        assert_eq!(fetch_delay(Pace::Chat), Duration::ZERO);
    }

    #[test]
    fn days_cover_what_the_relay_keeps() {
        let t = 20_000 * EPOCH + 3600;
        let d = days(t);
        assert!(d.contains(&epoch(t)));
        assert!(d.contains(&epoch(t - relay::KEEP.as_secs())));
        // An hour after midnight, a fast clock's tomorrow is still today.
        assert!(!d.contains(&(epoch(t) + 1)));
        assert!(days(t + EPOCH - 600).contains(&(epoch(t) + 1)));
        assert!(!closed(epoch(t), t));
        assert!(!closed(epoch(t) - 1, t));
        assert!(closed(epoch(t) - 1, t + SLACK));
    }

    #[tokio::test]
    async fn read_from_every_day_the_relay_keeps() {
        let link = relay().await;
        let (alex, sam_c, ds, sam, alex_c) = two("days");
        let t = now();
        say(&link, &alex, &sam_c, "three days ago", t - 3 * EPOCH).await;
        say(&link, &alex, &sam_c, "yesterday", t - EPOCH).await;
        say(&link, &alex, &sam_c, "today", t).await;
        let got = read(&link, &sam, &alex_c, &ds, t).await;
        assert_eq!(got, ["three days ago", "yesterday", "today"]);
        // Days over and emptied aren't opened again; today's still is.
        let seen = Seen::load(&ds);
        let name = |day| mailbox_id(&sam, &alex_c.key, &alex_c.key, sam.public(), day);
        assert!(seen.has(&format!("done:{}", name(epoch(t) - 3))));
        assert!(!seen.has(&format!("done:{}", name(epoch(t)))));
        say(&link, &alex, &sam_c, "later", t).await;
        assert_eq!(read(&link, &sam, &alex_c, &ds, t).await, ["later"]);
        assert_eq!(missing(&ds, &alex_c.key), 0);
    }

    #[test]
    fn a_collect_dropped_halfway_marks_nothing_arrived() {
        let d = dir("held");
        let from = [7u8; 32];
        let h = |seq: u64| Header {
            id: format!("i{seq}"),
            at: now(),
            offer: Offer {
                what: What::Message,
                name: String::new(),
                size: Some(0),
                resume: false,
                reply_to: None,
            },
            seq,
            stream: "aa".into(),
            timer: 0,
            pad: String::new(),
        };
        let mut first = Seen::load(&d);
        first.note("c:x", &from, &h(1));
        // A collect takes 2 and 3, and is dropped before handing them over.
        {
            let mut held = Seen::held(&d);
            held.note("c:x", &from, &h(2));
            held.add("i2").unwrap();
            held.note("c:x", &from, &h(3));
            assert!(held.has("i2"), "seen within the collect");
        }
        let mut after = Seen::load(&d);
        assert!(!after.has("i2"), "never handed over: fetched again");
        // 4 comes: 2 and 3 never arrived as far as anyone knows.
        let mut held = Seen::held(&d);
        held.note("c:x", &from, &h(4));
        held.add("i4").unwrap();
        // Meanwhile something else is noted outside the collect: kept.
        after.add("other").unwrap();
        held.commit().unwrap();
        let mut again = Seen::load(&d);
        assert!(again.has("i4") && again.has("other"));
        assert_eq!(again.take_missing("c:x"), 2);
    }

    #[tokio::test]
    async fn a_dropped_item_shows_as_missing() {
        let link = relay().await;
        let (alex, sam_c, ds, sam, alex_c) = two("gap");
        let t = now();
        for text in ["one", "two", "three"] {
            say(&link, &alex, &sam_c, text, t).await;
        }
        // The relay drops the second.
        let id = mailbox_id(&alex, &sam_c.key, alex.public(), &sam_c.key, epoch(t));
        let mut b = Mailbox::open(&link, &id).await.unwrap();
        let listed = b.call("list", "").await.unwrap().items;
        b.call("delete", &listed[1].id).await.unwrap();
        b.close().await;
        assert_eq!(read(&link, &sam, &alex_c, &ds, t).await, ["one", "three"]);
        assert_eq!(missing(&ds, &alex_c.key), 1);
        // Told once.
        assert_eq!(missing(&ds, &alex_c.key), 0);
        say(&link, &alex, &sam_c, "four", t).await;
        assert_eq!(read(&link, &sam, &alex_c, &ds, t).await, ["four"]);
        assert_eq!(missing(&ds, &alex_c.key), 0);
    }

    #[tokio::test]
    async fn each_device_numbers_its_own() {
        let link = relay().await;
        let (alex, sam_c, ds, sam, alex_c) = two("devices");
        // alex's second device: the same key, its own folder.
        let d2 = dir("devices-alex-2");
        let alex2 = Identity::from_secret(*alex.secret(), true).in_dir(&d2);
        let t = now();
        say(&link, &alex, &sam_c, "a1", t).await;
        say(&link, &alex2, &sam_c, "b1", t).await;
        say(&link, &alex, &sam_c, "a2", t).await;
        say(&link, &alex2, &sam_c, "b2", t).await;
        assert_eq!(read(&link, &sam, &alex_c, &ds, t).await.len(), 4);
        assert_eq!(missing(&ds, &alex_c.key), 0);
    }

    #[test]
    fn late_items_fill_their_gap() {
        let d = dir("late");
        let mut seen = Seen::load(&d);
        let from = [7u8; 32];
        let h = |seq: u64, stream: &str| Header {
            id: hex(&rand::random::<[u8; 8]>()),
            at: now(),
            offer: Offer {
                what: What::Message,
                name: String::new(),
                size: Some(0),
                resume: false,
                reply_to: None,
            },
            seq,
            stream: stream.into(),
            timer: 0,
            pad: String::new(),
        };
        // The first number from a device is taken as it is.
        seen.note("c:x", &from, &h(5, "aa"));
        seen.note("c:x", &from, &h(8, "aa"));
        seen.note("c:x", &from, &h(6, "aa"));
        // Twice, or another device's, or unnumbered: no change.
        seen.note("c:x", &from, &h(8, "aa"));
        seen.note("c:x", &from, &h(1, "bb"));
        seen.note("c:x", &from, &h(0, ""));
        // Saved as it goes.
        let mut again = Seen::load(&d);
        assert_eq!(again.take_missing("c:x"), 1);
        assert_eq!(again.take_missing("c:x"), 0);
        // Reported (7), then a new gap (9), then 7 after all: 9 is still
        // missing, and 7 isn't counted again.
        again.note("c:x", &from, &h(10, "aa"));
        again.note("c:x", &from, &h(7, "aa"));
        assert_eq!(again.take_missing("c:x"), 1, "9 is still missing");
        again.note("c:x", &from, &h(7, "aa"));
        assert_eq!(again.take_missing("c:x"), 0);
        // A huge jump is counted, without remembering every number.
        again.note("c:x", &from, &h(1_000_000, "aa"));
        assert_eq!(again.take_missing("c:x"), 1_000_000 - 11);
    }

    /// A relay that stops answering (a tunnel that moved, a relay gone
    /// without closing the connection) fails a command after a while,
    /// rather than holding it for good; so does one that never finishes
    /// the WebSocket handshake (found by the simulation: a cut link hung a
    /// collect for good).
    #[tokio::test(start_paused = true)]
    async fn a_silent_relay_fails_in_time() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            // The first finishes the handshake and goes quiet; the second
            // never answers at all.
            let (s, _) = listener.accept().await.unwrap();
            let _quiet = tokio_tungstenite::accept_async(s).await.unwrap();
            let (_mute, _) = listener.accept().await.unwrap();
            std::future::pending::<()>().await;
        });
        let link = Link::new(
            RelayUrl::parse(&format!("ws://{addr}")).unwrap(),
            Route::Direct,
        );
        let id = "ab".repeat(32);
        let mut b = RawBox::open(&link, &id).await.unwrap();
        let e = b.list().await.unwrap_err();
        assert!(e.contains("stopped answering"), "{e}");
        let e = RawBox::open(&link, &id).await.err().unwrap();
        assert!(e.contains("didn't answer"), "{e}");
    }

    /// A timer change that can't be sent changes nothing here either:
    /// otherwise the two sides would disagree (found by the
    /// simulation's `mailboxes` scenario).
    #[tokio::test]
    async fn a_timer_change_that_fails_changes_nothing() {
        let (alex, sam_c, ..) = two("timer-fails");
        let da = alex.dir().unwrap().to_path_buf();
        // Nothing listens there.
        let closed = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = closed.local_addr().unwrap();
        drop(closed);
        let link = Link::new(
            RelayUrl::parse(&format!("ws://{addr}")).unwrap(),
            Route::Direct,
        );
        assert!(set_timer(&link, &alex, &sam_c, &da, 3600).await.is_err());
        assert_eq!(crate::timer::for_contact(&da, &sam_c.key), 0);
    }

    /// A restored device doesn't use the contacts' one-time prekeys it had
    /// taken before the backup: they may have been used since, and an item
    /// to a used one can't be read (found by the
    /// simulation's `mailboxes` scenario).
    #[tokio::test]
    async fn a_restore_takes_fresh_prekeys() {
        let link = relay().await;
        let (alex, sam_c, ds, sam, alex_c) = two("restore-prekeys");
        let da = alex.dir().unwrap().to_path_buf();
        let t = now();
        read(&link, &sam, &alex_c, &ds, t).await;
        say(&link, &alex, &sam_c, "a", t).await;
        assert!(crate::prekey::theirs_kept(&da) > 0);
        let mut file = Vec::new();
        crate::backup::write(&da, "correct horse battery", &mut file).unwrap();
        // The kept ones are used, and sam reads (deleting their secrets).
        for text in ["b", "c", "d", "e"] {
            say(&link, &alex, &sam_c, text, t).await;
        }
        assert_eq!(read(&link, &sam, &alex_c, &ds, t).await.len(), 5);
        crate::backup::restore(&da, "correct horse battery", &mut &file[..], true).unwrap();
        assert_eq!(crate::prekey::theirs_kept(&da), 0);
        let alex = Identity::load_or_create(&da).unwrap();
        say(&link, &alex, &sam_c, "f", t).await;
        assert_eq!(
            read_fs(&link, &sam, &alex_c, &ds).await,
            [("f".into(), true)]
        );
    }

    /// Mailboxes are read in a random order: a later day's item may come
    /// first. The numbers between it and an earlier one read after are
    /// missing all the same (found by the
    /// simulation's `mailboxes` scenario).
    #[test]
    fn an_earlier_item_read_later_leaves_gaps() {
        let d = dir("earlier");
        let mut seen = Seen::load(&d);
        let from = [8u8; 32];
        let h = |seq: u64| Header {
            id: hex(&rand::random::<[u8; 8]>()),
            at: now(),
            offer: Offer {
                what: What::Message,
                name: String::new(),
                size: Some(0),
                resume: false,
                reply_to: None,
            },
            seq,
            stream: "aa".into(),
            timer: 0,
            pad: String::new(),
        };
        seen.note("c:y", &from, &h(9));
        seen.note("c:y", &from, &h(5));
        assert_eq!(seen.take_missing("c:y"), 3);
        // One of them after all, and a repeat: no more missing.
        seen.note("c:y", &from, &h(7));
        seen.note("c:y", &from, &h(5));
        assert_eq!(seen.take_missing("c:y"), 0);
        // Older than the first seen, further back: counted too.
        seen.note("c:y", &from, &h(3));
        assert_eq!(seen.take_missing("c:y"), 1);
    }

    /// The chunks of every item in today's mailbox from `me` to `to`, as
    /// someone keeping a copy would have them.
    async fn copies(link: &Link, me: &Identity, to: &Contact) -> Vec<Vec<Vec<u8>>> {
        let id = mailbox_id(me, &to.key, me.public(), &to.key, epoch(now()));
        let mut b = RawBox::open(link, &id).await.unwrap();
        let mut out = Vec::new();
        for item in b.list().await.unwrap() {
            out.push(b.get(&item).await.unwrap());
        }
        b.close().await;
        out
    }

    #[tokio::test]
    async fn a_one_time_prekey_is_read_once() {
        let link = relay().await;
        let (alex, sam_c, ds, sam, alex_c) = two("fs");
        let t = now();
        // sam checks for mail once, which leaves prekeys for alex.
        assert!(read(&link, &sam, &alex_c, &ds, t).await.is_empty());
        assert_eq!(
            crate::prekey::one_time_kept(&ds, &alex_c.key),
            (crate::prekey::ONE_TIME, 1)
        );
        say(&link, &alex, &sam_c, "for sam only", t).await;
        let copy = copies(&link, &alex, &sam_c).await.remove(0);
        let opens = |d: &Path| match open_first(&sam, &alex_c, d, &copy[0]).unwrap() {
            First::Read {
                prekey, one_time, ..
            } => {
                assert!(prekey && one_time.is_some());
                true
            }
            First::Unknown => false,
            First::Bad | First::Suspect => panic!("damaged"),
        };
        assert!(opens(&ds));
        // The long-term key alone (sam on a device without the prekeys)
        // can't read it.
        assert!(!opens(&dir("fs-elsewhere")));
        let got = collect_at(
            &link,
            &sam,
            &alex_c,
            &ds,
            &mut |_| Ok(Choice::Memory(1 << 20)),
            &mut |_, _| {},
            t,
            &Options::default(),
        )
        .await
        .unwrap();
        assert_eq!(got.len(), 1);
        assert!(got[0].forward_secret);
        assert_eq!(got[0].data.as_deref(), Some(&b"for sam only"[..]));
        // Once read, the prekey is gone: the copy can't be read any more,
        // here either.
        assert!(!opens(&ds));
        let id = mailbox_id(&alex, &sam_c.key, alex.public(), &sam_c.key, epoch(t));
        let mut b = RawBox::open(&link, &id).await.unwrap();
        b.put(&copy).await.unwrap();
        b.close().await;
        assert!(read(&link, &sam, &alex_c, &ds, t).await.is_empty());
    }

    #[tokio::test]
    async fn the_weekly_prekey_when_one_time_ones_run_out() {
        let link = relay().await;
        let (alex, sam_c, ds, sam, alex_c) = two("weekly");
        let t = now();
        read(&link, &sam, &alex_c, &ds, t).await;
        let n = crate::prekey::ONE_TIME + 2;
        for i in 0..n {
            say(&link, &alex, &sam_c, &format!("{i}"), t).await;
        }
        let got = collect_at(
            &link,
            &sam,
            &alex_c,
            &ds,
            &mut |_| Ok(Choice::Memory(1 << 20)),
            &mut |_, _| {},
            t,
            &Options::default(),
        )
        .await
        .unwrap();
        assert_eq!(got.len(), n);
        assert!(got.iter().all(|c| c.forward_secret));
        // Every one-time prekey used and forgotten; the weekly one kept.
        assert_eq!(crate::prekey::one_time_kept(&ds, &alex_c.key), (0, 1));
        // The next check tops them up.
        read(&link, &sam, &alex_c, &ds, t).await;
        assert_eq!(
            crate::prekey::one_time_kept(&ds, &alex_c.key),
            (crate::prekey::ONE_TIME, 1)
        );
    }

    #[tokio::test]
    async fn the_long_term_key_without_prekeys() {
        let link = relay().await;
        // sam has never checked for mail: no prekeys yet.
        let (alex, sam_c, ds, sam, alex_c) = two("no-prekeys");
        let t = now();
        say(&link, &alex, &sam_c, "still arrives", t).await;
        let got = collect_at(
            &link,
            &sam,
            &alex_c,
            &ds,
            &mut |_| Ok(Choice::Memory(1 << 20)),
            &mut |_, _| {},
            t,
            &Options::default(),
        )
        .await
        .unwrap();
        assert_eq!(got.len(), 1);
        assert!(!got[0].forward_secret);
    }

    /// Collects with the forward-secrecy flag of each item.
    async fn read_fs(link: &Link, me: &Identity, from: &Contact, d: &Path) -> Vec<(String, bool)> {
        let got = collect(
            link,
            me,
            from,
            d,
            &mut |_| Ok(Choice::Memory(1 << 20)),
            &mut |_, _| {},
        )
        .await
        .unwrap();
        got.iter()
            .map(|c| {
                let text = String::from_utf8(c.data.clone().unwrap()).unwrap();
                (text, c.forward_secret)
            })
            .collect()
    }

    /// Each linked device leaves prekeys of its own, and an item has a
    /// slot for each: forward secret on every device. An item to prekeys
    /// one device had before the other showed up is left for that one.
    #[tokio::test]
    async fn linked_devices_each_have_their_own_prekeys() {
        let link = relay().await;
        let (alex, sam_c, ds, sam, alex_c) = two("linked-prekeys");
        let t = now();
        let sam1 = sam.as_linked();
        read(&link, &sam1, &alex_c, &ds, t).await;
        // alex takes a few of the first device's one-time prekeys, and
        // uses one.
        say(&link, &alex, &sam_c, "a", t).await;
        // sam's second device (copied, not linked from the first).
        let d2 = dir("linked-prekeys-2");
        let sam2 = Identity::from_secret(*sam.secret(), true).in_dir(&d2);
        // Not the second device's to read: left for the first.
        assert!(read(&link, &sam2, &alex_c, &d2, t).await.is_empty());
        assert_eq!(
            read_fs(&link, &sam1, &alex_c, &ds).await,
            [("a".into(), true)]
        );
        // Once alex reads sam's box again, it knows both devices.
        let alex_again = alex.clone().in_dir(&dir("linked-prekeys-alex-2"));
        say(&link, &alex_again, &sam_c, "b", t).await;
        for (me, d) in [(&sam1, &ds), (&sam2, &d2)] {
            assert_eq!(read_fs(&link, me, &alex_c, d).await, [("b".into(), true)]);
        }
        // The copy can't be read with the long-term key alone.
        say(&link, &alex_again, &sam_c, "c", t).await;
        let copy = copies(&link, &alex, &sam_c).await.pop().unwrap();
        assert!(matches!(
            open_first(&sam, &alex_c, &dir("linked-prekeys-elsewhere"), &copy[0]).unwrap(),
            First::Unknown
        ));
    }

    /// While a device just linked hasn't left prekeys, items also have a
    /// slot for the long-term key, so it can read them; once it has, the
    /// first device says so, and they're forward secret again.
    #[tokio::test]
    async fn a_device_being_linked_reads_by_the_long_term_key() {
        let link = relay().await;
        let (alex, sam_c, ds, sam, alex_c) = two("linking");
        let t = now();
        let sam1 = sam.as_linked();
        read(&link, &sam1, &alex_c, &ds, t).await;
        crate::prekey::linking(&ds).unwrap();
        read(&link, &sam1, &alex_c, &ds, t).await;
        say(&link, &alex, &sam_c, "meanwhile", t).await;
        assert_eq!(
            read_fs(&link, &sam1, &alex_c, &ds).await,
            [("meanwhile".into(), false)]
        );
        let d2 = dir("linking-2");
        let sam2 = Identity::from_secret(*sam.secret(), true).in_dir(&d2);
        assert_eq!(
            read_fs(&link, &sam2, &alex_c, &d2).await,
            [("meanwhile".into(), false)]
        );
        // The first device sees the second's prekeys.
        read(&link, &sam1, &alex_c, &ds, t).await;
        let alex_again = alex.clone().in_dir(&dir("linking-alex-2"));
        say(&link, &alex_again, &sam_c, "now", t).await;
        for (me, d) in [(&sam1, &ds), (&sam2, &d2)] {
            assert_eq!(read_fs(&link, me, &alex_c, d).await, [("now".into(), true)]);
        }
    }

    async fn say_checked(
        link: &Link,
        me: &Identity,
        to: &Contact,
        text: &str,
        require_fs: bool,
    ) -> Result<Delivery, String> {
        leave_checked(
            link,
            me,
            to,
            Content::Message(text),
            None,
            require_fs,
            &mut |_, _| {},
        )
        .await
    }

    /// The relay deleting a contact's prekeys doesn't make a sender fall
    /// back to their long-term key: the last weekly one is used until it
    /// expires. Once it has, the sender warns, and `require_fs` refuses.
    #[tokio::test]
    async fn stripped_prekeys_are_not_a_silent_downgrade() {
        let link = relay().await;
        let (alex, sam_c, ds, sam, alex_c) = two("strip");
        let t = now();
        read(&link, &sam, &alex_c, &ds, t).await;
        let d = say_checked(&link, &alex, &sam_c, "one", false)
            .await
            .unwrap();
        assert!(d.forward_secret && d.warning("sam").is_none());
        // The relay empties sam's box; alex has used up the one-time
        // prekeys it took, and reads the box again.
        crate::prekey::strip(&link, &alex, &sam_c.key).await;
        for i in 0..5 {
            let d = say_checked(&link, &alex, &sam_c, &format!("{i}"), true)
                .await
                .unwrap();
            assert!(d.forward_secret, "{i}");
        }
        let got = read_fs(&link, &sam, &alex_c, &ds).await;
        assert_eq!(got.len(), 6);
        assert!(got.iter().all(|(_, fs)| *fs));
        // A week on, with sam not seen since: the prekeys expired.
        crate::prekey::strip(&link, &alex, &sam_c.key).await;
        crate::prekey::expire_theirs(alex.dir().unwrap(), &sam_c.key);
        let e = say_checked(&link, &alex, &sam_c, "secret", true)
            .await
            .unwrap_err();
        assert!(e.contains("forward secret"), "{e}");
        let d = say_checked(&link, &alex, &sam_c, "anyway", false)
            .await
            .unwrap();
        assert!(!d.forward_secret);
        assert_eq!(d.why, Some(crate::prekey::Why::Expired));
        assert!(d.warning("sam").unwrap().contains("over a week"));
        // Only the one sent anyway arrived, and it says so.
        assert_eq!(
            read_fs(&link, &sam, &alex_c, &ds).await,
            [("anyway".into(), false)]
        );
    }

    /// An item only the long-term key opens could have been made by
    /// whoever stole that key. Marked as such at first; refused once the
    /// recipient has had prekeys out for longer than the relay keeps
    /// items.
    #[tokio::test]
    async fn a_long_term_only_item_is_refused_once_prekeys_are_established() {
        let link = relay().await;
        let (alex, sam_c, ds, sam, alex_c) = two("kci");
        let t = now();
        // sam has prekeys out for alex on this relay. On another, alex
        // finds none (as someone holding sam's key would make it).
        read(&link, &sam, &alex_c, &ds, t).await;
        let other = relay().await;
        let alex_elsewhere = alex.clone().in_dir(&dir("kci-alex-2"));
        say(&other, &alex_elsewhere, &sam_c, "who sent this?", t).await;
        let got = collect(
            &other,
            &sam,
            &alex_c,
            &ds,
            &mut |_| Ok(Choice::Memory(1 << 20)),
            &mut |_, _| {},
        )
        .await
        .unwrap();
        // New prekeys: taken, but as from an unverified sender.
        assert_eq!(got.len(), 1);
        assert!(!got[0].sender_verified && !got[0].forward_secret);
        // Through prekeys: verified.
        say(&link, &alex, &sam_c, "hi", t).await;
        let got = collect(
            &link,
            &sam,
            &alex_c,
            &ds,
            &mut |_| Ok(Choice::Memory(1 << 20)),
            &mut |_, _| {},
        )
        .await
        .unwrap();
        assert!(got[0].sender_verified && got[0].forward_secret);
        // Prekeys out for over the relay's keeping time: refused.
        crate::prekey::backdate(&ds, &alex_c.key, 10 * EPOCH);
        let third = relay().await;
        let alex_third = alex.clone().in_dir(&dir("kci-alex-3"));
        say(&third, &alex_third, &sam_c, "forged", t).await;
        let copy = copies(&third, &alex_third, &sam_c).await.remove(0);
        assert!(matches!(
            open_first(&sam, &alex_c, &ds, &copy[0]).unwrap(),
            First::Suspect
        ));
        assert!(read(&third, &sam, &alex_c, &ds, t).await.is_empty());
        // And it's gone, not left to try again.
        assert!(copies(&third, &alex_third, &sam_c).await.is_empty());
    }

    /// Every item's slots take the same room, encrypted: the relay can't
    /// tell how many devices the recipient has, or which kind of slots.
    #[tokio::test]
    async fn the_slots_hide_the_devices() {
        let link = relay().await;
        let (alex, sam_c, ds, sam, alex_c) = two("hide");
        let t = now();
        // No prekeys: a long-term slot.
        say(&link, &alex, &sam_c, "a", t).await;
        let first = copies(&link, &alex, &sam_c).await.remove(0)[0].len();
        read(&link, &sam, &alex_c, &ds, t).await;
        // Two devices with prekeys.
        let d2 = dir("hide-2");
        let sam2 = Identity::from_secret(*sam.secret(), true).in_dir(&d2);
        read(&link, &sam2, &alex_c, &d2, t).await;
        let alex2 = alex.clone().in_dir(&dir("hide-alex-2"));
        say(&link, &alex2, &sam_c, "b", t).await;
        let lens: Vec<usize> = copies(&link, &alex, &sam_c)
            .await
            .iter()
            .map(|c| c[0].len())
            .collect();
        assert_eq!(lens, [first]);
        // The version, the slots, and the header (padded, with the padding
        // length and its tag).
        assert_eq!(first, 1 + SEALED_SLOTS + 256 + 2 + 16);
        // Someone without the pair's secret can't open the slots.
        let copy = copies(&link, &alex, &sam_c).await.remove(0);
        let stranger = Contact {
            name: "x".into(),
            key: *Identity::generate().public(),
        };
        assert!(slots(&sam, &stranger, &copy[0]).is_none());
        assert!(slots(&sam, &alex_c, &copy[0]).is_some());
    }

    /// Unlinking a device: contacts stop sending to it.
    #[tokio::test]
    async fn an_unlinked_device_is_not_sent_to() {
        let link = relay().await;
        let (alex, sam_c, ds, sam, alex_c) = two("unlink");
        let t = now();
        let sam1 = sam.as_linked();
        let d2 = dir("unlink-2");
        let sam2 = Identity::from_secret(*sam.secret(), true).in_dir(&d2);
        read(&link, &sam1, &alex_c, &ds, t).await;
        crate::prekey::linking(&ds).unwrap();
        read(&link, &sam2, &alex_c, &d2, t).await;
        // sam1 learns of sam2 from its prekeys.
        read(&link, &sam1, &alex_c, &ds, t).await;
        let list = crate::prekey::devices(&ds).unwrap();
        assert_eq!(list.len(), 2);
        assert!(list[0].this && !list[1].this);
        let id2 = list[1].id.clone();
        assert!(crate::prekey::remove_device(&ds, &list[0].id[..4]).is_err());
        assert!(crate::prekey::remove_device(&ds, "zz").is_err());
        assert_eq!(crate::prekey::remove_device(&ds, &id2[..6]).unwrap(), id2);
        assert_eq!(crate::prekey::devices(&ds).unwrap().len(), 1);
        // sam1's next check says so; alex reads the box again.
        read(&link, &sam1, &alex_c, &ds, t).await;
        let alex2 = alex.clone().in_dir(&dir("unlink-alex-2"));
        say(&link, &alex2, &sam_c, "only sam1", t).await;
        let copy = copies(&link, &alex, &sam_c).await.pop().unwrap();
        assert!(matches!(
            open_first(&sam2, &alex_c, &d2, &copy[0]).unwrap(),
            First::Unknown
        ));
        assert_eq!(
            read_fs(&link, &sam1, &alex_c, &ds).await,
            [("only sam1".into(), true)]
        );
    }

    #[test]
    fn old_seen_files_still_load() {
        let d = dir("old-seen");
        crate::contacts::write_secret(&d.join("seen.json"), r#"{"abc": 1, "box:def": 2}"#).unwrap();
        let seen = Seen::load(&d);
        assert!(seen.has("abc") && seen.has("box:def"));
    }

    /// Format 5 frames carry their padding inside, and take it off when
    /// opened; format 4 (0.7) frames still open; neither opens as the
    /// other.
    #[test]
    fn item_formats() {
        let key = [9u8; 32];
        let (mut w5, mut r5) = (Frames::of(&key, 5), Frames::of(&key, 5));
        let sealed = w5.seal_padded(&[Kind::Data as u8, 1, 2, 3], 1000);
        assert_eq!(sealed.len(), 4 + 1000 + 2 + 16);
        assert_eq!(r5.open(&sealed).unwrap(), vec![Kind::Data as u8, 1, 2, 3]);
        let (mut w4, mut r4) = (Frames::of(&key, 4), Frames::of(&key, 4));
        let old = w4.seal(&[Kind::End as u8, 7]);
        assert_eq!(r4.open(&old).unwrap(), vec![Kind::End as u8, 7]);
        assert!(Frames::of(&key, 5).open(&old).is_none());
        assert!(Frames::of(&key, 4).open(&sealed).is_none());
    }
}
