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
//!   of their devices hasn't (see [`crate::prekey`]).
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
//! An item's first chunk: a version byte, the number of slots, each slot
//! (a byte saying which kind, [`LONG_TERM`] or [`PREKEY`], its length, and
//! for a prekey its ID, the sender's fresh X25519 key and the ML-KEM
//! ciphertext, all in the Noise prologue, then the Noise message), then
//! the header, encrypted with the content key (XChaCha20-Poly1305, nonce
//! 0). Each later chunk is encrypted the same way, numbered from 1.

use std::collections::HashMap;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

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
const PROLOGUE: &[u8] = b"cloak-send mailbox v3";
/// The item format.
const VERSION: u8 = 3;
/// What the content key encrypts is bound to.
const ITEM_AAD: &[u8] = b"cloak-send item v3";
/// A slot to the recipient's long-term key alone: no forward secrecy.
const LONG_TERM: u8 = 1;
/// A slot to one of the recipient's prekeys (and their long-term key).
const PREKEY: u8 = 2;
/// Most slots in an item.
const SLOTS_MAX: usize = crate::prekey::DEVICES_MAX + 1;
/// Room for the header, Noise's overhead and the checksum in an item.
const OVERHEAD: u64 = 64 * 1024;
/// Largest content an item can carry.
pub const CONTENT_MAX: u64 = relay::ITEM_MAX - OVERHEAD - (relay::ITEM_MAX / FRAME_MAX as u64) * 17;

/// Whether `id` can name an item: letters and digits, up to 64.
pub fn valid_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= 64 && id.bytes().all(|b| b.is_ascii_alphanumeric())
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub(crate) fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// How far off a clock may be, or how long an upload may take, around the
/// change of day: readers check the next day's mailbox this early, and keep
/// checking the last day's this long after it ends.
pub(crate) const SLACK: u64 = 2 * 3600;

/// The mailbox for items from `from` to `to` on epoch `day`; `me` is one
/// of the two.
fn mailbox_id(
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

/// When a watcher on epoch `day`'s mailbox moves on to the next day's: a
/// little after midnight, at random, so not every watcher at once.
fn rollover(day: u64) -> u64 {
    (day + 1) * EPOCH + rand::random_range(0..600)
}

/// A short random pause between checking one mailbox and the next, so the
/// relay doesn't see all of one person's mailboxes opened in one burst.
pub async fn gap() {
    let ms = rand::random_range(200..1500);
    tokio::time::sleep(std::time::Duration::from_millis(ms)).await;
}

/// Puts `list` in a random order (which mailboxes to check first).
pub fn shuffle<T>(list: &mut [T]) {
    use rand::seq::SliceRandom;
    list.shuffle(&mut rand::rng());
}

/// What a mailbox item says about itself (encrypted, like the rest).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Header {
    /// Random: recognizes an item handed over twice.
    pub id: String,
    /// When it was sent (Unix seconds, by the sender's clock).
    pub at: u64,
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
        sent.stream = hex(&rand::random::<[u8; 8]>());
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
    Source(&'a Source),
    Message(&'a str),
    /// A group's state and the sender's key for it (see [`crate::group`]).
    Group(&'a [u8]),
    /// A reaction (see [`crate::reaction`]).
    Reaction(&'a crate::reaction::Reaction),
    /// A message in reply to another one (its ID), for a thread.
    Reply(&'a str, &'a str),
    /// A change of the disappearing-messages timer (see [`set_timer`]).
    Timer(&'a crate::timer::Setting),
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

impl Mailbox {
    async fn open(link: &Link, id: &str) -> Result<Mailbox, String> {
        let ws = net::connect_mailbox(&link.relay, &link.route, id)
            .await
            .map_err(|e| e.to_string())?;
        Ok(Mailbox { ws })
    }

    async fn command(&mut self, op: &str, item: &str) -> Result<(), String> {
        let text = serde_json::json!({ "op": op, "id": item }).to_string();
        self.ws.send(Message::text(text)).await.map_err(ws_error)
    }

    /// The next reply.
    async fn reply(&mut self) -> Result<Reply, String> {
        loop {
            match self.ws.next().await {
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
        self.ws.send(Message::binary(frame)).await.map_err(ws_error)
    }

    /// The next chunk of an item being fetched, or None at its end.
    async fn next_chunk(&mut self) -> Result<Option<Vec<u8>>, String> {
        loop {
            match self.ws.next().await {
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
}

impl Frames {
    fn new(key: &[u8; 32]) -> Frames {
        Frames {
            cipher: XChaCha20Poly1305::new(key.into()),
            n: 0,
        }
    }

    fn nonce(&mut self) -> XNonce {
        let mut nonce = [0u8; 24];
        nonce[16..].copy_from_slice(&self.n.to_be_bytes());
        self.n += 1;
        nonce.into()
    }

    fn seal(&mut self, plain: &[u8]) -> Vec<u8> {
        let nonce = self.nonce();
        self.cipher
            .encrypt(
                &nonce,
                Payload {
                    msg: plain,
                    aad: ITEM_AAD,
                },
            )
            .expect("encrypts")
    }

    fn open(&mut self, sealed: &[u8]) -> Option<Vec<u8>> {
        let nonce = self.nonce();
        self.cipher
            .decrypt(
                &nonce,
                Payload {
                    msg: sealed,
                    aad: ITEM_AAD,
                },
            )
            .ok()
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
    let len = u16::try_from(body.len()).expect("a slot is small");
    Ok([&[mode][..], &len.to_be_bytes(), &body].concat())
}

/// Leaves `content` in `to`'s mailbox. Fails if it's larger than
/// [`CONTENT_MAX`] (that needs a live transfer).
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
    put(link, me, to, content, id, now(), progress).await
}

/// Leaves an item as if at time `at` (in that day's mailbox).
async fn put(
    link: &Link,
    me: &Identity,
    to: &Contact,
    content: Content<'_>,
    id: Option<&str>,
    at: u64,
    progress: Progress<'_>,
) -> Result<(), String> {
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
        None => hex(&rand::random::<[u8; 16]>()),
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
    let content_key: [u8; 32] = rand::random();
    let mut slots = Vec::new();
    let mut long_term = targets.long_term;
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
            None => long_term = true,
        }
    }
    if long_term || slots.is_empty() {
        slots.push(slot(me, &to.key, LONG_TERM, &[], None, &content_key)?);
    }
    let mut frames = Frames::new(&content_key);
    let mut first = vec![VERSION, slots.len() as u8];
    first.extend(slots.concat());
    first.extend(frames.seal(&header_json));

    let item: [u8; 16] = rand::random();
    let item_hex = hex(&item);
    let name = mailbox_id(me, &to.key, me.public(), &to.key, epoch(at));
    let mut mailbox = Mailbox::open(link, &name).await?;
    mailbox.call("put", &item_hex).await?;
    mailbox.chunk(&item, &first).await?;

    let mut plain = vec![0u8; FRAME_MAX + 1];
    let mut hash = Sha256::new();
    let mut sent = 0u64;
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
        mailbox
            .chunk(&item, &frames.seal(&plain[..1 + got]))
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
    // Zeros up to a Padmé size, so the relay can't tell a reaction from a
    // message, or one file from another of nearly the same size.
    let mut padding = crate::pad::item_size(sent, CONTENT_MAX) - sent;
    while padding > 0 {
        let n = padding.min(FRAME_MAX as u64) as usize;
        let mut frame = vec![0u8; 1 + n];
        frame[0] = Kind::Pad as u8;
        mailbox.chunk(&item, &frames.seal(&frame)).await?;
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
    Ok(())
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
        let item: [u8; 16] = rand::random();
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
/// Waits on an optional watcher: without one, a while (to try opening one
/// again).
pub(crate) async fn changed(watcher: &mut Option<Watcher>, limit: std::time::Duration) -> bool {
    match watcher {
        Some(w) => w.changed(limit).await,
        None => {
            let secs = rand::random_range(20..40);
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
    RECHECK.mul_f64(rand::random_range(0.75..1.25))
}

/// Watches a mailbox: today's (see [`EPOCH`]). After midnight it closes,
/// like a dropped connection: collect, then open a new one, on the new
/// day's.
pub struct Watcher {
    ws: Option<Ws>,
    /// When to move on to the next day's mailbox (Unix seconds).
    until: u64,
}

impl Watcher {
    pub async fn open(link: &Link, me: &Identity, from: &Contact) -> Result<Watcher, String> {
        let day = epoch(now());
        let id = mailbox_id(me, &from.key, &from.key, me.public(), day);
        Watcher::watch(link, &id, rollover(day)).await
    }

    /// Watches the mailbox with this ID (a group's today, from
    /// [`crate::group::Group::mailbox_id`]).
    pub async fn open_id(link: &Link, id: &str) -> Result<Watcher, String> {
        Watcher::watch(link, id, rollover(epoch(now()))).await
    }

    async fn watch(link: &Link, id: &str, until: u64) -> Result<Watcher, String> {
        let ws = net::watch_mailbox(&link.relay, &link.route, id)
            .await
            .map_err(|e| e.to_string())?;
        Ok(Watcher {
            ws: Some(ws),
            until,
        })
    }

    /// Whether it's still connected and on today's mailbox (else open a
    /// new one).
    pub fn is_open(&self) -> bool {
        self.ws.is_some() && now() < self.until
    }

    /// Waits until something may have arrived (then collect), at most
    /// `limit`. False if the connection ended, or the day did: collect,
    /// then open a new one.
    pub async fn changed(&mut self, limit: std::time::Duration) -> bool {
        let left = std::time::Duration::from_secs(self.until.saturating_sub(now()));
        let Some(ws) = self.ws.as_mut().filter(|_| !left.is_zero()) else {
            self.ws = None;
            return false;
        };
        let rolls = left < limit;
        let deadline = tokio::time::sleep(limit.min(left));
        tokio::pin!(deadline);
        let mut ping = tokio::time::interval(std::time::Duration::from_secs(45));
        ping.tick().await;
        loop {
            tokio::select! {
                () = &mut deadline => {
                    if rolls {
                        break;
                    }
                    return true;
                }
                _ = ping.tick() => {
                    if ws.send(Message::Ping(Vec::new().into())).await.is_err() {
                        break;
                    }
                }
                msg = ws.next() => match msg {
                    Some(Ok(Message::Text(_))) => return true,
                    Some(Ok(Message::Close(_))) | Some(Err(_)) | None => break,
                    Some(Ok(_)) => {}
                },
            }
        }
        self.ws = None;
        false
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
    pub header: Header,
    /// Where it was saved ([`Choice::Save`]).
    pub saved: Option<Target>,
    /// Its content ([`Choice::Memory`]).
    pub data: Option<Vec<u8>>,
    /// Sent to your prekeys only: forward secret, and post-quantum. False
    /// when it could be read with your long-term key alone (it had a slot
    /// for it).
    pub forward_secret: bool,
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
/// devices), and each side shows it (see [`crate::timer`]). `dir` is the
/// contacts folder.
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
    crate::timer::set(dir, &scope, secs, now());
    let setting = crate::timer::Setting { secs, scope: None };
    leave(link, &me, to, Content::Timer(&setting), &mut |_, _| {}).await?;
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
        Seen { path, file }
    }

    pub(crate) fn has(&self, id: &str) -> bool {
        self.file.ids.contains_key(id)
    }

    pub(crate) fn add(&mut self, id: &str) -> Result<(), String> {
        let limit = now().saturating_sub(relay::KEEP.as_secs() + 86_400);
        self.file.ids.retain(|_, &mut at| at > limit);
        self.file.ids.insert(id.to_string(), now());
        self.save()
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
    /// than this side (a new device), or expired.
    pub(crate) fn note(&mut self, scope: &str, sender: &PublicKey, header: &Header) {
        let stream_ok = !header.stream.is_empty()
            && header.stream.len() <= 32
            && header.stream.bytes().all(|b| b.is_ascii_alphanumeric());
        if header.seq == 0 || !stream_ok {
            return;
        }
        let t = now();
        let f = &mut self.file;
        f.streams.retain(|_, s| s.at + STREAM_KEEP > t);
        let key = format!("{scope}/{}/{}", hex(sender), header.stream);
        let n = header.seq;
        let Some(s) = f.streams.get_mut(&key) else {
            f.streams.insert(
                key,
                Stream {
                    top: n,
                    gaps: Default::default(),
                    at: t,
                },
            );
            let _ = self.save();
            return;
        };
        let missing = f.missing.entry(scope.to_string()).or_insert(0);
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
        } else {
            return;
        }
        s.at = t;
        if f.missing.get(scope) == Some(&0) {
            f.missing.remove(scope);
        }
        if let Err(e) = self.save() {
            tracing::warn!("{e}");
        }
    }

    /// How many items in `scope` were found missing since last asked.
    pub(crate) fn take_missing(&mut self, scope: &str) -> u64 {
        let n = self.file.missing.remove(scope).unwrap_or(0);
        if n > 0 {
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
/// returned too, to be shown ([`crate::timer::notice`]).
pub async fn collect(
    link: &Link,
    me: &Identity,
    from: &Contact,
    dir: &Path,
    choose: &mut (dyn FnMut(&Header) -> Result<Choice, String> + Send),
    progress: Progress<'_>,
) -> Result<Vec<Collected>, String> {
    collect_at(link, me, from, dir, choose, progress, now()).await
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

/// Collects as if at time `at`: every day's mailbox that may still hold
/// something, in a random order, except those done with.
async fn collect_at(
    link: &Link,
    me: &Identity,
    from: &Contact,
    dir: &Path,
    choose: &mut (dyn FnMut(&Header) -> Result<Choice, String> + Send),
    progress: Progress<'_>,
    at: u64,
) -> Result<Vec<Collected>, String> {
    // Your prekeys for them, kept up to date as you collect.
    if let Err(e) = crate::prekey::refresh(link, me, from, dir).await {
        tracing::warn!("prekeys for {}: {e}", from.name);
    }
    let mut seen = Seen::load(dir);
    let mut boxes: Vec<(u64, String)> = days(at)
        .map(|day| {
            let id = mailbox_id(me, &from.key, &from.key, me.public(), day);
            (day, id)
        })
        .filter(|(_, id)| !seen.has(&format!("done:{id}")))
        .collect();
    shuffle(&mut boxes);
    let mut collected = Vec::new();
    for (day, id) in boxes {
        match collect_box(
            link,
            me,
            from,
            &id,
            dir,
            &mut seen,
            choose,
            progress,
            &mut collected,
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
                if linked {
                    seen.add(&had(&item.id))?;
                } else {
                    mailbox.call("delete", &item.id).await?;
                }
                collected.push(*c);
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
    /// Not from them, or damaged.
    Bad,
}

/// A slot: its kind and body.
type Slot<'a> = (u8, &'a [u8]);

/// The slots in an item's first chunk, and what follows them.
fn slots(chunk: &[u8]) -> Option<(Vec<Slot<'_>>, &[u8])> {
    let (&version, rest) = chunk.split_first()?;
    let (&n, mut rest) = rest.split_first()?;
    if version != VERSION || n == 0 || n as usize > SLOTS_MAX {
        return None;
    }
    let mut out = Vec::new();
    for _ in 0..n {
        let (&mode, r) = rest.split_first()?;
        let len = u16::from_be_bytes(r.get(..2)?.try_into().ok()?) as usize;
        let body = r.get(2..2 + len)?;
        out.push((mode, body));
        rest = &r[2 + len..];
    }
    Some((out, rest))
}

/// Opens the first chunk of an item from `from`, with the prekeys kept in
/// `dir`: through a slot for one of them if there is one, else the slot
/// for the long-term key.
pub(crate) fn open_first(
    me: &Identity,
    from: &Contact,
    dir: &Path,
    chunk: &[u8],
) -> Result<First, String> {
    use crate::prekey::{Found, PREFIX};
    let Some((slots, header)) = slots(chunk) else {
        return Ok(First::Bad);
    };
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
    let mut frames = Frames::new(&key);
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
                prekey && !long_term,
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
    forward_secret: bool,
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
    // A timer change is always taken (see [`collect`]).
    let chosen = if header.offer.what == What::Timer {
        Ok(Choice::Memory(4096))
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
        )
        .await
        .unwrap();
        got.iter()
            .map(|c| String::from_utf8(c.data.clone().unwrap()).unwrap())
            .collect()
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
        // Reported, then here after all: not counted again.
        again.note("c:x", &from, &h(7, "aa"));
        assert_eq!(again.take_missing("c:x"), 0);
        // A huge jump is counted, without remembering every number.
        again.note("c:x", &from, &h(1_000_000, "aa"));
        assert_eq!(again.take_missing("c:x"), 1_000_000 - 9);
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
            First::Bad => panic!("damaged"),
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

    #[test]
    fn old_seen_files_still_load() {
        let d = dir("old-seen");
        crate::contacts::write_secret(&d.join("seen.json"), r#"{"abc": 1, "box:def": 2}"#).unwrap();
        let seen = Seen::load(&d);
        assert!(seen.has("abc") && seen.has("box:def"));
    }
}
