//! Offline delivery: leave files and messages for a contact in a mailbox
//! on the relay, for them to collect when they're next online.
//!
//! - Each direction between two contacts has its own mailbox, named by a
//!   hash of their X25519 shared secret and both keys: only the two of
//!   them can find it, and the name says nothing about who they are.
//! - Each item is a one-way Noise `K` handshake message from the sender's
//!   key to the recipient's (which authenticates the sender, and only the
//!   recipient can read), carrying a [`Header`], then encrypted chunks and
//!   a SHA-256 checksum of the content, as in a live transfer.
//! - Best effort: a full mailbox, or a relay out of room, drops the oldest
//!   items first (see [`relay`]).
//! - The relay keeps items for [`relay::KEEP`]; the recipient deletes each
//!   one once it's saved, and remembers the ones it has seen, so a relay
//!   can't hand the same item over twice.
//!
//! Unlike a live transfer, an item has no forward secrecy: whoever later
//! gets the recipient's private key (and kept the ciphertext) can read it.

use std::collections::HashMap;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use futures_util::{SinkExt, StreamExt};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio_tungstenite::tungstenite::Message;

use crate::Link;
use crate::contacts::{Contact, Identity, PublicKey};
use crate::net::{self, Ws};
use crate::relay;
use crate::session::{FRAME_MAX, Kind};
use crate::transfer::{self, Offer, Progress, Sink, Source, Target, What};

const ONE_WAY: &str = "Noise_K_25519_ChaChaPoly_SHA256";
const PROLOGUE: &[u8] = b"cloak-send mailbox v1";
/// A Noise message, at most.
const NOISE_MAX: usize = 65_535;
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

/// The mailbox for items from `from` to `to`; `me` is one of the two.
fn mailbox_id(me: &Identity, other: &PublicKey, from: &PublicKey, to: &PublicKey) -> String {
    let secret = x25519_dalek::StaticSecret::from(*me.secret());
    let shared = secret.diffie_hellman(&x25519_dalek::PublicKey::from(*other));
    hex(&Sha256::new()
        .chain_update(b"cloak-send mailbox")
        .chain_update(shared.as_bytes())
        .chain_update(from)
        .chain_update(to)
        .finalize())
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
    /// Rounds the header's size up (see [`crate::pad`]).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub pad: String,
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
        };
    if offer.size.is_some_and(|s| s > CONTENT_MAX) {
        return Err(too_big());
    }
    let id = match id {
        Some(id) if valid_id(id) => id.to_string(),
        Some(_) => return Err("an item ID is letters and digits, up to 64".into()),
        None => hex(&rand::random::<[u8; 16]>()),
    };
    let header = Header {
        id,
        at: now(),
        offer,
        pad: String::new(),
    };
    let total = header.offer.size;
    let mut noise = snow::Builder::new(ONE_WAY.parse().expect("valid Noise name"))
        .local_private_key(me.secret())
        .and_then(|b| b.remote_public_key(&to.key))
        .and_then(|b| b.prologue(PROLOGUE))
        .and_then(|b| b.build_initiator())
        .map_err(noise_error)?;
    let mut out = vec![0u8; NOISE_MAX];
    let header_json = header.to_padded_json();
    if header_json.len() > 4352 {
        return Err("the name is too long".into());
    }
    let n = noise
        .write_message(&header_json, &mut out)
        .map_err(noise_error)?;
    let mut noise = noise.into_transport_mode().map_err(noise_error)?;

    let item: [u8; 16] = rand::random();
    let item_hex = hex(&item);
    let mut mailbox = Mailbox::open(link, &mailbox_id(me, &to.key, me.public(), &to.key)).await?;
    mailbox.call("put", &item_hex).await?;
    mailbox.chunk(&item, &out[..n]).await?;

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
        let n = noise
            .write_message(&plain[..1 + got], &mut out)
            .map_err(noise_error)?;
        mailbox.chunk(&item, &out[..n]).await?;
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
        let w = noise.write_message(&frame, &mut out).map_err(noise_error)?;
        mailbox.chunk(&item, &out[..w]).await?;
        padding -= n as u64;
    }
    let mut end = vec![Kind::End as u8];
    end.extend_from_slice(&hash.finalize());
    let n = noise.write_message(&end, &mut out).map_err(noise_error)?;
    mailbox.chunk(&item, &out[..n]).await?;
    mailbox.call("end", &item_hex).await?;
    mailbox.close().await;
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
        let item_hex = hex(&item);
        self.0.call("put", &item_hex).await?;
        for c in chunks {
            self.0.chunk(&item, c).await?;
        }
        self.0.call("end", &item_hex).await?;
        Ok(item_hex)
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
            tokio::time::sleep(std::time::Duration::from_secs(30)).await;
            false
        }
    }
}

/// How long to wait on a watcher before checking anyway.
pub const RECHECK: std::time::Duration = std::time::Duration::from_secs(600);

pub struct Watcher {
    ws: Option<Ws>,
}

impl Watcher {
    pub async fn open(link: &Link, me: &Identity, from: &Contact) -> Result<Watcher, String> {
        Watcher::open_id(link, &mailbox_id(me, &from.key, &from.key, me.public())).await
    }

    /// Watches the mailbox with this ID (a group's).
    pub async fn open_id(link: &Link, id: &str) -> Result<Watcher, String> {
        let ws = net::watch_mailbox(&link.relay, &link.route, id)
            .await
            .map_err(|e| e.to_string())?;
        Ok(Watcher { ws: Some(ws) })
    }

    /// Whether it's still connected (else open a new one).
    pub fn is_open(&self) -> bool {
        self.ws.is_some()
    }

    /// Waits until something may have arrived (then collect), at most
    /// `limit`. False if the connection ended: collect, then open a new
    /// one.
    pub async fn changed(&mut self, limit: std::time::Duration) -> bool {
        let Some(ws) = self.ws.as_mut() else {
            return false;
        };
        let deadline = tokio::time::sleep(limit);
        tokio::pin!(deadline);
        let mut ping = tokio::time::interval(std::time::Duration::from_secs(45));
        ping.tick().await;
        loop {
            tokio::select! {
                () = &mut deadline => return true,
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
}

/// The item IDs this side has already collected, kept in `seen.json`.
pub(crate) struct Seen {
    path: std::path::PathBuf,
    ids: HashMap<String, u64>,
}

impl Seen {
    pub(crate) fn load(dir: &Path) -> Seen {
        let path = dir.join("seen.json");
        let ids = crate::contacts::read_secret(&path)
            .ok()
            .and_then(|t| serde_json::from_str(&t).ok())
            .unwrap_or_default();
        Seen { path, ids }
    }

    pub(crate) fn has(&self, id: &str) -> bool {
        self.ids.contains_key(id)
    }

    pub(crate) fn add(&mut self, id: &str) -> Result<(), String> {
        let limit = now().saturating_sub(relay::KEEP.as_secs() + 86_400);
        self.ids.retain(|_, &mut at| at > limit);
        self.ids.insert(id.to_string(), now());
        crate::contacts::write_secret(&self.path, &serde_json::to_string(&self.ids).expect("json"))
            .map_err(|e| format!("{}: {e}", self.path.display()))
    }
}

/// Collects what `from` left for you, oldest first: `choose` decides what
/// happens to each. `dir` is where the seen items are remembered (the
/// contacts folder).
pub async fn collect(
    link: &Link,
    me: &Identity,
    from: &Contact,
    dir: &Path,
    choose: &mut (dyn FnMut(&Header) -> Result<Choice, String> + Send),
    progress: Progress<'_>,
) -> Result<Vec<Collected>, String> {
    let mut mailbox =
        Mailbox::open(link, &mailbox_id(me, &from.key, &from.key, me.public())).await?;
    let listed = mailbox.call("list", "").await?.items;
    let mut seen = Seen::load(dir);
    let mut collected = Vec::new();
    // Linked devices leave items for each other (they expire on the
    // relay), remembering which they've had.
    let linked = me.linked();
    let had = |id: &str| format!("box:{id}");
    for item in listed {
        if linked && seen.ids.contains_key(&had(&item.id)) {
            continue;
        }
        match fetch(
            &mut mailbox,
            me,
            from,
            &item.id,
            &mut seen,
            choose,
            progress,
        )
        .await?
        {
            Fetched::Got(c) => {
                seen.add(&c.header.id)?;
                if linked {
                    seen.add(&had(&item.id))?;
                } else {
                    mailbox.call("delete", &item.id).await?;
                }
                collected.push(c);
            }
            Fetched::Seen if linked => seen.add(&had(&item.id))?,
            Fetched::Drop | Fetched::Seen => {
                mailbox.call("delete", &item.id).await?;
            }
            Fetched::Leave => {}
        }
    }
    mailbox.close().await;
    Ok(collected)
}

enum Fetched {
    Got(Collected),
    /// Had before (on this device).
    Seen,
    /// Delete it (seen before, unreadable, too old, or discarded).
    Drop,
    Leave,
}

async fn fetch(
    mailbox: &mut Mailbox,
    me: &Identity,
    from: &Contact,
    item: &str,
    seen: &mut Seen,
    choose: &mut (dyn FnMut(&Header) -> Result<Choice, String> + Send),
    progress: Progress<'_>,
) -> Result<Fetched, String> {
    mailbox.command("get", item).await?;
    let Some(first) = mailbox.next_chunk().await? else {
        return Ok(Fetched::Drop);
    };
    // Reads to the end of the item, so the next command starts afresh.
    async fn drain(mailbox: &mut Mailbox) -> Result<(), String> {
        while mailbox.next_chunk().await?.is_some() {}
        Ok(())
    }
    let mut noise = snow::Builder::new(ONE_WAY.parse().expect("valid Noise name"))
        .local_private_key(me.secret())
        .and_then(|b| b.remote_public_key(&from.key))
        .and_then(|b| b.prologue(PROLOGUE))
        .and_then(|b| b.build_responder())
        .map_err(noise_error)?;
    let mut plain = vec![0u8; NOISE_MAX];
    let header = noise
        .read_message(&first, &mut plain)
        .ok()
        .and_then(|n| serde_json::from_slice::<Header>(&plain[..n]).ok());
    let Some(header) = header else {
        // Not from them (only they and you can find this mailbox, so this
        // would be the relay), or damaged.
        tracing::warn!(
            "an unreadable item in the mailbox from {}: deleted",
            from.name
        );
        drain(mailbox).await?;
        return Ok(Fetched::Drop);
    };
    let stale = header.at + relay::KEEP.as_secs() + 86_400 < now();
    if stale {
        drain(mailbox).await?;
        return Ok(Fetched::Drop);
    }
    if seen.ids.contains_key(&header.id) {
        drain(mailbox).await?;
        return Ok(Fetched::Seen);
    }
    let choice = match choose(&header) {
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
    let mut noise = noise.into_transport_mode().map_err(noise_error)?;
    let result = async {
        let mut hash = Sha256::new();
        let mut got = 0u64;
        loop {
            let Some(chunk) = mailbox.next_chunk().await? else {
                return Err("the item ended early".to_string());
            };
            let n = noise
                .read_message(&chunk, &mut plain)
                .map_err(|_| "the item is damaged".to_string())?;
            match plain[..n].split_first() {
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
    Ok(Fetched::Got(Collected {
        header,
        saved: match choice {
            Choice::Save(t) => Some(t),
            _ => None,
        },
        data,
    }))
}
