//! The relay: pairs the two sides of a transfer and passes their
//! (encrypted) messages between them. It never sees a key.
//!
//! The protocol, shared with the hosted relay (`relay-worker/`):
//!
//! - A WebSocket at `/v1/<channel>/send` opens a channel; `409` if it's
//!   taken, so the sender picks another number. A channel is a number
//!   (a code's), or 64 hex digits (two contacts' meeting channel).
//! - A WebSocket at `/v1/<channel>/receive` joins it; `404` if nobody is
//!   sending on it, `409` if someone already joined.
//! - Once both are there, the relay sends each a text message `paired`,
//!   then passes binary messages from one to the other, unchanged.
//! - When one side leaves, the relay closes the other. A channel nobody
//!   joins closes after [`WAIT`].
//!
//! A code's channel can take another receiver when the first one turns
//! out to be the wrong one (a mistyped code, or a stranger trying codes),
//! so nobody can burn a code by joining first. The sender asks for this
//! by opening `/v1/<channel>/send?retry` (cloak 0.8 and later):
//!
//! - Until the sender sends the text [`CONFIRMED`] (once the session is
//!   set up), a receiver that leaves, or the sender's text [`AGAIN`] (the
//!   key exchange failed), makes the relay drop the receiver and send the
//!   sender [`WAITING`]; then the channel takes the next receiver, up to
//!   [`guard::JOINS`] in all. After [`CONFIRMED`], it's as above.
//!
//! Mailboxes, for delivery while the other side is offline
//! (`crate::mailbox`):
//!
//! - A WebSocket at `/v1/box/<id>` (64 hex digits) opens a mailbox. The
//!   client sends commands as JSON text messages, and gets one JSON text
//!   reply to each: `{"ok":true}` or `{"error":"..."}`.
//! - `{"op":"list"}`: replies `{"items":[{"id":ID,"size":N}, ...]}`, the
//!   complete items, oldest first. An item ID is 32 hex digits.
//! - `{"op":"put","id":ID}` starts an item; then binary messages of the
//!   item's ID (16 bytes) followed by a chunk; then `{"op":"end","id":ID}`
//!   completes it. An item over [`ITEM_MAX`], or a mailbox over
//!   [`MAILBOX_MAX`] or [`MAILBOX_ITEMS`], gets an error and is dropped.
//! - `{"op":"get","id":ID}`: the item's chunks as binary messages, in
//!   order, then the reply.
//! - `{"op":"delete","id":ID}`.
//! - Complete items are kept for [`KEEP`], unfinished ones for [`UNFINISHED`].
//! - `/v1/box/<id>?watch` only listens: the relay sends `{"new":true}` on it
//!   each time an item in that mailbox is complete.
//! - Mailboxes are best effort: a full mailbox drops its oldest complete
//!   items to make room for a new one, and when all mailboxes together
//!   (uploads under way included) pass the relay's storage limit, the
//!   biggest mailbox's oldest items are dropped, complete or not.
//!
//! Floods ([`crate::guard`]): nothing is limited per caller, and the relay
//! keeps nothing about callers, not even a hash of their address.
//!
//! - Under load, a WebSocket request without a solved challenge gets
//!   `429`, a challenge in [`guard::CHALLENGE_HEADER`], and the reason as
//!   the body. The client solves it and asks again with
//!   [`guard::POW_HEADER`]. While the relay is calm nothing is asked, so
//!   clients from before 0.8 work unchanged.
//! - `503` to a receiver, the reason as the body: too many channels are
//!   paired.
//! - Each mailbox takes so many items and bytes a minute, from everyone
//!   together (an error reply past it), and each channel passes so many
//!   bytes and lasts so long (then it's closed). See [`guard::Level`].

use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio::time::Instant;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::handshake::server::{ErrorResponse, Request, Response};
use tokio_tungstenite::tungstenite::http::{HeaderValue, StatusCode};
use tokio_tungstenite::tungstenite::protocol::CloseFrame;
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;

use crate::guard::{self, Bucket, Level};

/// How long a channel waits for the receiver (while the relay is calm:
/// see [`guard::Level::channel_wait`]).
pub const WAIT: Duration = Duration::from_secs(10 * 60);

/// The text message both sides get when the other one is there.
pub const PAIRED: &str = "paired";
/// The text message a sender gets when its channel takes the next
/// receiver (see the module docs).
pub const WAITING: &str = "waiting";
/// The text message a sender sends when the receiver had the wrong code.
pub const AGAIN: &str = "again";
/// The text message a sender sends once the session is set up.
pub const CONFIRMED: &str = "ok";
/// The query a sender opens a channel with to let it take another
/// receiver.
pub const RETRY: &str = "retry";

/// Largest message the relay passes on (a Noise message is at most 64 KiB).
pub const MAX_MESSAGE: usize = 65_535 + 1024;

/// Largest item in a mailbox (its chunks' total size).
pub const ITEM_MAX: u64 = 32 << 20;
/// Most a mailbox holds, in bytes and in items.
pub const MAILBOX_MAX: u64 = 64 << 20;
/// See [`MAILBOX_MAX`].
pub const MAILBOX_ITEMS: usize = 100;
/// Most all of a `cloak relay`'s mailboxes hold together, by default (in
/// memory); past it, the biggest mailbox's oldest items are dropped. The
/// hosted relay's is 4 GB.
pub const STORAGE_MAX: u64 = 1 << 30;
/// How long a mailbox keeps an item.
pub const KEEP: Duration = Duration::from_secs(7 * 24 * 3600);
/// How long an item that's still being uploaded is kept.
pub const UNFINISHED: Duration = Duration::from_secs(3600);
/// How long a new connection has to finish its WebSocket handshake.
pub const HANDSHAKE: Duration = Duration::from_secs(10);
/// Most connections open at once, in all (none are counted by address).
pub const CONNECTIONS: usize = 4096;

/// The reply when a mailbox takes in more than a minute's worth.
pub const MAILBOX_BUSY: &str = "this mailbox is taking in too much right now (the relay limits \
     each one): try again in a minute";
/// The `503` body when too many channels are live.
pub const CHANNELS_BUSY: &str =
    "the relay has too many live transfers right now: try again in a minute";

type Ws = WebSocketStream<Pin<Box<dyn crate::net::Io>>>;

/// Where a WebSocket request wants to go.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// Opens a channel, or leaves items in a mailbox.
    Send,
    /// Joins a channel, or collects from a mailbox.
    Receive,
}

/// `/v1/<channel>/<send|receive>`, after an optional prefix: the channel
/// (a number from 1, or 64 hex digits) and the role.
pub fn parse_path(path: &str) -> Option<(String, Role)> {
    let path = path.split('?').next()?;
    let mut parts = path.trim_end_matches('/').rsplit('/');
    let role = match parts.next()? {
        "send" => Role::Send,
        "receive" => Role::Receive,
        _ => return None,
    };
    let channel = parts.next()?;
    let number = channel.parse::<u32>().is_ok_and(|c| c > 0)
        && !channel.starts_with('0')
        && !channel.starts_with('+');
    let ok = number || is_hex64(channel);
    (ok && parts.next()? == "v1").then(|| (channel.to_string(), role))
}

fn is_hex64(id: &str) -> bool {
    id.len() == 64
        && id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// `/v1/box/<64 hex digits>`, after an optional prefix: the mailbox ID.
pub fn parse_mailbox(path: &str) -> Option<String> {
    let path = path.split('?').next()?;
    let mut parts = path.trim_end_matches('/').rsplit('/');
    let id = parts.next()?;
    (is_hex64(id) && parts.next()? == "box" && parts.next()? == "v1").then(|| id.to_string())
}

/// Whether a request's query has `flag` among its parts.
pub fn has_flag(query: Option<&str>, flag: &str) -> bool {
    query.is_some_and(|q| q.split('&').any(|p| p == flag))
}

/// A channel with its sender waiting or paired.
struct Chan {
    id: u64,
    /// Where a joining receiver is handed to the sender's task.
    joins: mpsc::UnboundedSender<Ws>,
    /// Whether it takes a receiver now.
    open: bool,
    /// Receivers it has taken.
    tries: u32,
}

struct Hub {
    channels: Mutex<HashMap<String, Chan>>,
    mailboxes: Mutex<HashMap<String, Vec<Item>>>,
    /// Woken when an item in that mailbox is complete.
    watchers: Mutex<HashMap<String, Arc<tokio::sync::Notify>>>,
    next_id: AtomicU64,
    tap: Option<Tap>,
    sizes: Option<Sizes>,
    storage_max: u64,
    conns: Conns,
    handshake: Duration,
    guard: Mutex<Guard>,
    started: Instant,
}

/// The flood protection's state (see [`crate::guard`]): nothing in it is
/// about a caller.
struct Guard {
    /// For the challenges' MACs: new each time the relay starts, made
    /// when the first challenge is (so a calm relay draws no randomness).
    key: Option<[u8; 32]>,
    load: guard::Load,
    spent: guard::Spent,
    /// Per mailbox: items and bytes put in, against a minute's allowance.
    buckets: HashMap<String, (Bucket, Bucket)>,
    /// When to sweep drained buckets from `buckets`.
    prune: guard::Prune,
    /// Challenges sent.
    demanded: u64,
}

impl Hub {
    fn new(storage_max: u64) -> Hub {
        Hub {
            channels: Mutex::default(),
            mailboxes: Mutex::default(),
            watchers: Mutex::default(),
            next_id: AtomicU64::new(0),
            tap: None,
            sizes: None,
            storage_max,
            conns: Conns::new(CONNECTIONS),
            handshake: HANDSHAKE,
            guard: Mutex::new(Guard {
                key: None,
                load: guard::Load::new(storage_max),
                spent: guard::Spent::default(),
                buckets: HashMap::new(),
                prune: guard::Prune::with_floor(256),
                demanded: 0,
            }),
            started: Instant::now(),
        }
    }

    /// The relay's clock: milliseconds since it started.
    fn now(&self) -> i64 {
        self.started.elapsed().as_millis() as i64
    }

    fn level(&self) -> Level {
        let now = self.now();
        self.guard.lock().unwrap().load.level(now)
    }

    /// Counts a request arriving and, under load, checks its proof of
    /// work (`header`): the level, or the `429` with a fresh challenge.
    fn admit(&self, header: Option<&str>) -> Result<Level, ErrorResponse> {
        let now = self.now();
        let mut g = self.guard.lock().unwrap();
        let g = &mut *g;
        g.load.arrived(now, 1);
        let level = g.load.level(now);
        if level.bits == 0 {
            return Ok(level);
        }
        let key = *g.key.get_or_insert_with(crate::sim::random);
        match guard::check(&key, header, now, level.bits) {
            Ok(proof) if g.spent.spend(&proof, now) => Ok(level),
            _ => {
                g.demanded += 1;
                let challenge = guard::issue(&key, level.bits, now, crate::sim::random());
                let mut r = refuse(StatusCode::TOO_MANY_REQUESTS, &guard::busy_text(level.bits));
                if let Ok(v) = HeaderValue::from_str(&challenge) {
                    r.headers_mut().insert(guard::CHALLENGE_HEADER, v);
                }
                Err(r)
            }
        }
    }

    /// Counts a new pairing, if there's room for one at `level`.
    fn pairing(&self, level: Level) -> bool {
        let mut g = self.guard.lock().unwrap();
        if g.load.channels >= level.channels() {
            return false;
        }
        g.load.channels += 1;
        true
    }

    /// A pairing (counted by [`Hub::pairing`]) ended.
    fn unpaired(&self) {
        let mut g = self.guard.lock().unwrap();
        g.load.channels = g.load.channels.saturating_sub(1);
    }

    /// Counts `n` bytes passed on.
    fn passed(&self, n: u64) {
        let now = self.now();
        self.guard.lock().unwrap().load.passed(now, n);
    }

    /// Takes `amount` of mailbox `id`'s minute (items, or bytes with
    /// `!item`); false if it's used up.
    fn take(&self, id: &str, item: bool, amount: f64, level: Level) -> bool {
        let now = self.now();
        let mut g = self.guard.lock().unwrap();
        if g.prune.due(g.buckets.len()) {
            g.buckets.retain(|_, (items, bytes)| {
                !items.empty(now, level.mailbox_items()) || !bytes.empty(now, level.mailbox_bytes())
            });
            let left = g.buckets.len();
            g.prune.swept(left);
        }
        let (items, bytes) = g.buckets.entry(id.to_string()).or_default();
        if item {
            items.take(now, amount, level.mailbox_items())
        } else {
            bytes.take(now, amount, level.mailbox_bytes())
        }
    }

    /// Everything the relay holds, as text (for [`Probe`]).
    fn dump(&self) -> String {
        use std::fmt::Write;
        let mut out = String::new();
        for (name, c) in self.channels.lock().unwrap().iter() {
            let _ = writeln!(
                out,
                "channel {name} id {} open {} tries {}",
                c.id, c.open, c.tries
            );
        }
        for (id, items) in self.mailboxes.lock().unwrap().iter() {
            for i in items {
                let _ = writeln!(
                    out,
                    "mailbox {id} item {} size {} done {}",
                    i.id, i.size, i.done
                );
            }
        }
        for id in self.watchers.lock().unwrap().keys() {
            let _ = writeln!(out, "watched {id}");
        }
        let g = self.guard.lock().unwrap();
        for (id, b) in &g.buckets {
            let _ = writeln!(out, "bucket {id} {b:?}");
        }
        let _ = writeln!(
            out,
            "spent {} load {:?} demanded {}",
            g.spent.len(),
            g.load,
            g.demanded
        );
        let _ = writeln!(
            out,
            "connections {}",
            self.conns.open.load(Ordering::Relaxed)
        );
        out
    }
}

/// For simulation tests: a look at what a running relay keeps.
#[doc(hidden)]
#[derive(Clone)]
pub struct Probe(Arc<Hub>);

impl Probe {
    /// Everything the relay holds (channels, mailboxes, per-mailbox counts,
    /// its load), as text.
    pub fn dump(&self) -> String {
        self.0.dump()
    }

    /// How many challenges it has sent.
    pub fn demanded(&self) -> u64 {
        self.0.guard.lock().unwrap().demanded
    }

    /// The difficulty it asks for now.
    pub fn bits(&self) -> u8 {
        self.0.level().bits
    }
}

/// Open connections, to cap them.
struct Conns {
    open: AtomicUsize,
    total: usize,
}

/// One counted connection; uncounted when dropped.
struct ConnSlot<'a> {
    conns: &'a Conns,
}

impl Conns {
    fn new(total: usize) -> Conns {
        Conns {
            open: AtomicUsize::new(0),
            total,
        }
    }

    /// A slot for a connection, or `None` if the relay has all it takes.
    fn take(&self) -> Option<ConnSlot<'_>> {
        let mut n = self.open.load(Ordering::Acquire);
        loop {
            if n >= self.total {
                return None;
            }
            match self
                .open
                .compare_exchange(n, n + 1, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return Some(ConnSlot { conns: self }),
                Err(now) => n = now,
            }
        }
    }
}

impl Drop for ConnSlot<'_> {
    fn drop(&mut self) {
        self.conns.open.fetch_sub(1, Ordering::AcqRel);
    }
}

/// An item in a mailbox.
struct Item {
    id: String,
    chunks: Vec<Vec<u8>>,
    size: u64,
    done: bool,
    created: tokio::time::Instant,
}

/// For tests: a copy of every message the relay passes on.
#[doc(hidden)]
pub type Tap = Arc<Mutex<Vec<u8>>>;

/// For tests: the size of every message passed between two sides.
#[doc(hidden)]
pub type Sizes = Arc<Mutex<Vec<usize>>>;

/// Runs a relay on `listener` (plain WebSockets: put a TLS proxy in front
/// of it for `wss://`).
pub async fn serve(listener: TcpListener) -> io::Result<()> {
    serve_with(listener, STORAGE_MAX).await
}

/// Like [`serve`], keeping at most `storage_max` bytes in mailboxes.
pub async fn serve_with(listener: TcpListener, storage_max: u64) -> io::Result<()> {
    accept(listener, Arc::new(Hub::new(storage_max))).await
}

#[doc(hidden)]
pub async fn serve_tapped(listener: TcpListener, tap: Option<Tap>) -> io::Result<()> {
    let hub = Hub {
        tap,
        ..Hub::new(STORAGE_MAX)
    };
    accept(listener, Arc::new(hub)).await
}

#[doc(hidden)]
pub async fn serve_measured(listener: TcpListener, sizes: Sizes) -> io::Result<()> {
    let hub = Hub {
        sizes: Some(sizes),
        ..Hub::new(STORAGE_MAX)
    };
    accept(listener, Arc::new(hub)).await
}

async fn accept(listener: TcpListener, hub: Arc<Hub>) -> io::Result<()> {
    let next = || async {
        let (stream, peer) = listener.accept().await?;
        let _ = stream.set_nodelay(true);
        Ok((Box::pin(stream) as Pin<Box<dyn crate::net::Io>>, peer))
    };
    accept_from(next, hub).await
}

/// For simulation tests: a relay on the connections `next` accepts.
#[doc(hidden)]
pub async fn serve_from<F, Fut>(next: F, storage_max: u64) -> io::Result<()>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = io::Result<(Pin<Box<dyn crate::net::Io>>, SocketAddr)>>,
{
    serve_probed(next, storage_max, |_| {}).await
}

/// Like [`serve_from`], handing `seen` a [`Probe`] on the relay first.
#[doc(hidden)]
pub async fn serve_probed<F, Fut>(
    next: F,
    storage_max: u64,
    seen: impl FnOnce(Probe),
) -> io::Result<()>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = io::Result<(Pin<Box<dyn crate::net::Io>>, SocketAddr)>>,
{
    let hub = Arc::new(Hub::new(storage_max));
    seen(Probe(hub.clone()));
    accept_from(next, hub).await
}

async fn accept_from<F, Fut>(mut next: F, hub: Arc<Hub>) -> io::Result<()>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = io::Result<(Pin<Box<dyn crate::net::Io>>, SocketAddr)>>,
{
    loop {
        // Where it came from is neither kept nor logged.
        let (stream, _) = next().await?;
        let hub = hub.clone();
        tokio::spawn(async move {
            // Over the cap: closed at once, before reading anything.
            let Some(_slot) = hub.conns.take() else {
                tracing::debug!("too many connections");
                return;
            };
            if let Err(e) = connection(&hub, stream).await {
                tracing::debug!("a connection ended: {e}");
            }
        });
    }
}

fn refuse(status: StatusCode, text: &str) -> ErrorResponse {
    let mut r = ErrorResponse::new(Some(text.to_string()));
    *r.status_mut() = status;
    r
}

fn closing(reason: &str) -> Option<CloseFrame> {
    Some(CloseFrame {
        code: CloseCode::Normal,
        reason: reason.into(),
    })
}

/// A channel's allowance, fixed when it opens.
struct Meter {
    /// Bytes it may still pass.
    left: u64,
    /// When it's closed.
    ends: Instant,
}

/// What the handshake decided.
enum Plan {
    /// A new channel, waiting for its receiver.
    Open {
        channel: String,
        id: u64,
        joins: mpsc::UnboundedReceiver<Ws>,
        level: Level,
        retry: bool,
    },
    /// A receiver for the sender of `channel`.
    Join {
        channel: String,
        id: u64,
        to: mpsc::UnboundedSender<Ws>,
    },
    Mailbox(String),
    Watch(String),
}

async fn connection(hub: &Hub, stream: Pin<Box<dyn crate::net::Io>>) -> io::Result<()> {
    let mut plan = None;
    let callback = |req: &Request, resp: Response| -> Result<Response, ErrorResponse> {
        let path = req.uri().path();
        let mailbox = parse_mailbox(path);
        let channel = parse_path(path);
        if mailbox.is_none() && channel.is_none() {
            return Err(refuse(
                StatusCode::BAD_REQUEST,
                "use /v1/<channel>/send, /v1/<channel>/receive or /v1/box/<id>",
            ));
        }
        let pow = req
            .headers()
            .get(guard::POW_HEADER)
            .and_then(|v| v.to_str().ok());
        let level = hub.admit(pow)?;
        if let Some(id) = mailbox {
            plan = Some(if req.uri().query() == Some("watch") {
                Plan::Watch(id)
            } else {
                Plan::Mailbox(id)
            });
            return Ok(resp);
        }
        let (channel, role) = channel.expect("checked above");
        let mut channels = hub.channels.lock().unwrap();
        match role {
            Role::Send => {
                if channels.contains_key(&channel) {
                    return Err(refuse(StatusCode::CONFLICT, "channel in use"));
                }
                let (tx, rx) = mpsc::unbounded_channel();
                let id = hub.next_id.fetch_add(1, Ordering::Relaxed);
                channels.insert(
                    channel.clone(),
                    Chan {
                        id,
                        joins: tx,
                        open: true,
                        tries: 0,
                    },
                );
                plan = Some(Plan::Open {
                    channel,
                    id,
                    joins: rx,
                    level,
                    // Without it (a sender from before 0.8, or contacts
                    // meeting): one receiver only.
                    retry: has_flag(req.uri().query(), RETRY),
                });
            }
            Role::Receive => {
                let chan = channels.get_mut(&channel).ok_or_else(|| {
                    refuse(StatusCode::NOT_FOUND, "nobody is sending with that code")
                })?;
                if !chan.open || chan.tries >= guard::JOINS {
                    return Err(refuse(StatusCode::CONFLICT, "channel in use"));
                }
                if !hub.pairing(level) {
                    return Err(refuse(StatusCode::SERVICE_UNAVAILABLE, CHANNELS_BUSY));
                }
                chan.open = false;
                chan.tries += 1;
                plan = Some(Plan::Join {
                    channel,
                    id: chan.id,
                    to: chan.joins.clone(),
                });
            }
        }
        Ok(resp)
    };
    let config = tokio_tungstenite::tungstenite::protocol::WebSocketConfig::default()
        .max_message_size(Some(MAX_MESSAGE))
        .max_frame_size(Some(MAX_MESSAGE));
    // A client that never finishes its handshake doesn't hold a connection.
    let ws = tokio::time::timeout(
        hub.handshake,
        tokio_tungstenite::accept_hdr_async_with_config(stream, callback, Some(config)),
    )
    .await;
    let plan = plan;
    let mut ws = match ws {
        Ok(Ok(ws)) => ws,
        failed => {
            match plan {
                // The handshake failed after the channel was opened, or
                // after a receiver took its place.
                Some(Plan::Open { channel, id, .. }) => forget(hub, &channel, id),
                Some(Plan::Join { channel, id, .. }) => {
                    hub.unpaired();
                    reopen(hub, &channel, id, false);
                }
                _ => {}
            }
            return Err(match failed {
                Ok(Err(e)) => io::Error::other(e),
                _ => io::Error::new(io::ErrorKind::TimedOut, "handshake timed out"),
            });
        }
    };
    match plan {
        Some(Plan::Mailbox(id)) => mailbox(hub, &id, ws).await,
        Some(Plan::Watch(id)) => watch(hub, &id, ws).await,
        Some(Plan::Join { to, .. }) => {
            if let Err(mpsc::error::SendError(mut ws)) = to.send(ws) {
                hub.unpaired();
                let _ = ws.close(None).await;
            }
            Ok(())
        }
        Some(Plan::Open {
            channel,
            id,
            mut joins,
            level,
            retry,
        }) => {
            let wait = Duration::from_millis(level.channel_wait() as u64);
            let mut meter = Meter {
                left: level.channel_bytes(),
                ends: Instant::now() + Duration::from_millis(level.channel_life() as u64),
            };
            let mut until = Instant::now() + wait;
            loop {
                // Wait for the receiver, while noticing if the sender leaves.
                let joined = tokio::select! {
                    r = joins.recv() => r,
                    () = tokio::time::sleep_until(until.min(meter.ends)) => None,
                    () = waiting(&mut ws) => None,
                };
                let Some(other) = joined else {
                    let _ = ws.close(None).await;
                    // A receiver handed over meanwhile was counted.
                    joins.close();
                    while let Ok(mut late) = joins.try_recv() {
                        hub.unpaired();
                        let _ = late.close(None).await;
                    }
                    break;
                };
                let again = pair(hub, &mut ws, other, retry, &mut meter).await;
                hub.unpaired();
                if !again {
                    break;
                }
                // The receiver went before the session was set up: the
                // next one may try, if any tries are left.
                let tries = hub
                    .channels
                    .lock()
                    .unwrap()
                    .get(&channel)
                    .filter(|c| c.id == id)
                    .map_or(guard::JOINS, |c| c.tries);
                if tries >= guard::JOINS {
                    let _ = ws.close(closing("too many tries with this code")).await;
                    break;
                }
                if ws.send(Message::text(WAITING)).await.is_err() {
                    break;
                }
                reopen(hub, &channel, id, true);
                until = Instant::now() + wait;
            }
            forget(hub, &channel, id);
            Ok(())
        }
        None => Ok(()),
    }
}

/// Resolves when a waiting sender closes its side (anything else it
/// sends is dropped, but [`AGAIN`] is answered with [`WAITING`]).
async fn waiting(ws: &mut Ws) {
    while let Some(Ok(m)) = ws.next().await {
        match m {
            Message::Close(_) => break,
            Message::Text(t)
                if t.as_str() == AGAIN && ws.send(Message::text(WAITING)).await.is_err() =>
            {
                break;
            }
            _ => {}
        }
    }
}

fn forget(hub: &Hub, channel: &str, id: u64) {
    let mut channels = hub.channels.lock().unwrap();
    if channels.get(channel).is_some_and(|c| c.id == id) {
        channels.remove(channel);
    }
}

/// Lets channel `id` take a receiver again: after one left (`counted`:
/// its try counts), or failed its handshake (it doesn't).
fn reopen(hub: &Hub, channel: &str, id: u64, counted: bool) {
    let mut channels = hub.channels.lock().unwrap();
    if let Some(c) = channels.get_mut(channel).filter(|c| c.id == id) {
        c.open = true;
        if !counted {
            c.tries = c.tries.saturating_sub(1);
        }
    }
}

fn reply_ok() -> Message {
    Message::text(r#"{"ok":true}"#)
}

fn reply_error(e: &str) -> Message {
    Message::text(serde_json::json!({ "error": e }).to_string())
}

/// Serves a mailbox's commands (see the module docs).
async fn mailbox(hub: &Hub, id: &str, mut ws: Ws) -> io::Result<()> {
    #[derive(serde::Deserialize)]
    struct Command {
        op: String,
        #[serde(default)]
        id: String,
    }
    while let Some(Ok(msg)) = ws.next().await {
        let level = hub.level();
        let replies: Vec<Message> = {
            let mut boxes = hub.mailboxes.lock().unwrap();
            let items = boxes.entry(id.to_string()).or_default();
            items.retain(|i| {
                let age = tokio::time::Instant::now() - i.created;
                if i.done { age < KEEP } else { age < UNFINISHED }
            });
            let replies = match msg {
                Message::Binary(data) => {
                    hub.passed(data.len() as u64);
                    // A chunk of an upload under way counts against the
                    // mailbox's minute; past it, the upload is dropped.
                    let upload = (data.len() >= 16)
                        .then(|| hex(&data[..16]))
                        .filter(|item| items.iter().any(|i| &i.id == item && !i.done));
                    match upload {
                        Some(item) if !hub.take(id, false, (data.len() - 16) as f64, level) => {
                            items.retain(|i| i.id != item);
                            vec![reply_error(MAILBOX_BUSY)]
                        }
                        _ => match chunk(items, &data) {
                            Ok(()) => {
                                evict(&mut boxes, hub.storage_max);
                                vec![]
                            }
                            Err(e) => vec![reply_error(&e)],
                        },
                    }
                }
                Message::Text(text) => match serde_json::from_str::<Command>(&text) {
                    Err(_) => vec![reply_error("bad command")],
                    Ok(c) => {
                        let new = c.op == "put"
                            && valid_item(&c.id)
                            && !items.iter().any(|i| i.id == c.id);
                        if new && !hub.take(id, true, 1.0, level) {
                            vec![reply_error(MAILBOX_BUSY)]
                        } else {
                            let replies = command(items, &c.op, &c.id);
                            if c.op == "end" {
                                evict(&mut boxes, hub.storage_max);
                                if let Some(n) = hub.watchers.lock().unwrap().get(id) {
                                    n.notify_waiters();
                                }
                            }
                            replies
                        }
                    }
                },
                Message::Close(_) => break,
                _ => vec![],
            };
            let stored: u64 = boxes.values().flatten().map(|i| i.size).sum();
            hub.guard.lock().unwrap().load.storage = stored;
            replies
        };
        let out: usize = replies
            .iter()
            .filter(|m| m.is_binary())
            .map(|m| m.len())
            .sum();
        if out > 0 {
            hub.passed(out as u64);
        }
        for r in replies {
            ws.send(r).await.map_err(io::Error::other)?;
        }
    }
    let mut boxes = hub.mailboxes.lock().unwrap();
    if boxes.get(id).is_some_and(|items| items.is_empty()) {
        boxes.remove(id);
    }
    Ok(())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Tells a watcher each time an item in mailbox `id` is complete.
async fn watch(hub: &Hub, id: &str, mut ws: Ws) -> io::Result<()> {
    let notify = hub
        .watchers
        .lock()
        .unwrap()
        .entry(id.to_string())
        .or_default()
        .clone();
    let result = async {
        loop {
            tokio::select! {
                () = notify.notified() => {
                    ws.send(Message::text(r#"{"new":true}"#)).await.map_err(io::Error::other)?;
                }
                msg = ws.next() => match msg {
                    Some(Ok(Message::Close(_))) | Some(Err(_)) | None => return Ok(()),
                    Some(Ok(_)) => {}
                },
            }
        }
    }
    .await;
    drop(notify);
    let mut watchers = hub.watchers.lock().unwrap();
    if watchers.get(id).is_some_and(|n| Arc::strong_count(n) == 1) {
        watchers.remove(id);
    }
    result
}

/// Drops the biggest mailbox's oldest items (complete or not) until all
/// mailboxes together fit in `max`: whoever stores the most loses first.
fn evict(boxes: &mut HashMap<String, Vec<Item>>, max: u64) {
    let size = |items: &Vec<Item>| items.iter().map(|i| i.size).sum::<u64>();
    while boxes.values().map(size).sum::<u64>() > max {
        // Ties go by ID, so the same mailboxes give the same result.
        let Some((_, items)) = boxes
            .iter_mut()
            .filter(|(_, items)| !items.is_empty())
            .max_by(|a, b| size(a.1).cmp(&size(b.1)).then(a.0.cmp(b.0)))
        else {
            return;
        };
        let oldest = (0..items.len()).min_by_key(|&i| items[i].created);
        if let Some(i) = oldest {
            items.remove(i);
        }
    }
}

/// Drops this mailbox's oldest complete items (never `keep`) until `need`
/// more bytes, and one more item with `new_item`, fit. Whether they do.
fn make_room(items: &mut Vec<Item>, need: u64, new_item: bool, keep: &str) -> bool {
    loop {
        let total: u64 = items.iter().map(|i| i.size).sum();
        if (!new_item || items.len() < MAILBOX_ITEMS) && total + need <= MAILBOX_MAX {
            return true;
        }
        let oldest = items
            .iter()
            .filter(|i| i.done && i.id != keep)
            .min_by_key(|i| i.created)
            .map(|i| i.id.clone());
        match oldest {
            Some(id) => items.retain(|i| i.id != id),
            None => return false,
        }
    }
}

fn valid_item(id: &str) -> bool {
    id.len() == 32
        && id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn chunk(items: &mut Vec<Item>, data: &[u8]) -> Result<(), String> {
    if data.len() < 16 {
        return Err("bad chunk".into());
    }
    let id: String = data[..16].iter().map(|b| format!("{b:02x}")).collect();
    let Some(size) = items.iter().find(|i| i.id == id && !i.done).map(|i| i.size) else {
        return Ok(()); // dropped earlier: already answered
    };
    let len = (data.len() - 16) as u64;
    if size + len > ITEM_MAX || !make_room(items, len, false, &id) {
        items.retain(|i| i.id != id);
        return Err("too big for the mailbox".into());
    }
    let item = items.iter_mut().find(|i| i.id == id).expect("still there");
    item.size += len;
    item.chunks.push(data[16..].to_vec());
    Ok(())
}

fn command(items: &mut Vec<Item>, op: &str, id: &str) -> Vec<Message> {
    if op != "list" && !valid_item(id) {
        return vec![reply_error("bad item id")];
    }
    match op {
        "list" => {
            let list: Vec<_> = items
                .iter()
                .filter(|i| i.done)
                .map(|i| serde_json::json!({ "id": i.id, "size": i.size }))
                .collect();
            vec![Message::text(
                serde_json::json!({ "items": list }).to_string(),
            )]
        }
        "put" => {
            if items.iter().any(|i| i.id == id) {
                return vec![reply_error("that item exists")];
            }
            if !make_room(items, 0, true, id) {
                return vec![reply_error("the mailbox is full")];
            }
            items.push(Item {
                id: id.to_string(),
                chunks: Vec::new(),
                size: 0,
                done: false,
                created: tokio::time::Instant::now(),
            });
            vec![reply_ok()]
        }
        "end" => match items.iter_mut().find(|i| i.id == id && !i.done) {
            Some(item) => {
                item.done = true;
                vec![reply_ok()]
            }
            None => vec![reply_error("no such upload")],
        },
        "get" => match items.iter().find(|i| i.id == id && i.done) {
            Some(item) => {
                let mut out: Vec<Message> = item
                    .chunks
                    .iter()
                    .map(|c| Message::binary(c.clone()))
                    .collect();
                out.push(reply_ok());
                out
            }
            None => vec![reply_error("no such item")],
        },
        "delete" => {
            items.retain(|i| i.id != id);
            vec![reply_ok()]
        }
        _ => vec![reply_error("unknown command")],
    }
}

/// Passes messages between sender `a` and receiver `b` until one leaves
/// or the channel's allowance runs out. True if the receiver went before
/// the sender confirmed the session (only on a `retry` channel), so the
/// channel may take another.
async fn pair(hub: &Hub, a: &mut Ws, mut b: Ws, retry: bool, meter: &mut Meter) -> bool {
    let paired = || Message::text(PAIRED);
    if a.send(paired()).await.is_err() {
        let _ = b.close(None).await;
        return false;
    }
    let mut confirmed = !retry;
    if b.send(paired()).await.is_err() {
        let _ = b.close(None).await;
        if !confirmed {
            return true;
        }
        let _ = a.close(None).await;
        return false;
    }
    // (whether to take another receiver, why the channel ends)
    let (again, reason): (bool, Option<&str>) = loop {
        let (msg, from_sender) = tokio::select! {
            m = a.next() => (m, true),
            m = b.next() => (m, false),
            () = tokio::time::sleep_until(meter.ends) => {
                break (false, Some("this transfer reached the relay's time limit"));
            }
        };
        match msg {
            Some(Ok(Message::Binary(data))) => {
                let n = data.len() as u64;
                if n > meter.left {
                    break (false, Some("this transfer reached the relay's size limit"));
                }
                meter.left -= n;
                hub.passed(n);
                if let Some(tap) = &hub.tap {
                    tap.lock().unwrap().extend_from_slice(&data);
                }
                if let Some(sizes) = &hub.sizes {
                    sizes.lock().unwrap().push(data.len());
                }
                let to = if from_sender { &mut b } else { &mut *a };
                if to.send(Message::Binary(data)).await.is_err() {
                    break (from_sender && !confirmed, None);
                }
            }
            Some(Ok(Message::Text(t))) if from_sender && !confirmed => {
                if t.as_str() == CONFIRMED {
                    confirmed = true;
                } else if t.as_str() == AGAIN {
                    break (true, Some("the code didn't match"));
                }
            }
            Some(Ok(Message::Close(_))) | Some(Err(_)) | None => {
                break (!from_sender && !confirmed, None);
            }
            Some(Ok(_)) => {}
        }
    };
    let _ = b.close(reason.and_then(closing)).await;
    if !again {
        let _ = a.close(reason.and_then(closing)).await;
    }
    again
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths() {
        let p = |c: &str, r| Some((c.to_string(), r));
        assert_eq!(parse_path("/v1/7/send"), p("7", Role::Send));
        assert_eq!(parse_path("/v1/123/receive/"), p("123", Role::Receive));
        assert_eq!(parse_path("/relay/v1/7/send?x=1"), p("7", Role::Send));
        // A meeting channel: 64 hex digits.
        let id = "ab".repeat(32);
        assert_eq!(parse_path(&format!("/v1/{id}/send")), p(&id, Role::Send));
        assert_eq!(parse_path(&format!("/v1/{}/send", "AB".repeat(32))), None);
        assert_eq!(parse_path("/v1/abc/send"), None);
        assert_eq!(parse_path("/v1/07/send"), None);
        assert_eq!(parse_path("/v1/0/send"), None);
        assert_eq!(parse_path("/v1/x/send"), None);
        assert_eq!(parse_path("/v2/7/send"), None);
        assert_eq!(parse_path("/v1/7/other"), None);
    }

    fn item(id: &str, size: u64, done: bool, age: u64) -> Item {
        Item {
            id: id.into(),
            chunks: vec![],
            size,
            done,
            created: tokio::time::Instant::now() - Duration::from_secs(age),
        }
    }

    #[test]
    fn a_full_mailbox_drops_its_oldest() {
        let mut items = vec![
            item("old", 30 << 20, true, 30),
            item("mid", 30 << 20, true, 20),
            item("new", 0, false, 0),
        ];
        // 4 MB more doesn't fit in 64 MB: the oldest goes, not the upload.
        assert!(make_room(&mut items, 8 << 20, false, "new"));
        let ids: Vec<_> = items.iter().map(|i| i.id.as_str()).collect();
        assert_eq!(ids, ["mid", "new"]);
        // An upload can't push itself out.
        let mut alone = vec![item("big", 60 << 20, false, 0)];
        assert!(!make_room(&mut alone, 8 << 20, false, "big"));
    }

    #[test]
    fn a_full_relay_drops_from_the_biggest_mailbox() {
        let mut boxes = HashMap::new();
        boxes.insert(
            "a".to_string(),
            vec![
                item("a1", 100, true, 50),
                item("a2", 100, false, 10),
                item("a3", 100, true, 5),
            ],
        );
        boxes.insert("b".to_string(), vec![item("b1", 100, true, 60)]);
        evict(&mut boxes, 250);
        let mut left: Vec<_> = boxes.values().flatten().map(|i| i.id.as_str()).collect();
        left.sort();
        // a is biggest: its oldest go (a1, then the upload a2), not b1,
        // the oldest anywhere.
        assert_eq!(left, ["a3", "b1"]);
    }

    #[test]
    fn mailbox_paths() {
        let id = "ab".repeat(32);
        assert_eq!(parse_mailbox(&format!("/v1/box/{id}")), Some(id.clone()));
        assert_eq!(parse_mailbox(&format!("/x/v1/box/{id}/")), Some(id.clone()));
        assert_eq!(parse_mailbox(&format!("/v1/box/{}", "AB".repeat(32))), None);
        assert_eq!(parse_mailbox("/v1/box/abc"), None);
        assert_eq!(parse_mailbox(&format!("/v1/7/{id}")), None);
        assert_eq!(parse_path(&format!("/v1/box/{id}")), None);
    }

    #[test]
    fn connections_are_capped() {
        // In all, never by address: the relay doesn't look at who connects.
        let conns = Conns::new(2);
        let a = conns.take().unwrap();
        let _b = conns.take().unwrap();
        assert!(conns.take().is_none());
        drop(a);
        assert!(conns.take().is_some());
    }

    /// A connection that never finishes its handshake is closed, and its
    /// slot freed.
    #[tokio::test]
    async fn a_silent_connection_is_dropped() {
        use tokio::io::AsyncReadExt;
        use tokio::net::TcpStream;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let hub = Arc::new(Hub {
            conns: Conns::new(1),
            handshake: Duration::from_millis(200),
            ..Hub::new(STORAGE_MAX)
        });
        tokio::spawn(accept(listener, hub.clone()));
        let mut silent = TcpStream::connect(addr).await.unwrap();
        // Over the cap: closed at once.
        let mut second = TcpStream::connect(addr).await.unwrap();
        let mut buf = [0u8; 16];
        let n = tokio::time::timeout(Duration::from_secs(5), second.read(&mut buf))
            .await
            .unwrap();
        assert!(matches!(n, Ok(0) | Err(_)));
        let n = tokio::time::timeout(Duration::from_secs(5), silent.read(&mut buf))
            .await
            .unwrap();
        assert!(matches!(n, Ok(0) | Err(_)));
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(hub.conns.open.load(Ordering::Relaxed), 0);
    }

    /// A relay on this machine, as if `arrived` requests had just come in.
    async fn loaded(arrived: u64) -> (Arc<Hub>, crate::net::RelayUrl) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let hub = Arc::new(Hub::new(STORAGE_MAX));
        let now = hub.now();
        hub.guard.lock().unwrap().load.arrived(now, arrived);
        tokio::spawn(accept(listener, hub.clone()));
        let url = crate::net::RelayUrl::parse(&format!("ws://{addr}")).unwrap();
        (hub, url)
    }

    fn demanded(hub: &Hub) -> u64 {
        hub.guard.lock().unwrap().demanded
    }

    async fn open_box(url: &crate::net::RelayUrl) -> Result<Ws, crate::net::ConnectError> {
        crate::net::connect_mailbox(url, &crate::net::Route::Direct, &"ab".repeat(32)).await
    }

    #[tokio::test]
    async fn calm_asks_for_no_work() {
        let (hub, url) = loaded(0).await;
        let before = crate::net::work_done();
        open_box(&url).await.unwrap();
        assert_eq!(demanded(&hub), 0);
        assert_eq!(crate::net::work_done(), before);
    }

    #[tokio::test]
    async fn under_load_clients_solve_a_puzzle() {
        // 100 a second over the window: over three times the threshold.
        let (hub, url) = loaded(1000).await;
        let bits = hub.level().bits;
        assert!(bits >= guard::BASE_BITS, "{bits}");
        let before = crate::net::work_done();
        open_box(&url).await.unwrap();
        assert_eq!(demanded(&hub), 1, "one challenge, solved");
        assert!(crate::net::work_done() > before);
    }

    /// The request a client from before 0.8 makes: no proof of work.
    async fn plain(
        url: &crate::net::RelayUrl,
        path: &str,
    ) -> tokio_tungstenite::tungstenite::Error {
        let url = format!("ws://{}:{}{path}", url.host, url.port);
        tokio_tungstenite::connect_async(url).await.err().unwrap()
    }

    #[tokio::test]
    async fn old_clients_are_told_why() {
        let (_, url) = loaded(1000).await;
        let e = plain(&url, &format!("/v1/box/{}", "ab".repeat(32))).await;
        let tokio_tungstenite::tungstenite::Error::Http(resp) = e else {
            panic!("{e}")
        };
        assert_eq!(resp.status(), 429);
        assert!(resp.headers().contains_key(guard::CHALLENGE_HEADER));
        let body = String::from_utf8(resp.body().clone().unwrap()).unwrap();
        assert!(body.contains("update cloak"), "{body}");
    }

    #[tokio::test]
    async fn a_proof_works_once() {
        use tokio_tungstenite::tungstenite::client::IntoClientRequest;
        let (hub, url) = loaded(1000).await;
        let e = plain(&url, "/v1/7/send").await;
        let tokio_tungstenite::tungstenite::Error::Http(resp) = e else {
            panic!("{e}")
        };
        let challenge = resp.headers()[guard::CHALLENGE_HEADER]
            .to_str()
            .unwrap()
            .to_string();
        let bits = guard::Challenge::parse(&challenge).unwrap().bits;
        let nonce = guard::solve(&challenge, bits, 0, 1 << 30).0.unwrap();
        let ask = |path: &str| {
            let mut r = format!("ws://{}:{}{path}", url.host, url.port)
                .into_client_request()
                .unwrap();
            r.headers_mut().insert(
                guard::POW_HEADER,
                format!("{challenge}.{nonce}").parse().unwrap(),
            );
            tokio_tungstenite::connect_async(r)
        };
        let (_ws, _) = ask("/v1/7/send").await.unwrap();
        // The same proof again: refused, with a new challenge.
        let e = ask("/v1/8/send").await.err().unwrap();
        let tokio_tungstenite::tungstenite::Error::Http(resp) = e else {
            panic!("{e}")
        };
        assert_eq!(resp.status(), 429);
        assert_ne!(resp.headers()[guard::CHALLENGE_HEADER], challenge.as_str());
        assert_eq!(demanded(&hub), 2);
    }

    /// A relay that answers every request with `answer`.
    async fn answering(answer: &'static str) -> crate::net::RelayUrl {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                let mut buf = [0u8; 4096];
                let _ = s.read(&mut buf).await;
                let _ = s.write_all(answer.as_bytes()).await;
            }
        });
        crate::net::RelayUrl::parse(&format!("ws://{addr}")).unwrap()
    }

    #[tokio::test]
    async fn too_much_work_is_a_clear_error() {
        let url = answering(
            "HTTP/1.1 429 Too Many Requests\r\ncloak-pow-challenge: \
             1.30.0.00000000000000000000000000000000.00000000000000000000000000000000\r\n\
             content-length: 0\r\n\r\n",
        )
        .await;
        let e = open_box(&url).await.err().unwrap().to_string();
        assert!(e.contains("heavy load") && e.contains("30 bits"), "{e}");
    }

    #[tokio::test]
    async fn a_refusal_gives_the_relays_reason() {
        let url = answering(
            "HTTP/1.1 503 Service Unavailable\r\ncontent-length: 25\r\n\r\ntoo many \x1b[31mlive things",
        )
        .await;
        let e = open_box(&url).await.err().unwrap().to_string();
        assert!(e.contains("too many") && e.contains("live things"), "{e}");
        assert!(!e.contains('\x1b'), "cleaned for the terminal: {e:?}");
    }

    #[tokio::test]
    async fn live_channels_are_capped() {
        let (hub, url) = loaded(0).await;
        hub.guard.lock().unwrap().load.channels = Level::default().channels();
        let _sender = crate::net::connect(&url, &crate::net::Route::Direct, 7, Role::Send)
            .await
            .unwrap();
        let e = crate::net::connect(&url, &crate::net::Route::Direct, 7, Role::Receive)
            .await
            .err()
            .unwrap()
            .to_string();
        assert!(e.contains("too many live transfers"), "{e}");
    }

    #[tokio::test]
    async fn a_mailbox_takes_so_much_a_minute() {
        let (_, url) = loaded(0).await;
        let mut ws = open_box(&url).await.unwrap();
        let limit = Level::default().mailbox_items() as usize;
        for i in 0..=limit {
            let id = format!("{i:032x}");
            ws.send(Message::text(format!(r#"{{"op":"put","id":"{id}"}}"#)))
                .await
                .unwrap();
            let reply = loop {
                match ws.next().await.unwrap().unwrap() {
                    Message::Text(t) => break t.to_string(),
                    _ => continue,
                }
            };
            if i < limit {
                assert_eq!(reply, r#"{"ok":true}"#, "item {i}");
            } else {
                assert!(reply.contains("too much right now"), "{reply}");
            }
        }
    }
}
