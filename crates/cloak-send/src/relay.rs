//! The relay: pairs the two sides of a transfer and passes their
//! (encrypted) messages between them. It never sees a key.
//!
//! The protocol, shared with the hosted relay (`relay-worker/`):
//!
//! - A WebSocket at `/v1/<channel>/send` opens a channel; `409` if it's
//!   taken, so the sender picks another number.
//! - A WebSocket at `/v1/<channel>/receive` joins it; `404` if nobody is
//!   sending on it, `409` if someone already joined.
//! - Once both are there, the relay sends each a text message `paired`,
//!   then passes binary messages from one to the other, unchanged.
//! - When one side leaves, the relay closes the other. A channel nobody
//!   joins closes after [`WAIT`].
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
//! - The hosted relay also limits each address: connections a minute
//!   (`429` past it), and bytes put into and fetched from mailboxes a day
//!   (an error reply past it).

use std::collections::HashMap;
use std::io;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::handshake::server::{ErrorResponse, Request, Response};
use tokio_tungstenite::tungstenite::http::StatusCode;

/// How long a channel waits for the receiver.
pub const WAIT: Duration = Duration::from_secs(10 * 60);

/// The text message both sides get when the other one is there.
pub const PAIRED: &str = "paired";

/// Largest message the relay passes on (a Noise message is at most 64 KiB).
pub const MAX_MESSAGE: usize = 65_535 + 1024;

/// Largest item in a mailbox (its chunks' total size).
pub const ITEM_MAX: u64 = 32 << 20;
/// Most a mailbox holds, in bytes and in items.
pub const MAILBOX_MAX: u64 = 64 << 20;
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
/// Most connections open at once from one address (except the relay's own
/// machine, where a TLS proxy in front of it connects from), and in all.
pub const PER_ADDRESS: usize = 64;
pub const CONNECTIONS: usize = 4096;

type Ws = WebSocketStream<TcpStream>;

/// Where a WebSocket request wants to go.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Send,
    Receive,
}

/// `/v1/<channel>/<send|receive>`, after an optional prefix.
pub fn parse_path(path: &str) -> Option<(u32, Role)> {
    let path = path.split('?').next()?;
    let mut parts = path.trim_end_matches('/').rsplit('/');
    let role = match parts.next()? {
        "send" => Role::Send,
        "receive" => Role::Receive,
        _ => return None,
    };
    let channel: u32 = parts.next()?.parse().ok().filter(|&c| c > 0)?;
    (parts.next()? == "v1").then_some((channel, role))
}

/// `/v1/box/<64 hex digits>`, after an optional prefix: the mailbox ID.
pub fn parse_mailbox(path: &str) -> Option<String> {
    let path = path.split('?').next()?;
    let mut parts = path.trim_end_matches('/').rsplit('/');
    let id = parts.next()?;
    let ok = id.len() == 64
        && id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    (ok && parts.next()? == "box" && parts.next()? == "v1").then(|| id.to_string())
}

struct Waiting {
    id: u64,
    receiver: oneshot::Sender<Ws>,
}

#[derive(Default)]
struct Hub {
    channels: Mutex<HashMap<u32, Waiting>>,
    mailboxes: Mutex<HashMap<String, Vec<Item>>>,
    /// Woken when an item in that mailbox is complete.
    watchers: Mutex<HashMap<String, Arc<tokio::sync::Notify>>>,
    next_id: AtomicU64,
    tap: Option<Tap>,
    storage_max: u64,
    conns: Conns,
    handshake: Duration,
}

/// Open connections, by address, to cap them.
#[derive(Default)]
struct Conns {
    open: Mutex<HashMap<IpAddr, usize>>,
    per_address: usize,
    total: usize,
}

/// One counted connection; uncounted when dropped.
struct ConnSlot<'a> {
    conns: &'a Conns,
    ip: IpAddr,
}

impl Conns {
    fn new(per_address: usize, total: usize) -> Conns {
        Conns {
            open: Mutex::default(),
            per_address,
            total,
        }
    }

    /// A slot for a connection from `ip`, or `None` if it's over a cap.
    fn take(&self, ip: IpAddr) -> Option<ConnSlot<'_>> {
        let mut open = self.open.lock().unwrap();
        let all: usize = open.values().sum();
        let mine = open.get(&ip).copied().unwrap_or(0);
        if all >= self.total || (mine >= self.per_address && !ip.is_loopback()) {
            return None;
        }
        open.insert(ip, mine + 1);
        Some(ConnSlot { conns: self, ip })
    }
}

impl Drop for ConnSlot<'_> {
    fn drop(&mut self) {
        let mut open = self.conns.open.lock().unwrap();
        if let Some(n) = open.get_mut(&self.ip) {
            *n -= 1;
            if *n == 0 {
                open.remove(&self.ip);
            }
        }
    }
}

/// An item in a mailbox.
struct Item {
    id: String,
    chunks: Vec<Vec<u8>>,
    size: u64,
    done: bool,
    created: std::time::Instant,
}

/// For tests: a copy of every message the relay passes on.
#[doc(hidden)]
pub type Tap = Arc<Mutex<Vec<u8>>>;

/// Runs a relay on `listener` (plain WebSockets: put a TLS proxy in front
/// of it for `wss://`).
pub async fn serve(listener: TcpListener) -> io::Result<()> {
    serve_with(listener, STORAGE_MAX).await
}

/// Like [`serve`], keeping at most `storage_max` bytes in mailboxes.
pub async fn serve_with(listener: TcpListener, storage_max: u64) -> io::Result<()> {
    run(listener, None, storage_max).await
}

#[doc(hidden)]
pub async fn serve_tapped(listener: TcpListener, tap: Option<Tap>) -> io::Result<()> {
    run(listener, tap, STORAGE_MAX).await
}

async fn run(listener: TcpListener, tap: Option<Tap>, storage_max: u64) -> io::Result<()> {
    let hub = Hub {
        tap,
        storage_max,
        conns: Conns::new(PER_ADDRESS, CONNECTIONS),
        handshake: HANDSHAKE,
        ..Hub::default()
    };
    accept(listener, Arc::new(hub)).await
}

async fn accept(listener: TcpListener, hub: Arc<Hub>) -> io::Result<()> {
    loop {
        let (stream, peer) = listener.accept().await?;
        let hub = hub.clone();
        tokio::spawn(async move {
            // Over a cap: closed at once, before reading anything.
            let Some(_slot) = hub.conns.take(peer.ip()) else {
                tracing::debug!("{peer}: too many connections");
                return;
            };
            if let Err(e) = connection(&hub, stream).await {
                tracing::debug!("{peer}: {e}");
            }
        });
    }
}

fn refuse(status: StatusCode, text: &str) -> ErrorResponse {
    let mut r = ErrorResponse::new(Some(text.to_string()));
    *r.status_mut() = status;
    r
}

async fn connection(hub: &Hub, stream: TcpStream) -> io::Result<()> {
    let _ = stream.set_nodelay(true);
    // What the handshake decided: a new channel waiting for its receiver,
    // or the sender this receiver joins.
    enum Plan {
        Open(u32, u64, oneshot::Receiver<Ws>),
        Join(oneshot::Sender<Ws>),
        Mailbox(String),
        Watch(String),
    }
    let mut plan = None;
    let callback = |req: &Request, resp: Response| -> Result<Response, ErrorResponse> {
        if let Some(id) = parse_mailbox(req.uri().path()) {
            plan = Some(if req.uri().query() == Some("watch") {
                Plan::Watch(id)
            } else {
                Plan::Mailbox(id)
            });
            return Ok(resp);
        }
        let (channel, role) = parse_path(req.uri().path()).ok_or_else(|| {
            refuse(
                StatusCode::BAD_REQUEST,
                "use /v1/<channel>/send or /receive",
            )
        })?;
        let mut channels = hub.channels.lock().unwrap();
        match role {
            Role::Send => {
                if channels.contains_key(&channel) {
                    return Err(refuse(StatusCode::CONFLICT, "channel in use"));
                }
                let (tx, rx) = oneshot::channel();
                let id = hub.next_id.fetch_add(1, Ordering::Relaxed);
                channels.insert(channel, Waiting { id, receiver: tx });
                plan = Some(Plan::Open(channel, id, rx));
            }
            Role::Receive => {
                let waiting = channels.remove(&channel).ok_or_else(|| {
                    refuse(StatusCode::NOT_FOUND, "nobody is sending with that code")
                })?;
                plan = Some(Plan::Join(waiting.receiver));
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
            // The handshake failed after the channel was opened.
            if let Some(Plan::Open(channel, id, _)) = plan {
                forget(hub, channel, id);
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
        Some(Plan::Join(sender)) => {
            if let Err(mut ws) = sender.send(ws) {
                let _ = ws.close(None).await;
            }
            Ok(())
        }
        Some(Plan::Open(channel, id, receiver)) => {
            // Wait for the receiver, while noticing if the sender leaves.
            let joined = tokio::select! {
                r = receiver => r.ok(),
                () = tokio::time::sleep(WAIT) => None,
                () = left(&mut ws) => None,
            };
            forget(hub, channel, id);
            match joined {
                Some(other) => pair(hub, ws, other).await,
                None => {
                    let _ = ws.close(None).await;
                    Ok(())
                }
            }
        }
        None => Ok(()),
    }
}

/// Resolves when the peer closes its side (anything it sends before being
/// paired is dropped).
async fn left(ws: &mut Ws) {
    while let Some(Ok(m)) = ws.next().await {
        if m.is_close() {
            break;
        }
    }
}

fn forget(hub: &Hub, channel: u32, id: u64) {
    let mut channels = hub.channels.lock().unwrap();
    if channels.get(&channel).is_some_and(|w| w.id == id) {
        channels.remove(&channel);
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
        let replies: Vec<Message> = {
            let mut boxes = hub.mailboxes.lock().unwrap();
            let items = boxes.entry(id.to_string()).or_default();
            items.retain(|i| {
                let age = i.created.elapsed();
                if i.done { age < KEEP } else { age < UNFINISHED }
            });
            match msg {
                Message::Binary(data) => match chunk(items, &data) {
                    Ok(()) => {
                        evict(&mut boxes, hub.storage_max);
                        vec![]
                    }
                    Err(e) => vec![reply_error(&e)],
                },
                Message::Text(text) => match serde_json::from_str::<Command>(&text) {
                    Err(_) => vec![reply_error("bad command")],
                    Ok(c) => {
                        let replies = command(items, &c.op, &c.id);
                        if c.op == "end" {
                            evict(&mut boxes, hub.storage_max);
                            if let Some(n) = hub.watchers.lock().unwrap().get(id) {
                                n.notify_waiters();
                            }
                        }
                        replies
                    }
                },
                Message::Close(_) => break,
                _ => vec![],
            }
        };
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
        let Some(items) = boxes
            .values_mut()
            .filter(|items| !items.is_empty())
            .max_by_key(|items| size(items))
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
                created: std::time::Instant::now(),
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

async fn pair(hub: &Hub, mut a: Ws, mut b: Ws) -> io::Result<()> {
    let paired = || Message::text(PAIRED);
    if a.send(paired()).await.is_err() || b.send(paired()).await.is_err() {
        let _ = a.close(None).await;
        let _ = b.close(None).await;
        return Ok(());
    }
    let (mut a_tx, mut a_rx) = a.split();
    let (mut b_tx, mut b_rx) = b.split();
    loop {
        let (msg, to) = tokio::select! {
            m = a_rx.next() => (m, &mut b_tx),
            m = b_rx.next() => (m, &mut a_tx),
        };
        match msg {
            Some(Ok(Message::Binary(data))) => {
                if let Some(tap) = &hub.tap {
                    tap.lock().unwrap().extend_from_slice(&data);
                }
                if to.send(Message::Binary(data)).await.is_err() {
                    break;
                }
            }
            Some(Ok(Message::Close(_))) | Some(Err(_)) | None => break,
            Some(Ok(_)) => {}
        }
    }
    let _ = a_tx.close().await;
    let _ = b_tx.close().await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths() {
        assert_eq!(parse_path("/v1/7/send"), Some((7, Role::Send)));
        assert_eq!(parse_path("/v1/123/receive/"), Some((123, Role::Receive)));
        assert_eq!(parse_path("/relay/v1/7/send?x=1"), Some((7, Role::Send)));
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
            created: std::time::Instant::now() - Duration::from_secs(age),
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
        let conns = Conns::new(2, 3);
        let (a, b): (IpAddr, IpAddr) = ("10.0.0.1".parse().unwrap(), "10.0.0.2".parse().unwrap());
        let a1 = conns.take(a).unwrap();
        let _a2 = conns.take(a).unwrap();
        assert!(conns.take(a).is_none(), "per address");
        let _b1 = conns.take(b).unwrap();
        assert!(conns.take(b).is_none(), "in all");
        drop(a1);
        assert!(conns.take(b).is_some());
        // A proxy on the same machine only counts towards the total.
        let conns = Conns::new(1, 3);
        let local: IpAddr = "127.0.0.1".parse().unwrap();
        let held = [conns.take(local), conns.take(local), conns.take(local)];
        assert!(held.iter().all(Option::is_some));
        assert!(conns.take(local).is_none());
    }

    /// A connection that never finishes its handshake is closed, and its
    /// slot freed.
    #[tokio::test]
    async fn a_silent_connection_is_dropped() {
        use tokio::io::AsyncReadExt;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let hub = Arc::new(Hub {
            conns: Conns::new(10, 1),
            handshake: Duration::from_millis(200),
            ..Hub::default()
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
        assert!(hub.conns.open.lock().unwrap().is_empty());
    }
}
