//! The hosted cloak relay on Cloudflare Workers, speaking the protocol in
//! `crates/cloak-send/src/relay.rs`: each channel is a Durable Object that
//! pairs a sender and a receiver and passes their (end-to-end encrypted)
//! messages between them. It stores nothing but its own state, and
//! hibernates while idle. Each mailbox (offline delivery) is a Durable
//! Object too, keeping encrypted items in its own SQLite database for at
//! most 7 days.
//!
//! Floods are handled without knowing who anyone is (`guard`, the same
//! file `cloak relay` uses): no limit is per caller and nothing is kept
//! about callers. Under load (the `Load` object) the relay asks for proof
//! of work before serving a WebSocket; each mailbox takes so much a minute;
//! channels are metered, capped in number, and a code's channel takes a
//! few receivers so nobody can burn it by joining first.

use std::cell::{Cell, RefCell};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use worker::*;

/// The flood protection shared with `cloak relay`: one file, so both
/// behave the same.
#[path = "../../crates/cloak-send/src/guard.rs"]
#[allow(dead_code)]
mod guard;
mod load;
mod mailbox;
pub use load::Load;
pub use mailbox::{Mailbox, Quota};

use guard::JOINS;

const PAIRED: &str = "paired";
const WAITING: &str = "waiting";
const AGAIN: &str = "again";
const CONFIRMED: &str = "ok";
const RETRY: &str = "retry";
const SEND: &str = "send";
const RECEIVE: &str = "receive";
/// What a receiver's socket is marked with once dropped.
const GONE: &str = "gone";
/// Bytes a channel passes between saving how many it may still pass.
const SAVE_EVERY: u64 = 8 << 20;

const CHANNELS_BUSY: &str =
    "the relay has too many live transfers right now: try again in a minute";

/// Headers that carry the client's address: not passed on to any Durable
/// Object.
pub const ADDRESS_HEADERS: [&str; 5] = [
    "cf-connecting-ip",
    "cf-connecting-ipv6",
    "true-client-ip",
    "x-forwarded-for",
    "x-real-ip",
];

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// SHA-256 of `data`, under a fixed `domain` so hashes made for different
/// purposes don't match.
pub fn hash(domain: &str, data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(domain.as_bytes());
    h.update([0]);
    h.update(data);
    hex(&h.finalize())
}

/// The time, in milliseconds.
pub fn now() -> i64 {
    Date::now().as_millis() as i64
}

/// Whether a query has `flag` among its parts.
fn has_flag(query: Option<&str>, flag: &str) -> bool {
    query.is_some_and(|q| q.split('&').any(|p| p == flag))
}

/// `/v1/<channel>/<send|receive>`: the channel (a number from 1, or 64
/// hex digits) and the role's tag.
fn parse_path(path: &str) -> Option<(String, &'static str)> {
    let path = path.split('?').next()?;
    let mut parts = path.trim_end_matches('/').rsplit('/');
    let role = match parts.next()? {
        "send" => SEND,
        "receive" => RECEIVE,
        _ => return None,
    };
    let channel = parts.next()?;
    let number = channel.parse::<u32>().is_ok_and(|c| c > 0)
        && !channel.starts_with('0')
        && !channel.starts_with('+');
    let hex = channel.len() == 64
        && channel
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    ((number || hex) && parts.next()? == "v1").then(|| (channel.to_string(), role))
}

#[event(fetch)]
async fn fetch(req: Request, env: Env, _ctx: Context) -> Result<Response> {
    let path = req.path();
    if path == "/" {
        return Response::ok("cloak relay: https://cloak-rs.com\n");
    }
    load::arrived();
    if path == IP_PATH {
        return address_echo(&req);
    }
    let mailbox = mailbox::parse_path(&path);
    let channel = parse_path(&path);
    if mailbox.is_none() && channel.is_none() {
        return Response::error(
            "use /v1/<channel>/send, /v1/<channel>/receive or /v1/box/<id>",
            400,
        );
    }
    let upgrade = req.headers().get("Upgrade")?.unwrap_or_default();
    if !upgrade.eq_ignore_ascii_case("websocket") {
        return Response::error("this is a WebSocket endpoint", 426);
    }
    if let Some(refusal) = admit(&req, &env).await? {
        return Ok(refusal);
    }
    let forward = without_address(&req)?;
    if let Some(id) = mailbox {
        return env
            .durable_object("MAILBOXES")?
            .get_by_name(&mailbox::box_name(&id))?
            .fetch_with_request(forward)
            .await;
    }
    let (channel, _) = channel.expect("checked above");
    env.durable_object("CHANNELS")?
        .get_by_name(&channel)?
        .fetch_with_request(forward)
        .await
}

/// Under load, a request without a solved challenge (or with one used
/// before) gets `429` and a fresh challenge; `None` lets it through.
async fn admit(req: &Request, env: &Env) -> Result<Option<Response>> {
    let (level, key) = load::level(env).await;
    if level.bits == 0 {
        return Ok(None);
    }
    let t = now();
    let header = req.headers().get(guard::POW_HEADER)?;
    if let Ok(proof) = guard::check(&key, header.as_deref(), t, level.bits) {
        match load::spend(env, &proof).await {
            Ok(true) => return Ok(None),
            Ok(false) => {}
            // Couldn't tell whether it was used: served, rather than
            // refusing everyone while the load object is unreachable.
            Err(e) => {
                console_warn!("spending a challenge: {e}");
                return Ok(None);
            }
        }
    }
    let challenge = guard::issue(&key, level.bits, t, load::random()?);
    let headers = Headers::new();
    headers.set("Content-Type", "text/plain; charset=utf-8")?;
    headers.set("Cache-Control", "no-store")?;
    headers.set(guard::CHALLENGE_HEADER, &challenge)?;
    Ok(Some(
        Response::ok(guard::busy_text(level.bits))?
            .with_status(429)
            .with_headers(headers),
    ))
}

/// The address echo `cloak doctor --leaks` asks, through the VPN.
const IP_PATH: &str = "/ip";

/// `/ip`: the address the request came from, as text, and nothing else.
/// Not stored, not logged, not cached.
fn address_echo(req: &Request) -> Result<Response> {
    let ip = req.headers().get("CF-Connecting-IP")?.unwrap_or_default();
    let headers = Headers::new();
    headers.set("Content-Type", "text/plain; charset=utf-8")?;
    headers.set("Cache-Control", "no-store")?;
    Ok(Response::ok(echo_body(&ip))?.with_headers(headers))
}

/// What `/ip` answers: the address on a line.
fn echo_body(ip: &str) -> String {
    format!("{}\n", ip.trim())
}

/// `req` as passed on to a channel or mailbox: without the client's
/// address (which they never see) or its proof of work.
fn without_address(req: &Request) -> Result<Request> {
    let headers = Headers::new();
    for (name, value) in req.headers().entries() {
        let name = name.to_ascii_lowercase();
        if !ADDRESS_HEADERS.contains(&name.as_str()) && name != guard::POW_HEADER {
            headers.set(&name, &value)?;
        }
    }
    let mut init = RequestInit::new();
    init.with_headers(headers);
    Request::new_with_init(req.url()?.as_str(), &init)
}

/// A channel's state, kept in its storage (it outlives hibernation).
#[derive(Serialize, Deserialize, Clone, Default)]
struct Meta {
    /// The sender lets it take another receiver (`?retry`).
    retry: bool,
    /// Receivers it has taken.
    tries: u32,
    /// The session is set up (or it isn't a `retry` channel).
    confirmed: bool,
    /// Bytes it may still pass.
    left: u64,
    /// When it closes whatever happens.
    ends: i64,
    /// How long it waits for a receiver, and until when now.
    wait: i64,
    waiting_until: i64,
    /// Its lease on the `Load` object while paired (empty while waiting),
    /// and when it was last renewed.
    lease: String,
    renewed: i64,
}

/// One channel.
#[durable_object]
pub struct Channel {
    state: State,
    env: Env,
    meta: RefCell<Option<Meta>>,
    /// Bytes passed since `left` was last saved.
    unsaved: Cell<u64>,
}

impl Channel {
    /// The sockets with `tag` that are still in play.
    fn sockets(&self, tag: &str) -> Vec<WebSocket> {
        self.state
            .get_websockets_with_tag(tag)
            .into_iter()
            .filter(|ws| {
                ws.deserialize_attachment::<String>()
                    .ok()
                    .flatten()
                    .as_deref()
                    != Some(GONE)
            })
            .collect()
    }

    fn close_all(&self, reason: &str) {
        for ws in self.state.get_websockets() {
            let _ = ws.serialize_attachment(GONE);
            let _ = ws.close(Some(1000), Some(reason));
        }
    }

    async fn meta(&self) -> Result<Option<Meta>> {
        if let Some(m) = self.meta.borrow().clone() {
            return Ok(Some(m));
        }
        let m: Option<Meta> = self.state.storage().get("meta").await?;
        *self.meta.borrow_mut() = m.clone();
        Ok(m)
    }

    async fn save(&self, m: Meta) -> Result<()> {
        *self.meta.borrow_mut() = Some(m.clone());
        self.unsaved.set(0);
        self.state.storage().put("meta", m).await
    }

    /// The next time something is due: the end, the lease's renewal while
    /// paired, the wait for a receiver while there is none.
    async fn set_alarm(&self, m: &Meta) -> Result<()> {
        let mut at = m.ends;
        if !m.lease.is_empty() {
            at = at.min(m.renewed + load::RENEW);
        }
        if self.sockets(RECEIVE).is_empty() {
            at = at.min(m.waiting_until);
        }
        self.state.storage().set_alarm(at.max(now() + 1000)).await
    }

    /// Closes everything and forgets the channel.
    async fn end(&self, reason: &str) -> Result<()> {
        self.close_all(reason);
        if let Some(m) = self.meta().await?
            && !m.lease.is_empty()
        {
            let _ = load::lease(&self.env, &m.lease, "close").await;
        }
        *self.meta.borrow_mut() = None;
        self.state.storage().delete_alarm().await?;
        self.state.storage().delete_all().await
    }

    /// The receiver went (or was dropped): before the session was set up,
    /// on a `retry` channel, the next one may try, if tries are left.
    async fn receiver_left(&self) -> Result<()> {
        let Some(mut m) = self.meta().await? else {
            return self.end("the other side left").await;
        };
        if !m.retry || m.confirmed {
            return self.end("the other side left").await;
        }
        if m.tries >= JOINS {
            return self.end("too many tries with this code").await;
        }
        for ws in self.sockets(SEND) {
            ws.send_with_str(WAITING)?;
        }
        if !m.lease.is_empty() {
            let _ = load::lease(&self.env, &m.lease, "close").await;
            m.lease.clear();
        }
        m.waiting_until = now() + m.wait;
        self.save(m.clone()).await?;
        self.set_alarm(&m).await
    }

    /// Drops the receiver on `ws`.
    async fn drop_receiver(&self, ws: &WebSocket, reason: &str) -> Result<()> {
        let _ = ws.serialize_attachment(GONE);
        let _ = ws.close(Some(1000), Some(reason));
        self.receiver_left().await
    }

    async fn open(&self, req: &Request) -> Result<Response> {
        if !self.state.get_websockets().is_empty() {
            return Response::error("channel in use", 409);
        }
        let (level, _) = load::level(&self.env).await;
        // Another sender may have come while this one waited.
        if !self.state.get_websockets().is_empty() {
            return Response::error("channel in use", 409);
        }
        let t = now();
        // Without `?retry` (a sender from before 0.8, or contacts
        // meeting): one receiver only.
        let retry = has_flag(req.url()?.query(), RETRY);
        let m = Meta {
            retry,
            tries: 0,
            confirmed: !retry,
            left: level.channel_bytes(),
            ends: t + level.channel_life(),
            wait: level.channel_wait(),
            waiting_until: t + level.channel_wait(),
            lease: String::new(),
            renewed: t,
        };
        let pair = WebSocketPair::new()?;
        self.state.accept_websocket_with_tags(&pair.server, &[SEND]);
        pair.server.serialize_attachment(SEND)?;
        self.save(m.clone()).await?;
        self.set_alarm(&m).await?;
        Response::from_websocket(pair.client)
    }

    /// Whether a receiver can join now: a sender waiting, nobody else
    /// joined, tries left.
    async fn joinable(&self) -> Result<std::result::Result<Meta, Response>> {
        if self.sockets(SEND).is_empty() {
            return Ok(Err(Response::error(
                "nobody is sending with that code",
                404,
            )?));
        }
        match self.meta().await? {
            Some(m) if self.sockets(RECEIVE).is_empty() && m.tries < JOINS => Ok(Ok(m)),
            Some(_) => Ok(Err(Response::error("channel in use", 409)?)),
            None => Ok(Err(Response::error(
                "nobody is sending with that code",
                404,
            )?)),
        }
    }

    async fn join(&self) -> Result<Response> {
        if let Err(refused) = self.joinable().await? {
            return Ok(refused);
        }
        // Paired channels are capped (waiting ones cost nothing).
        let lease = hex(&load::random::<16>()?);
        match load::lease(&self.env, &lease, "open").await {
            Ok(true) => {}
            Ok(false) => return Response::error(CHANNELS_BUSY, 503),
            Err(e) => console_warn!("leasing a channel: {e}"),
        }
        // Someone else may have joined, or the sender left, meanwhile.
        let mut m = match self.joinable().await? {
            Ok(m) => m,
            Err(refused) => {
                let _ = load::lease(&self.env, &lease, "close").await;
                return Ok(refused);
            }
        };
        let senders = self.sockets(SEND);
        m.tries += 1;
        m.lease = lease;
        m.renewed = now();
        let pair = WebSocketPair::new()?;
        self.state
            .accept_websocket_with_tags(&pair.server, &[RECEIVE]);
        pair.server.serialize_attachment(RECEIVE)?;
        self.save(m.clone()).await?;
        self.set_alarm(&m).await?;
        for ws in &senders {
            ws.send_with_str(PAIRED)?;
        }
        pair.server.send_with_str(PAIRED)?;
        Response::from_websocket(pair.client)
    }
}

impl DurableObject for Channel {
    fn new(state: State, env: Env) -> Self {
        Self {
            state,
            env,
            meta: RefCell::default(),
            unsaved: Cell::new(0),
        }
    }

    async fn fetch(&self, req: Request) -> Result<Response> {
        match parse_path(&req.path()) {
            Some((_, SEND)) => self.open(&req).await,
            Some(_) => self.join().await,
            None => Response::error("bad path", 400),
        }
    }

    async fn websocket_message(
        &self,
        ws: WebSocket,
        message: WebSocketIncomingMessage,
    ) -> Result<()> {
        let role: Option<String> = ws.deserialize_attachment()?;
        let from_sender = role.as_deref() == Some(SEND);
        if role.as_deref() == Some(GONE) {
            return Ok(());
        }
        let Some(mut m) = self.meta().await? else {
            return Ok(());
        };
        match message {
            WebSocketIncomingMessage::String(t) if from_sender && !m.confirmed => {
                if t == CONFIRMED {
                    m.confirmed = true;
                    self.save(m).await?;
                } else if t == AGAIN {
                    match self.sockets(RECEIVE).first() {
                        Some(r) => self.drop_receiver(r, "the code didn't match").await?,
                        None => ws.send_with_str(WAITING)?,
                    }
                }
                Ok(())
            }
            WebSocketIncomingMessage::String(_) => Ok(()),
            WebSocketIncomingMessage::Binary(data) => {
                let n = data.len() as u64;
                if n > m.left {
                    return self
                        .end("this transfer reached the relay's size limit")
                        .await;
                }
                m.left -= n;
                load::passed(n);
                let unsaved = self.unsaved.get() + n;
                if unsaved >= SAVE_EVERY {
                    self.save(m).await?;
                } else {
                    self.unsaved.set(unsaved);
                    *self.meta.borrow_mut() = Some(m);
                }
                // Before the receiver joins there's nobody to pass it to:
                // dropped, as by the Rust relay.
                let other = if from_sender { RECEIVE } else { SEND };
                for peer in self.sockets(other) {
                    peer.send_with_bytes(&data)?;
                }
                Ok(())
            }
        }
    }

    async fn websocket_close(
        &self,
        ws: WebSocket,
        _code: usize,
        _reason: String,
        _clean: bool,
    ) -> Result<()> {
        self.left(&ws).await
    }

    async fn websocket_error(&self, ws: WebSocket, _error: Error) -> Result<()> {
        self.left(&ws).await
    }

    async fn alarm(&self) -> Result<Response> {
        let Some(mut m) = self.meta().await? else {
            self.close_all("nobody joined in time");
            return Response::ok("");
        };
        let t = now();
        if t >= m.ends {
            self.end("this transfer reached the relay's time limit")
                .await?;
        } else if self.sockets(RECEIVE).is_empty() && t >= m.waiting_until {
            self.end("nobody joined in time").await?;
        } else {
            if !m.lease.is_empty() && t >= m.renewed + load::RENEW {
                let _ = load::lease(&self.env, &m.lease, "renew").await;
                m.renewed = t;
                self.save(m.clone()).await?;
            }
            self.set_alarm(&m).await?;
        }
        Response::ok("")
    }
}

impl Channel {
    /// A side left.
    async fn left(&self, ws: &WebSocket) -> Result<()> {
        let role: Option<String> = ws.deserialize_attachment().ok().flatten();
        match role.as_deref() {
            Some(RECEIVE) => {
                let _ = ws.serialize_attachment(GONE);
                self.receiver_left().await
            }
            // Dropped already.
            Some(GONE) => Ok(()),
            _ => self.end("the other side left").await,
        }
    }
}

/// How long a channel waits for the receiver while the relay is calm.
#[allow(dead_code)]
const WAIT: Duration = Duration::from_secs(10 * 60);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn address_echo_is_one_line() {
        assert_eq!(echo_body(" 185.65.134.77 "), "185.65.134.77\n");
        assert_eq!(parse_path(IP_PATH), None, "not a channel");
        assert!(mailbox::parse_path(IP_PATH).is_none(), "not a mailbox");
    }

    #[test]
    fn paths() {
        assert_eq!(parse_path("/v1/7/send"), Some(("7".into(), SEND)));
        assert_eq!(
            parse_path("/v1/123/receive/"),
            Some(("123".into(), RECEIVE))
        );
        assert_eq!(parse_path("/v1/7/send?retry"), Some(("7".into(), SEND)));
        let id = "ab".repeat(32);
        assert_eq!(parse_path(&format!("/v1/{id}/send")), Some((id, SEND)));
        assert_eq!(parse_path("/v1/abc/send"), None);
        assert_eq!(parse_path("/v1/07/send"), None);
        assert_eq!(parse_path("/v1/0/send"), None);
        assert_eq!(parse_path("/v2/7/send"), None);
    }

    #[test]
    fn flags() {
        assert!(has_flag(Some("retry"), RETRY));
        assert!(has_flag(Some("a=1&retry"), RETRY));
        assert!(!has_flag(Some("retrying"), RETRY));
        assert!(!has_flag(None, RETRY));
    }

    #[test]
    fn the_same_limits_as_cloak_relay() {
        // The shared file's limits, as the docs give them.
        let calm = guard::Level::default();
        assert_eq!(calm.channel_wait(), WAIT.as_millis() as i64);
        assert_eq!(JOINS, 3);
        assert_eq!(guard::MAX_BITS, 20);
    }

    /// Nothing passed on to a Durable Object carries the caller's address.
    #[test]
    fn address_headers() {
        for h in ADDRESS_HEADERS {
            assert_eq!(h, h.to_ascii_lowercase());
        }
        assert!(ADDRESS_HEADERS.contains(&"cf-connecting-ip"));
    }
}
