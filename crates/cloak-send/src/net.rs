//! Connecting to the relay: through a VPN tunnel when there is one, over
//! Tor when there isn't, directly only when asked to, with TLS for
//! `wss://`.
//!
//! Each mailbox (and each live channel) gets its own isolation key, so
//! through a VPN its connections leave from an endpoint of its own, and
//! over Tor on circuits of its own: the relay can't link someone's
//! mailboxes by the address they're opened from.

use std::io;
use std::pin::Pin;
use std::sync::Arc;

use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite;

use crate::guard;
use crate::relay::{MAX_MESSAGE, Role};

/// The relay used when none is given.
pub const DEFAULT_RELAY: &str = "wss://relay.cloak-rs.com";

/// A byte stream a WebSocket can run over: TCP, a tunnel, TLS.
pub trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}

/// A WebSocket to the relay.
pub type Ws = WebSocketStream<Pin<Box<dyn Io>>>;

/// A relay address: `wss://host[:port][/prefix]` or `ws://…`.
#[derive(Debug, Clone)]
pub struct RelayUrl {
    /// `wss://` (TLS) rather than `ws://`.
    pub tls: bool,
    /// Host name or IP address.
    pub host: String,
    /// Port (443 for `wss://` unless given).
    pub port: u16,
    /// Path prefix, empty or starting with `/`.
    pub prefix: String,
}

impl RelayUrl {
    /// Parses `wss://host[:port][/prefix]` or `ws://host:port[/prefix]`.
    ///
    /// # Examples
    ///
    /// ```
    /// use cloak_send::RelayUrl;
    ///
    /// let relay = RelayUrl::parse("wss://relay.example.org/cloak").unwrap();
    /// assert_eq!((relay.tls, relay.port, relay.prefix.as_str()), (true, 443, "/cloak"));
    /// assert!(RelayUrl::parse("relay.example.org:4000").is_err()); // needs ws:// or wss://
    /// ```
    pub fn parse(text: &str) -> Result<RelayUrl, String> {
        let bad = || format!("`{text}` isn't a relay address: use wss://host or ws://host:port");
        let (tls, rest) = if let Some(r) = text.strip_prefix("wss://") {
            (true, r)
        } else if let Some(r) = text.strip_prefix("ws://") {
            (false, r)
        } else {
            return Err(bad());
        };
        let (authority, prefix) = match rest.find('/') {
            Some(i) => (&rest[..i], rest[i..].trim_end_matches('/')),
            None => (rest, ""),
        };
        let (host, port) = match authority.rsplit_once(':') {
            Some((h, p)) if !h.ends_with(']') || h.starts_with('[') => {
                (h, p.parse::<u16>().map_err(|_| bad())?)
            }
            _ => (authority, if tls { 443 } else { 80 }),
        };
        let host = host.trim_start_matches('[').trim_end_matches(']');
        if host.is_empty() {
            return Err(bad());
        }
        Ok(RelayUrl {
            tls,
            host: host.to_string(),
            port,
            prefix: prefix.to_string(),
        })
    }

    fn url(&self, channel: u32, role: Role) -> String {
        self.url_named(&channel.to_string(), role)
    }

    fn url_named(&self, channel: &str, role: Role) -> String {
        let role = match role {
            Role::Send => "send",
            Role::Receive => "receive",
        };
        self.url_for(&format!("{channel}/{role}"))
    }

    fn url_for(&self, rest: &str) -> String {
        let scheme = if self.tls { "wss" } else { "ws" };
        let host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        format!("{scheme}://{host}:{}{}/v1/{rest}", self.port, self.prefix)
    }
}

/// Why the relay refused a connection.
#[derive(Debug)]
pub enum ConnectError {
    /// 409: the channel is taken.
    Taken,
    /// 404: nobody is sending on that channel.
    NotFound,
    /// Anything else, as a message.
    Other(String),
}

impl std::fmt::Display for ConnectError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ConnectError::Taken => write!(f, "that code is already in use"),
            ConnectError::NotFound => write!(
                f,
                "nobody is waiting with that code: check it, or ask for a new one (codes expire after 10 minutes)"
            ),
            ConnectError::Other(e) => write!(f, "{e}"),
        }
    }
}

/// How to reach the relay.
#[derive(Clone)]
pub enum Route {
    /// Through cloak's VPN tunnels (or over Tor, if the connector does).
    Vpn(Arc<cloak_reqwest::Connector>),
    /// Straight from this machine: the relay sees your address. Only when
    /// asked for (`--direct`, `CLOAK_SEND_DIRECT`, the desktop app's
    /// setting), or for a relay on this machine.
    Direct,
    /// For simulation tests: a modelled VPN or Tor (see `crate::sim`).
    #[cfg(feature = "sim")]
    #[doc(hidden)]
    Sim(Arc<dyn crate::sim::Dial>),
}

/// How to opt in to connecting directly, for error messages.
pub const DIRECT_HINT: &str = "to connect to the relay directly instead (it then sees your \
     address, never your content), pass --direct or set CLOAK_SEND_DIRECT=1 (in the desktop \
     app: Settings, \"Connect to the relay directly when no VPN is set up\"; in Python: \
     direct=True)";

impl Route {
    /// Over Tor (Arti, built in with the `tor` feature): the default for
    /// messaging when no VPN is set up. Tor itself starts on first use.
    pub async fn tor() -> Result<Route, String> {
        #[cfg(feature = "tor")]
        {
            let connector = cloak_reqwest::Client::builder()
                .tor(cloak_reqwest::tor::Tor::new())
                .build_connector()
                .await
                .map_err(|e| format!("starting Tor: {e}; {DIRECT_HINT}"))?;
            Ok(Route::Vpn(Arc::new(connector)))
        }
        #[cfg(not(feature = "tor"))]
        {
            Err(format!(
                "no VPN is set up (`cloak setup`), and this build can't use Tor, so not \
                 connecting; {DIRECT_HINT}"
            ))
        }
    }

    /// "vpn", "tor" or "direct".
    pub fn name(&self) -> &'static str {
        match self {
            Route::Vpn(c) if c.is_tor() => "tor",
            Route::Vpn(_) => "vpn",
            Route::Direct => "direct",
            #[cfg(feature = "sim")]
            Route::Sim(d) => d.name(),
        }
    }
}

/// How messaging reaches the relay: see [`plan`].
pub use cloak_reqwest::plan::Plan;

/// Picks how messaging reaches the relay. `direct`: asked to connect
/// directly; `configured`: the VPN (or Tor) settings' builder, or why
/// there is none; `locked`: the settings couldn't be decrypted. Never
/// directly unless asked: with no VPN set up, over Tor; with settings
/// that couldn't be read, not at all.
pub fn plan<B>(
    direct: bool,
    configured: Result<B, String>,
    locked: bool,
) -> Result<Plan<B>, String> {
    cloak_reqwest::plan::plan(direct, configured, locked, DIRECT_HINT)
}

/// Whether `host` is this machine: a relay there is reached directly (a
/// VPN or Tor couldn't reach it, and nothing leaves the machine).
fn is_local(host: &str) -> bool {
    host.eq_ignore_ascii_case("localhost")
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

/// The isolation key for a mailbox's connections: its own, and new every
/// day.
fn mailbox_isolation(id: &str) -> String {
    format!("box:{id}:{}", crate::contacts::epoch(crate::mailbox::now()))
}

async fn tcp(
    route: &Route,
    host: &str,
    port: u16,
    isolation: &str,
) -> io::Result<Pin<Box<dyn Io>>> {
    match route {
        Route::Vpn(connector) if !is_local(host) => {
            let stream = connector
                .connect_isolated(host, port, isolation)
                .await
                .map_err(|e| {
                    if connector.is_tor() && e.kind() == io::ErrorKind::NotConnected {
                        io::Error::new(e.kind(), format!("Tor isn't working ({e}); {DIRECT_HINT}"))
                    } else {
                        e
                    }
                })?;
            Ok(Box::pin(bridge(stream)))
        }
        #[cfg(feature = "sim")]
        Route::Sim(d) => d.dial(host, port, isolation).await,
        _ => {
            // In a simulation, a direct connection goes where it says.
            #[cfg(feature = "sim")]
            if crate::sim::active() {
                return match crate::sim::direct() {
                    Some(d) => d.dial(host, port, isolation).await,
                    None => Err(io::Error::other("direct connections are off")),
                };
            }
            let s = match route {
                // A relay on this machine, outside the tunnel: only where
                // the name really is this machine.
                Route::Vpn(_) => loopback(host, port).await?,
                // Direct as asked, but an onion address never reaches DNS.
                _ => {
                    cloak_reqwest::onion::check(host)?;
                    tokio::net::TcpStream::connect((host, port)).await?
                }
            };
            let _ = s.set_nodelay(true);
            Ok(Box::pin(s))
        }
    }
}

/// Connects to `host` (a name [`is_local`] took for this machine) at the
/// loopback addresses it resolves to, never another: a hosts file that
/// points `localhost` elsewhere doesn't make traffic leave in the clear.
async fn loopback(host: &str, port: u16) -> io::Result<tokio::net::TcpStream> {
    let addrs: Vec<std::net::SocketAddr> = tokio::net::lookup_host((host, port)).await?.collect();
    let (local, other): (Vec<_>, Vec<_>) = addrs.into_iter().partition(|a| a.ip().is_loopback());
    if local.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "{host} doesn't resolve to this machine (it gives {}), so not connecting outside \
                 the tunnel; use 127.0.0.1, or {DIRECT_HINT}",
                other
                    .iter()
                    .map(|a| a.ip().to_string())
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        ));
    }
    tokio::net::TcpStream::connect(&local[..]).await
}

/// Tunnel connections still open (see [`settle`]).
static OPEN: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// Before the program ends: lets the connections it dropped close. Through
/// a tunnel, closing is a packet the tunnel sends, and a process that
/// exits first never sends it: the relay then keeps a channel we were
/// waiting on, for minutes, and the next meeting finds it taken. Waits
/// at most `limit`, and not at all when nothing is open.
pub async fn settle(limit: std::time::Duration) {
    use std::sync::atomic::Ordering;
    if OPEN.load(Ordering::SeqCst) == 0 {
        return;
    }
    let end = tokio::time::Instant::now() + limit;
    while OPEN.load(Ordering::SeqCst) > 0 && tokio::time::Instant::now() < end {
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    // The tunnel sends the close.
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
}

/// A tunnel stream as an ordinary byte stream.
fn bridge(stream: cloak_reqwest::Stream) -> tokio::io::DuplexStream {
    use std::sync::atomic::Ordering;
    let (ours, theirs) = tokio::io::duplex(256 * 1024);
    let (mut read, mut write) = tokio::io::split(theirs);
    let cloak_reqwest::Stream { tx, mut rx } = stream;
    OPEN.fetch_add(1, Ordering::SeqCst);
    tokio::spawn(async move {
        let mut buf = vec![0u8; 32 * 1024];
        loop {
            match read.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if tx.send(Bytes::copy_from_slice(&buf[..n])).await.is_err() {
                        break;
                    }
                }
            }
        }
        // Dropping tx half-closes the tunnel connection.
        drop(tx);
        OPEN.fetch_sub(1, Ordering::SeqCst);
    });
    tokio::spawn(async move {
        while let Some(data) = rx.recv().await {
            if write.write_all(&data).await.is_err() {
                break;
            }
        }
        let _ = write.shutdown().await;
    });
    ours
}

fn tls_config() -> Result<Arc<rustls::ClientConfig>, String> {
    use rustls_platform_verifier::BuilderVerifierExt;
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .and_then(|b| b.with_platform_verifier())
        .map_err(|e| format!("TLS setup: {e}"))?
        .with_no_client_auth();
    Ok(Arc::new(config))
}

/// Opens (`Send`) or joins (`Receive`) a channel on the relay.
pub async fn connect(
    relay: &RelayUrl,
    route: &Route,
    channel: u32,
    role: Role,
) -> Result<Ws, ConnectError> {
    let isolation = format!("channel:{channel}");
    connect_url(relay, route, relay.url(channel, role), &isolation).await
}

/// Opens a code's channel as its sender, letting it take another receiver
/// when one has the wrong code (`?retry`, see [`crate::relay`]): the
/// sender then confirms the session, or asks for the next receiver.
pub async fn open_code(relay: &RelayUrl, route: &Route, channel: u32) -> Result<Ws, ConnectError> {
    let isolation = format!("channel:{channel}");
    let url = format!("{}?{}", relay.url(channel, Role::Send), crate::relay::RETRY);
    connect_url(relay, route, url, &isolation).await
}

/// Opens (`Send`) or joins (`Receive`) a channel named by 64 hex digits
/// (two contacts' meeting channel, see [`crate::contacts::channel`]).
pub async fn connect_named(
    relay: &RelayUrl,
    route: &Route,
    channel: &str,
    role: Role,
) -> Result<Ws, ConnectError> {
    let isolation = format!("channel:{channel}");
    connect_url(relay, route, relay.url_named(channel, role), &isolation).await
}

/// Opens a mailbox on the relay.
pub async fn connect_mailbox(
    relay: &RelayUrl,
    route: &Route,
    id: &str,
) -> Result<Ws, ConnectError> {
    let isolation = mailbox_isolation(id);
    connect_url(
        relay,
        route,
        relay.url_for(&format!("box/{id}")),
        &isolation,
    )
    .await
}

/// Starts, all at once, the tunnels mailboxes `ids` will be opened
/// through (each its own: see [`mailbox_isolation`]), so opening them one
/// after another, with pauses, doesn't wait for a tunnel each time. The
/// relay sees nothing of it.
pub async fn prepare_mailboxes(relay: &RelayUrl, route: &Route, ids: &[&str]) {
    let isolations = ids.iter().map(|id| mailbox_isolation(id)).collect();
    prepare(relay, route, isolations).await
}

/// Starts, all at once, the tunnels named channels (two contacts' meeting
/// channels, see [`connect_named`]) will be opened through. The relay
/// sees nothing of it.
pub async fn prepare_channels(relay: &RelayUrl, route: &Route, channels: &[String]) {
    let isolations = channels.iter().map(|c| format!("channel:{c}")).collect();
    prepare(relay, route, isolations).await
}

/// Starts the tunnels for connections under `isolations`, all at once.
async fn prepare(relay: &RelayUrl, route: &Route, isolations: Vec<String>) {
    match route {
        Route::Vpn(connector) if !is_local(&relay.host) => {
            let all = isolations
                .iter()
                .map(|isolation| connector.prepare(&relay.host, relay.port, isolation));
            futures_util::future::join_all(all).await;
        }
        #[cfg(feature = "sim")]
        Route::Sim(d) => {
            let all = isolations
                .iter()
                .map(|isolation| d.prepare(&relay.host, relay.port, isolation));
            futures_util::future::join_all(all).await;
        }
        _ => {}
    }
}

/// Connects to mailbox `id` to be told when items arrive.
pub async fn watch_mailbox(relay: &RelayUrl, route: &Route, id: &str) -> Result<Ws, ConnectError> {
    let isolation = mailbox_isolation(id);
    connect_url(
        relay,
        route,
        relay.url_for(&format!("box/{id}?watch")),
        &isolation,
    )
    .await
}

/// How long the relay has to answer once connected (TLS and the
/// WebSocket handshake): a connection that goes quiet isn't waited on for
/// good.
const HANDSHAKE: std::time::Duration = std::time::Duration::from_secs(60);

/// The most bits of proof of work cloak does for the relay: about 16
/// million hashes, a few seconds on a slow machine. The hosted relay asks
/// for at most [`guard::MAX_BITS`].
pub const MAX_WORK_BITS: u8 = 24;

/// Rounds of asking with a solved challenge before giving up (the
/// difficulty can rise while one is being solved).
const WORK_ROUNDS: usize = 3;

thread_local! {
    /// Hashes tried for the relay's challenges on this thread.
    static WORK: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// For tests: how many hashes this thread has tried for the relay's
/// proof-of-work challenges.
#[doc(hidden)]
pub fn work_done() -> u64 {
    WORK.with(|w| w.get())
}

/// How one attempt to connect ended, when it didn't.
enum Attempt {
    /// `429` with a challenge: solve it and ask again.
    Challenge(String),
    Refused(ConnectError),
}

async fn connect_url(
    relay: &RelayUrl,
    route: &Route,
    url: String,
    isolation: &str,
) -> Result<Ws, ConnectError> {
    let mut proof = None;
    for _ in 0..=WORK_ROUNDS {
        match connect_once(relay, route, &url, isolation, proof.take()).await {
            Ok(ws) => return Ok(ws),
            Err(Attempt::Refused(e)) => return Err(e),
            Err(Attempt::Challenge(c)) => proof = Some(prove(relay, &c).await?),
        }
    }
    Err(ConnectError::Other(format!(
        "the relay {} is under heavy load and kept asking for more proof of work: try again \
         later",
        relay.host
    )))
}

/// Solves a challenge from the relay: the [`guard::POW_HEADER`] to send.
async fn prove(relay: &RelayUrl, challenge: &str) -> Result<String, ConnectError> {
    let bits = guard::Challenge::parse(challenge)
        .ok_or_else(|| {
            ConnectError::Other(format!(
                "the relay {} sent a proof-of-work challenge cloak can't read: update cloak",
                relay.host
            ))
        })?
        .bits;
    if bits > MAX_WORK_BITS {
        return Err(ConnectError::Other(format!(
            "the relay {} is under very heavy load and asks for more proof of work ({bits} \
             bits) than cloak does (at most {MAX_WORK_BITS}): try again later",
            relay.host
        )));
    }
    // Plenty: the chance of needing more is e^-16.
    let tries = 1u64 << (bits as u32 + 4);
    let start: u64 = crate::sim::random();
    let (nonce, used) = solve(challenge.to_string(), bits, start, tries).await;
    WORK.with(|w| w.set(w.get() + used));
    let nonce = nonce.ok_or_else(|| {
        ConnectError::Other(format!(
            "couldn't solve the relay {}'s proof-of-work challenge: try again later",
            relay.host
        ))
    })?;
    Ok(format!("{challenge}.{nonce}"))
}

/// [`guard::solve`], on a thread of its own (inline in a simulation,
/// which runs on one thread and its own clock).
async fn solve(challenge: String, bits: u8, start: u64, tries: u64) -> (Option<u64>, u64) {
    #[cfg(feature = "sim")]
    if crate::sim::active() {
        return guard::solve(&challenge, bits, start, tries);
    }
    tokio::task::spawn_blocking(move || guard::solve(&challenge, bits, start, tries))
        .await
        .unwrap_or((None, 0))
}

/// What the relay said with a refusal, cleaned for the terminal.
fn reason(body: Option<&Vec<u8>>) -> Option<String> {
    let text = String::from_utf8_lossy(body?).trim().to_string();
    let text: String = text.chars().take(300).collect();
    (!text.is_empty()).then(|| cloak_reqwest::safe::line(&text).into_owned())
}

async fn connect_once(
    relay: &RelayUrl,
    route: &Route,
    url: &str,
    isolation: &str,
    proof: Option<String>,
) -> Result<Ws, Attempt> {
    use tungstenite::client::IntoClientRequest;
    let other = |e: &dyn std::fmt::Display| {
        Attempt::Refused(ConnectError::Other(format!(
            "couldn't reach the relay {}: {e}",
            relay.host
        )))
    };
    let mut request = url.into_client_request().map_err(|e| other(&e))?;
    if let Some(p) = proof {
        let value = tungstenite::http::HeaderValue::from_str(&p).map_err(|e| other(&e))?;
        request.headers_mut().insert(guard::POW_HEADER, value);
    }
    let tcp = tcp(route, &relay.host, relay.port, isolation)
        .await
        .map_err(|e| other(&e))?;
    let io: Pin<Box<dyn Io>> = if relay.tls {
        let name =
            rustls::pki_types::ServerName::try_from(relay.host.clone()).map_err(|e| other(&e))?;
        let config = tls_config().map_err(|e| other(&e))?;
        let tls = tokio_rustls::TlsConnector::from(config).connect(name, tcp);
        let tls = tokio::time::timeout(HANDSHAKE, tls)
            .await
            .map_err(|_| other(&"it didn't answer"))?
            .map_err(|e| other(&e))?;
        Box::pin(tls)
    } else {
        tcp
    };
    let config = tungstenite::protocol::WebSocketConfig::default()
        .max_message_size(Some(MAX_MESSAGE))
        .max_frame_size(Some(MAX_MESSAGE));
    let ws = tokio_tungstenite::client_async_with_config(request, io, Some(config));
    let ws = tokio::time::timeout(HANDSHAKE, ws)
        .await
        .map_err(|_| other(&"it didn't answer"))?;
    match ws {
        Ok((ws, _)) => Ok(ws),
        Err(tungstenite::Error::Http(resp)) => {
            let challenge = resp
                .headers()
                .get(guard::CHALLENGE_HEADER)
                .and_then(|v| v.to_str().ok());
            match (resp.status().as_u16(), challenge) {
                (429, Some(c)) => Err(Attempt::Challenge(c.to_string())),
                (409, _) => Err(Attempt::Refused(ConnectError::Taken)),
                (404, _) => Err(Attempt::Refused(ConnectError::NotFound)),
                // The relay's own reason (too many live transfers, say), or
                // Cloudflare's answer once a free plan's daily limit is
                // used up.
                (429 | 503, _) => Err(other(&reason(resp.body().as_ref()).unwrap_or_else(|| {
                    "the relay is over its daily limit: try again later, or run your own \
                         (`cloak relay`)"
                        .into()
                }))),
                (s, _) => Err(other(&format!("HTTP {s}"))),
            }
        }
        Err(e) => Err(other(&e)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relay_urls() {
        let r = RelayUrl::parse("wss://relay.cloak-rs.com").unwrap();
        assert_eq!(
            r.url(7, Role::Send),
            "wss://relay.cloak-rs.com:443/v1/7/send"
        );
        let r = RelayUrl::parse("ws://127.0.0.1:4000/x/").unwrap();
        assert_eq!(
            r.url(7, Role::Receive),
            "ws://127.0.0.1:4000/x/v1/7/receive"
        );
        let r = RelayUrl::parse("ws://[::1]:9").unwrap();
        assert_eq!(r.url(1, Role::Send), "ws://[::1]:9/v1/1/send");
        assert!(RelayUrl::parse("http://x").is_err());
        assert!(RelayUrl::parse("ws://:80").is_err());
    }

    #[test]
    fn never_direct_unless_asked() {
        let none = || Err::<(), String>("no VPN configured: set ...".into());
        assert_eq!(plan(false, none(), false), Ok(Plan::Tor));
        assert_eq!(plan(true, none(), false), Ok(Plan::Direct));
        assert_eq!(plan(true, none(), true), Ok(Plan::Direct));
        assert_eq!(plan(false, Ok(()), false), Ok(Plan::Configured(())));
        // Settings that couldn't be read aren't "none": not even Tor, and
        // the error says how to opt in.
        let e = plan(false, none(), true).unwrap_err();
        assert!(
            e.contains("--direct") && e.contains("CLOAK_SEND_DIRECT"),
            "{e}"
        );
        let e = plan(false, Err::<(), _>("bad key".into()), false).unwrap_err();
        assert_eq!(e, "bad key");
    }

    /// Without the `tor` feature there's no Tor to fall back on: an error
    /// that says how to connect directly, never a direct connection.
    #[cfg(not(feature = "tor"))]
    #[tokio::test]
    async fn no_tor_is_an_error() {
        let e = Route::tor().await.err().unwrap();
        assert!(
            e.contains("--direct") && e.contains("CLOAK_SEND_DIRECT"),
            "{e}"
        );
    }

    /// A relay "on this machine" is reached outside the tunnel only at a
    /// loopback address: `localhost` is resolved and checked.
    #[tokio::test]
    async fn a_local_relay_is_reached_only_on_loopback() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        let s = loopback("localhost", port).await.unwrap();
        assert!(s.peer_addr().unwrap().ip().is_loopback());
        let e = loopback("10.0.0.1", 9).await.unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::PermissionDenied);
        assert!(
            e.to_string().contains("doesn't resolve to this machine"),
            "{e}"
        );
    }

    #[test]
    fn local_relays_and_isolation_keys() {
        assert!(is_local("127.0.0.1") && is_local("::1") && is_local("LocalHost"));
        assert!(!is_local("relay.cloak-rs.com") && !is_local("10.0.0.1"));
        let (a, b) = ("a".repeat(64), "b".repeat(64));
        assert_ne!(mailbox_isolation(&a), mailbox_isolation(&b));
        assert_eq!(mailbox_isolation(&a), mailbox_isolation(&a));
    }
}
