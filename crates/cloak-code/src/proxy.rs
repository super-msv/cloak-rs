//! The sandbox's way out: an HTTP proxy (CONNECT, and plain `http://`
//! requests) that cloak-code runs outside the sandbox. Every connection
//! goes through cloak's routes (the VPN, or Tor), never to this machine or
//! your local network, and is logged.
//!
//! The [`Egress`] trait decides each connection and records it; cloak-code
//! plugs in cloak-agents' egress policy (`crate::agents::ProxyEgress`), so
//! commands' connections land in the same audit log as the agent's own
//! requests (`cloak agent log --agent code`).

use std::collections::{BTreeSet, VecDeque};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::SystemTime;

use bytes::Bytes;
pub use cloak_agents::egress::Route;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::net::{Network, is_lan};

/// One connection, as logged.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    /// When.
    pub at: SystemTime,
    /// Where to.
    pub host: String,
    /// Port.
    pub port: u16,
    /// Whether it went out.
    pub allowed: bool,
    /// Why not, or how ("VPN", "Tor", "direct").
    pub note: String,
}

/// Called when an allowed connection ends: the bytes it moved (both ways),
/// and why it failed, if it did.
pub type Done = Box<dyn FnOnce(u64, Option<&str>) + Send>;

/// What [`Egress::approve`] returns: done when the user has answered (or
/// there was nothing to ask).
pub type Approval<'a> = std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send + 'a>>;

/// Decides and records the sandbox's connections.
pub trait Egress: Send + Sync {
    /// Before [`Egress::open`]: a chance to ask the user about a
    /// connection the policy would refuse (the egress-approval question),
    /// so that `open` lets it through if they said yes. Nothing by
    /// default.
    fn approve<'a>(&'a self, _host: &'a str, _port: u16) -> Approval<'a> {
        Box::pin(std::future::ready(()))
    }
    /// Whether a connection to `host:port` may go out by `route`
    /// (Err: why not); the [`Done`] is called when it ends.
    fn open(&self, host: &str, port: u16, route: &Route) -> Result<Done, String>;
    /// Logs one, for the session's own list (`/permissions`).
    fn record(&self, record: Record);
    /// Who its connections are for (`connect` for commands, an MCP
    /// server's name, `claude-cli`, `hook:NAME`), for a [`Gate`].
    fn who(&self) -> String {
        "connect".into()
    }
    /// The isolation key its connections leave under (a Tor circuit or
    /// VPN stream of their own): None for the sandbox's shared one. The
    /// browser gives each site its own.
    fn isolation(&self) -> Option<String> {
        None
    }
    /// Checked first, before anything else about a connection (Err: why
    /// it's refused). The browser admits only connections for requests
    /// its pages made, as it saw them.
    fn admit(&self, _host: &str, _port: u16) -> Result<(), String> {
        Ok(())
    }
}

/// A check before each connection through the proxy, after the route is
/// known (cloak-code's `PreEgress` hooks): Err refuses it, saying why.
/// It's set on the [`Network`] and holds for every proxy over it, except
/// a hook's own (`hook:...`), which it would otherwise run into.
#[async_trait::async_trait]
pub trait Gate: Send + Sync {
    /// Whether `who` may connect to `host:port` by `route`.
    async fn check(&self, host: &str, port: u16, route: &Route, who: &str) -> Result<(), String>;
}

/// Allows everything (but local addresses, refused before this), keeps
/// the last thousand connections in memory.
#[derive(Default)]
pub struct AuditLog {
    log: Mutex<VecDeque<Record>>,
}

impl AuditLog {
    /// The connections so far, oldest first.
    pub fn records(&self) -> Vec<Record> {
        self.log.lock().unwrap().iter().cloned().collect()
    }
}

impl Egress for AuditLog {
    fn open(&self, _host: &str, _port: u16, _route: &Route) -> Result<Done, String> {
        Ok(Box::new(|_, _| {}))
    }

    fn record(&self, record: Record) {
        tracing::debug!(?record, "sandbox connection");
        let mut log = self.log.lock().unwrap();
        if log.len() >= 1000 {
            log.pop_front();
        }
        log.push_back(record);
    }
}

/// A running proxy.
pub struct Proxy {
    /// Its port on 127.0.0.1.
    pub port: u16,
    /// Its socket (Unix), for the namespaced sandbox.
    pub socket: Option<PathBuf>,
    /// `user:password` it wants.
    pub auth: String,
    local: Arc<Mutex<BTreeSet<u16>>>,
    creds: Creds,
}

/// The credentials a proxy takes (the `Proxy-Authorization` header each
/// wants), each with the policy its connections go by.
type Creds = Arc<Mutex<std::collections::HashMap<String, Arc<dyn Egress>>>>;

/// A random `cloak:…` credential.
fn new_auth() -> String {
    format!(
        "cloak:{:016x}{:016x}",
        rand::random::<u64>(),
        rand::random::<u64>()
    )
}

/// Ports on this machine that are never reachable through the proxy, even
/// when asked: cloak's own (the tunnel's SOCKS port, the relay, and their
/// settings), which would be a way around the proxy's checks.
pub fn reserved_ports() -> Vec<u16> {
    let mut v = vec![1080, 4000];
    for k in ["CLOAK_SOCKS_LISTEN", "CLOAK_RELAY_LISTEN"] {
        if let Some(p) = std::env::var(k)
            .ok()
            .and_then(|a| a.rsplit_once(':').and_then(|(_, p)| p.parse().ok()))
        {
            v.push(p);
        }
    }
    v
}

impl Proxy {
    /// Lets commands reach a server on this machine at `port` (a dev
    /// server you started), on 127.0.0.1 or ::1, directly. Only when you
    /// ask; never the proxy's own port or cloak's ([`reserved_ports`]).
    pub fn allow_local_port(&self, port: u16) -> Result<(), String> {
        if port == 0 || port == self.port || reserved_ports().contains(&port) {
            return Err(format!(
                "port {port} on this machine is cloak's own: the sandbox can't be allowed to it"
            ));
        }
        self.local.lock().unwrap().insert(port);
        Ok(())
    }

    /// Takes a port back.
    pub fn forbid_local_port(&self, port: u16) {
        self.local.lock().unwrap().remove(&port);
    }

    /// The ports on this machine commands may reach.
    pub fn local_ports(&self) -> Vec<u16> {
        self.local.lock().unwrap().iter().copied().collect()
    }

    /// A second credential (`user:password`) for the same proxy, whose
    /// connections go by `egress` instead: a subagent's commands get one,
    /// so they're decided and logged as that subagent (`code/explore`).
    pub fn credential(&self, egress: Arc<dyn Egress>) -> String {
        let auth = new_auth();
        self.creds
            .lock()
            .unwrap()
            .insert(format!("Basic {}", base64(auth.as_bytes())), egress);
        auth
    }

    /// Takes a credential from [`Proxy::credential`] back.
    pub fn revoke(&self, auth: &str) {
        if auth != self.auth {
            self.creds
                .lock()
                .unwrap()
                .remove(&format!("Basic {}", base64(auth.as_bytes())));
        }
    }
}

/// Parses an IPv4 address the way `inet_aton` does (and so resolvers and
/// many programs): `127.1`, `0x7f000001`, `2130706433`, `0177.0.0.1`.
fn loose_ipv4(h: &str) -> Option<std::net::Ipv4Addr> {
    let num = |s: &str| -> Option<u64> {
        if let Some(x) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
            u64::from_str_radix(x, 16).ok()
        } else if s.len() > 1 && s.starts_with('0') {
            u64::from_str_radix(&s[1..], 8).ok()
        } else {
            s.parse().ok()
        }
    };
    let parts: Vec<u64> = h.split('.').map(num).collect::<Option<_>>()?;
    let (last, head) = parts.split_last()?;
    if head.len() > 3 || head.iter().any(|p| *p > 255) {
        return None;
    }
    let width = 8 * (4 - head.len() as u32);
    if *last >= 1u64 << width {
        return None;
    }
    let mut n: u64 = 0;
    for (i, p) in head.iter().enumerate() {
        n |= p << (24 - 8 * i);
    }
    Some(std::net::Ipv4Addr::from((n | last) as u32))
}

/// Whether an address is this machine, the local network, or anything
/// else that isn't a public address on the internet: loopback, private,
/// link-local, CGNAT (Tailscale), unspecified (0.0.0.0 reaches this
/// machine), broadcast, multicast, reserved, and the same inside IPv6
/// (mapped, NAT64, 6to4).
pub fn is_local_ip(ip: IpAddr) -> bool {
    let v4 = |a: std::net::Ipv4Addr| {
        let o = a.octets();
        a.is_loopback()
            || is_lan(IpAddr::V4(a))
            || a.is_multicast()
            || o[0] == 0
            || o[0] >= 240
            || (o[0] == 192 && o[1] == 0 && o[2] == 0)
            || (o[0] == 198 && (o[1] & 0xfe) == 18)
    };
    match ip {
        IpAddr::V4(a) => v4(a),
        IpAddr::V6(a) => {
            let s = a.segments();
            let embedded = |hi: u16, lo: u16| {
                std::net::Ipv4Addr::new((hi >> 8) as u8, hi as u8, (lo >> 8) as u8, lo as u8)
            };
            a.is_loopback()
                || a.is_multicast()
                || is_lan(ip)
                || a.to_ipv4_mapped().is_some_and(v4)
                // ::a.b.c.d (deprecated, still routed by some stacks)
                || (s[..6] == [0; 6] && v4(embedded(s[6], s[7])))
                // 64:ff9b::/96, NAT64
                || (s[0] == 0x64 && s[1] == 0xff9b && s[2..6] == [0; 4] && v4(embedded(s[6], s[7])))
                // 2002::/16, 6to4
                || (s[0] == 0x2002 && v4(embedded(s[1], s[2])))
        }
    }
}

/// Whether a host is this machine (for the ports you allow).
fn is_this_machine(host: &str) -> bool {
    let h = host.to_ascii_lowercase();
    h == "localhost"
        || h.ends_with(".localhost")
        || h.parse::<IpAddr>()
            .ok()
            .or_else(|| loose_ipv4(&h).map(IpAddr::V4))
            .is_some_and(|ip| ip.is_loopback() || ip.to_canonical().is_loopback())
}

/// Why a host is refused before anything: this machine, the local
/// network.
pub fn local_target(host: &str) -> Option<String> {
    let h = host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_ascii_lowercase();
    let local = match h.parse::<IpAddr>() {
        // Any address that isn't public (IPv6 forms that carry a local IPv4
        // one, such as ::ffff:127.0.0.1, NAT64 and 6to4, included), and every
        // other spelling of this machine.
        Ok(ip) => is_local_ip(ip) || !cloak_reqwest::address::is_public(ip),
        Err(_) => match loose_ipv4(&h) {
            Some(ip) => {
                is_local_ip(IpAddr::V4(ip)) || !cloak_reqwest::address::is_public(IpAddr::V4(ip))
            }
            None => {
                h == "localhost"
                    || h.ends_with(".localhost")
                    || h.ends_with(".local")
                    || h.ends_with(".lan")
                    || h.ends_with(".internal")
                    || h.ends_with(".home.arpa")
                    || h.ends_with(".localdomain")
                    || !h.contains('.')
            }
        },
    };
    local.then(|| {
        format!("{host} is on this machine or your local network: the sandbox can't reach it")
    })
}

/// Whether a host name or address is well-formed: letters, digits, `.`,
/// `-`, `_`, or an IPv6 address. Anything else (`@`, `%`, spaces...) is
/// refused rather than guessed at.
fn valid_host(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= 253
        && (host.parse::<std::net::Ipv6Addr>().is_ok()
            || host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-' || b == b'_'))
}

/// How long a client has to send its request head.
const HEAD_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

pub(crate) fn base64(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for c in data.chunks(3) {
        let b = [c[0], *c.get(1).unwrap_or(&0), *c.get(2).unwrap_or(&0)];
        let n = (b[0] as u32) << 16 | (b[1] as u32) << 8 | b[2] as u32;
        for i in 0..4 {
            if i <= c.len() {
                out.push(T[(n >> (18 - 6 * i) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// Starts the proxy: on 127.0.0.1 and, on Unix, a socket in `dir`.
pub async fn start(
    network: Arc<Network>,
    egress: Arc<dyn Egress>,
    dir: &Path,
) -> std::io::Result<Proxy> {
    start_with(network, egress, dir, false).await
}

/// [`start`], where connections through the socket need no credential
/// (they go by `egress`): for programs that can't give one (a browser
/// with a window would ask for it), in the full Linux sandbox, whose
/// network reaches only this socket. The port on 127.0.0.1, which any
/// program here could reach, still wants the credential.
pub async fn start_open(
    network: Arc<Network>,
    egress: Arc<dyn Egress>,
    dir: &Path,
) -> std::io::Result<Proxy> {
    start_with(network, egress, dir, true).await
}

async fn start_with(
    network: Arc<Network>,
    egress: Arc<dyn Egress>,
    dir: &Path,
    open: bool,
) -> std::io::Result<Proxy> {
    let auth = new_auth();
    let open_egress = open.then(|| egress.clone());
    let creds: Creds = Arc::default();
    creds
        .lock()
        .unwrap()
        .insert(format!("Basic {}", base64(auth.as_bytes())), egress);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    let local = Arc::new(Mutex::new(BTreeSet::new()));
    let shared = Arc::new(Shared {
        network,
        creds: creds.clone(),
        local: local.clone(),
        open: None,
    });
    let s = shared.clone();
    tokio::spawn(async move {
        while let Ok((conn, _)) = listener.accept().await {
            let s = s.clone();
            tokio::spawn(async move { s.handle(conn).await });
        }
    });
    #[cfg(not(unix))]
    let _ = open_egress;
    #[cfg(unix)]
    let socket = {
        std::fs::create_dir_all(dir)?;
        let path = dir.join("proxy.sock");
        let _ = std::fs::remove_file(&path);
        let ul = tokio::net::UnixListener::bind(&path)?;
        let s = Arc::new(Shared {
            network: shared.network.clone(),
            creds: shared.creds.clone(),
            local: shared.local.clone(),
            open: open_egress,
        });
        tokio::spawn(async move {
            while let Ok((conn, _)) = ul.accept().await {
                let s = s.clone();
                tokio::spawn(async move { s.handle(conn).await });
            }
        });
        Some(path)
    };
    #[cfg(not(unix))]
    let socket = {
        let _ = dir;
        None
    };
    Ok(Proxy {
        port,
        socket,
        auth,
        local,
        creds,
    })
}

struct Shared {
    network: Arc<Network>,
    /// The credentials it takes, each with its policy.
    creds: Creds,
    /// Ports on this machine you allowed.
    local: Arc<Mutex<BTreeSet<u16>>>,
    /// The policy of connections without a credential (only on the
    /// socket of a proxy from [`start_open`]).
    open: Option<Arc<dyn Egress>>,
}

/// A parsed request head.
#[derive(Debug, PartialEq, Eq)]
pub struct Head {
    /// CONNECT or not.
    pub connect: bool,
    /// Where to.
    pub host: String,
    /// Port.
    pub port: u16,
    /// What to send on (plain HTTP: the request in origin form).
    pub forward: Vec<u8>,
    /// The Proxy-Authorization header.
    pub auth: Option<String>,
    /// Plain HTTP: the request body's length, when the head says it
    /// (`Content-Length`, or no body at all); None with a
    /// `Transfer-Encoding`. Only that much of what the program sends goes
    /// on: a second request on the connection never does, so each one
    /// gets its own policy decision.
    pub body: Option<u64>,
}

/// Parses a proxy request head (without the final blank line).
pub fn parse_head(head: &str) -> Result<Head, String> {
    let mut lines = head.split("\r\n");
    let first = lines.next().unwrap_or("");
    let mut parts = first.split(' ');
    let (method, target, version) = (
        parts.next().unwrap_or(""),
        parts.next().unwrap_or(""),
        parts.next().unwrap_or("HTTP/1.1"),
    );
    let mut auth = None;
    let mut headers = Vec::new();
    let mut lengths = Vec::new();
    let mut chunked = false;
    for l in lines {
        let lower = l.to_ascii_lowercase();
        if let Some(v) = lower.strip_prefix("content-length:") {
            lengths.push(v.trim().parse::<u64>().ok());
        }
        if lower.starts_with("transfer-encoding:") {
            chunked = true;
        }
        if let Some(v) = lower.strip_prefix("proxy-authorization:") {
            auth = Some(l[l.len() - v.len()..].trim().to_string());
        } else if lower.starts_with("proxy-") || lower.starts_with("connection:") {
        } else if !l.is_empty() {
            headers.push(l);
        }
    }
    if method.eq_ignore_ascii_case("CONNECT") {
        let (host, port) = target
            .rsplit_once(':')
            .and_then(|(h, p)| Some((h.to_string(), p.parse().ok()?)))
            .ok_or_else(|| format!("bad CONNECT target {target}"))?;
        let host = host
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_string();
        if !valid_host(&host) || port == 0 {
            return Err(format!("bad CONNECT target {target}"));
        }
        return Ok(Head {
            connect: true,
            host,
            port,
            forward: Vec::new(),
            auth,
            body: None,
        });
    }
    let rest = target
        .strip_prefix("http://")
        .ok_or("only http:// requests and CONNECT go through this proxy")?;
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    if authority.contains('@') {
        return Err("user names in proxy requests aren't supported".into());
    }
    let (host, port) = crate::net::host_port(&format!("http://{authority}"))?;
    if !valid_host(&host) || port == 0 {
        return Err(format!("bad address {authority}"));
    }
    let mut forward = format!("{method} {path} {version}\r\n");
    for h in headers {
        forward.push_str(h);
        forward.push_str("\r\n");
    }
    forward.push_str("Connection: close\r\n\r\n");
    let body = match lengths.as_slice() {
        _ if chunked => None,
        [] => Some(0),
        [Some(n)] => Some(*n),
        _ => return Err("a bad or repeated Content-Length".into()),
    };
    Ok(Head {
        connect: false,
        host,
        port,
        forward: forward.into_bytes(),
        auth,
        body,
    })
}

trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}

impl Shared {
    async fn handle<S: AsyncRead + AsyncWrite + Unpin + Send>(&self, mut conn: S) {
        let mut buf = Vec::new();
        let mut chunk = [0u8; 4096];
        let read_head = async {
            loop {
                if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    return Some(i);
                }
                if buf.len() > 64 * 1024 {
                    return None;
                }
                match conn.read(&mut chunk).await {
                    Ok(0) | Err(_) => return None,
                    Ok(n) => buf.extend_from_slice(&chunk[..n]),
                }
            }
        };
        // A request head within 30 seconds, or the connection is dropped.
        let Ok(Some(end)) = tokio::time::timeout(HEAD_TIMEOUT, read_head).await else {
            return;
        };
        let head_text = String::from_utf8_lossy(&buf[..end]).into_owned();
        let rest = buf[end + 4..].to_vec();
        let head = match parse_head(&head_text) {
            Ok(h) => h,
            Err(e) => return refuse(&mut conn, 400, &e).await,
        };
        let egress = head
            .auth
            .as_deref()
            .and_then(|a| self.creds.lock().unwrap().get(a).cloned())
            .or_else(|| self.open.clone());
        let Some(egress) = egress else {
            let _ = conn
                .write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"cloak\"\r\nContent-Length: 0\r\n\r\n")
                .await;
            return;
        };
        let mut record = Record {
            at: SystemTime::now(),
            host: head.host.clone(),
            port: head.port,
            allowed: false,
            note: String::new(),
        };
        if let Err(why) = egress.admit(&head.host, head.port) {
            record.note = why.clone();
            egress.record(record);
            return refuse(&mut conn, 403, &why).await;
        }
        let host = head.host.trim_end_matches('.');
        let allowed_here = is_this_machine(host) && self.local.lock().unwrap().contains(&head.port);
        if allowed_here {
            // A port on this machine you allowed: straight there (never
            // over a network).
            // An address as it is; a name (`localhost`) both loopback
            // addresses, each tried (RFC 6761).
            let bare = host.trim_start_matches('[').trim_end_matches(']');
            let addrs: Vec<std::net::SocketAddr> = match bare.parse::<IpAddr>() {
                Ok(ip) if ip.is_ipv6() => vec![(ip, head.port).into()],
                Ok(_) => vec![(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), head.port).into()],
                Err(_) => vec![
                    (IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), head.port).into(),
                    (IpAddr::V6(std::net::Ipv6Addr::LOCALHOST), head.port).into(),
                ],
            };
            let addr = addrs[0].ip();
            return match cloak_reqwest::connect::any(&addrs).await {
                Ok(upstream) => {
                    record.allowed = true;
                    record.note = "this machine (a port you allowed)".into();
                    egress.record(record);
                    let _ = self.pipe(conn, Box::new(upstream), &head, rest).await;
                }
                Err(e) => {
                    let why = format!("{addr}:{}: {e}", head.port);
                    record.note = why.clone();
                    egress.record(record);
                    refuse(&mut conn, 502, &why).await
                }
            };
        }
        if let Some(why) = local_target(&head.host) {
            let why = if is_this_machine(host) {
                format!(
                    "{why}. To let commands reach a server you run on this machine, allow its \
                     port (cloak's own ports never are)"
                )
            } else {
                why
            };
            record.note = why.clone();
            egress.record(record);
            return refuse(&mut conn, 403, &why).await;
        }
        // The route first, so the policy decides knowing it.
        let (connector, route) = match self.route().await {
            Ok(r) => r,
            Err(e) => {
                record.note = e.clone();
                egress.record(record);
                return refuse(&mut conn, 502, &e).await;
            }
        };
        let who = egress.who();
        if !who.starts_with("hook:")
            && let Some(gate) = self.network.gate()
            && let Err(why) = gate.check(&head.host, head.port, &route, &who).await
        {
            record.note = why.clone();
            egress.record(record);
            return refuse(&mut conn, 403, &why).await;
        }
        // A host the policy would refuse: the user may let it through.
        egress.approve(&head.host, head.port).await;
        let done = match egress.open(&head.host, head.port, &route) {
            Ok(d) => d,
            Err(why) => {
                record.note = why.clone();
                egress.record(record);
                return refuse(&mut conn, 403, &why).await;
            }
        };
        let key = egress
            .isolation()
            .unwrap_or_else(|| "cloak-code sandbox".to_string());
        let upstream = match self.connect(connector, &head.host, head.port, &key).await {
            Ok((s, how)) => {
                record.allowed = true;
                record.note = how;
                s
            }
            Err(e) => {
                record.note = e.clone();
                egress.record(record);
                done(0, Some(&e));
                return refuse(&mut conn, 502, &e).await;
            }
        };
        egress.record(record);
        match self.pipe(conn, upstream, &head, rest).await {
            Ok(n) => done(n, None),
            Err((n, e)) => done(n, Some(&e)),
        }
    }

    /// Answers the request and moves bytes both ways until either side
    /// closes: the bytes moved, or those and why it failed.
    async fn pipe<S: AsyncRead + AsyncWrite + Unpin + Send>(
        &self,
        mut conn: S,
        mut upstream: Box<dyn Io>,
        head: &Head,
        rest: Vec<u8>,
    ) -> Result<u64, (u64, String)> {
        let mut sent = rest.len() as u64;
        if head.connect {
            if conn
                .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                .await
                .is_err()
            {
                return Err((0, "the program went away".into()));
            }
            if !rest.is_empty() && upstream.write_all(&rest).await.is_err() {
                return Err((0, "the connection closed".into()));
            }
        } else {
            sent = head.forward.len() as u64;
            // Only this request's body goes on, never what follows it.
            let first = match head.body {
                Some(n) => &rest[..rest.len().min(n as usize)],
                None => &rest[..],
            };
            sent += first.len() as u64;
            if upstream.write_all(&head.forward).await.is_err()
                || upstream.write_all(first).await.is_err()
            {
                return Err((0, "the connection closed".into()));
            }
            if let Some(n) = head.body {
                let left = n - first.len() as u64;
                let (mut from_conn, mut to_conn) = tokio::io::split(conn);
                let (mut from_up, mut to_up) = tokio::io::split(upstream);
                // The rest of the body up (whatever the program sends after
                // it is never read), the answer down, until the server is
                // done.
                let (a, b) = {
                    let up = async {
                        let mut body = (&mut from_conn).take(left);
                        tokio::io::copy(&mut body, &mut to_up).await
                    };
                    let down = tokio::io::copy(&mut from_up, &mut to_conn);
                    tokio::pin!(up, down);
                    let mut a = None;
                    let b = loop {
                        tokio::select! {
                            r = &mut up, if a.is_none() => a = Some(r),
                            r = &mut down => break r,
                        }
                    };
                    (a.unwrap_or(Ok(0)), b)
                };
                let _ = to_conn.shutdown().await;
                return match (a, b) {
                    (Ok(a), Ok(b)) => Ok(sent + a + b),
                    (Err(e), _) | (_, Err(e)) => Err((sent, e.to_string())),
                };
            }
        }
        match tokio::io::copy_bidirectional(&mut conn, &mut upstream).await {
            Ok((a, b)) => Ok(sent + a + b),
            Err(e) => Err((sent, e.to_string())),
        }
    }

    /// How connections go now: the connector (`None`: directly, as asked)
    /// and the route, for the policy.
    async fn route(&self) -> Result<(Option<cloak_reqwest::Connector>, Route), String> {
        route(&self.network).await
    }

    async fn connect(
        &self,
        connector: Option<cloak_reqwest::Connector>,
        host: &str,
        port: u16,
        key: &str,
    ) -> Result<(Box<dyn Io>, String), String> {
        let Some(connector) = connector else {
            // Asked for: resolved here, and never to a local address, nor
            // an onion address (Tor only, never DNS).
            cloak_reqwest::onion::check(host).map_err(|e| e.to_string())?;
            let addrs: Vec<_> = tokio::net::lookup_host((host, port))
                .await
                .map_err(|e| format!("{host}: {e}"))?
                .collect();
            if let Some(a) = addrs
                .iter()
                .find(|a| is_local_ip(a.ip()) || !cloak_reqwest::address::is_public(a.ip()))
            {
                return Err(format!(
                    "{host} resolves to {}, a local address: refused",
                    a.ip()
                ));
            }
            // Every address, families interleaved, until one answers.
            let s = cloak_reqwest::connect::any(&addrs)
                .await
                .map_err(|e| format!("{host}:{port}: {e}"))?;
            return Ok((Box::new(s), "direct".into()));
        };
        let how = if connector.is_tor() { "Tor" } else { "VPN" };
        // The tunnel looks the name up: only to public addresses (a name
        // can't lead into the VPN's network, nor rebind to this machine).
        let (stream, _) = connector
            .connect_public_via(host, port, key)
            .await
            .map_err(|e| format!("{host}:{port}: {e}"))?;
        Ok((Box::new(bridge(stream)), how.into()))
    }
}

/// How connections over `network` go now: the connector (`None`:
/// directly, as asked) and the route, for the policy. Refused in offline
/// mode, and decided again each time (`/route` switches the network in
/// place).
pub async fn route(network: &Network) -> Result<(Option<cloak_reqwest::Connector>, Route), String> {
    let plan = network.plan()?;
    if network.is_direct() {
        return Ok((None, Route::Direct));
    }
    let connector = network
        .connector()
        .await?
        .ok_or("no route for the sandbox's connections")?;
    let route = if connector.is_tor() {
        Route::Tor
    } else {
        Route::Vpn {
            country: match plan {
                crate::net::CloudPlan::Vpn(c) if c.len() == 1 => Some(c[0].to_ascii_lowercase()),
                _ => None,
            },
        }
    };
    Ok((Some(connector), route))
}

async fn refuse<S: AsyncWrite + Unpin>(conn: &mut S, status: u16, why: &str) {
    let reason = match status {
        400 => "Bad Request",
        403 => "Forbidden",
        _ => "Bad Gateway",
    };
    let body = format!("cloak-code: {why}\n");
    let _ = conn
        .write_all(
            format!(
                "HTTP/1.1 {status} {reason}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
            .as_bytes(),
        )
        .await;
}

/// A tunnel stream as an ordinary byte stream.
fn bridge(stream: cloak_reqwest::Stream) -> tokio::io::DuplexStream {
    let (ours, theirs) = tokio::io::duplex(256 * 1024);
    let (mut read, mut write) = tokio::io::split(theirs);
    let cloak_reqwest::Stream { tx, mut rx } = stream;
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn heads() {
        let h = parse_head("CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\nProxy-Authorization: Basic abc").unwrap();
        assert!(h.connect);
        assert_eq!((h.host.as_str(), h.port), ("example.com", 443));
        assert_eq!(h.auth.as_deref(), Some("Basic abc"));
        let h = parse_head("GET http://example.com/a?b HTTP/1.1\r\nHost: example.com\r\nProxy-Connection: keep-alive\r\nConnection: keep-alive\r\nAccept: */*").unwrap();
        assert!(!h.connect);
        assert_eq!(h.port, 80);
        let f = String::from_utf8(h.forward).unwrap();
        assert_eq!(
            f,
            "GET /a?b HTTP/1.1\r\nHost: example.com\r\nAccept: */*\r\nConnection: close\r\n\r\n"
        );
        assert!(parse_head("GET https://x/ HTTP/1.1").is_err());
        let h = parse_head("CONNECT [2001:db8::1]:443 HTTP/1.1").unwrap();
        assert_eq!(h.host, "2001:db8::1");
    }

    #[test]
    fn local_targets_refused() {
        for h in [
            "127.0.0.1",
            "localhost",
            "[::1]",
            "192.168.1.1",
            "10.0.0.1",
            "printer.local",
            "router",
            "169.254.169.254",
            // Other spellings of this machine.
            "0.0.0.0",
            "0",
            "127.1",
            "127.0.0.1.",
            "0x7f000001",
            "2130706433",
            "0177.0.0.1",
            "LOCALHOST",
            "app.localhost",
            "[::]",
            "[::ffff:127.0.0.1]",
            "[::ffff:192.168.0.1]",
            "[::127.0.0.1]",
            "[64:ff9b::7f00:1]",
            "[2002:c0a8:0101::1]",
            "[fe80::1]",
            "[fd00::1]",
            // Tailscale, reserved, benchmarking, multicast.
            "100.100.100.100",
            "240.0.0.1",
            "255.255.255.255",
            "198.18.0.1",
            "224.0.0.251",
            "host.localdomain",
            "[::ffff:a9fe:a9fe]",
            "[2002:7f00:1::1]",
        ] {
            assert!(local_target(h).is_some(), "{h}");
        }
        for h in [
            "example.com",
            "1.1.1.1",
            "crates.io",
            "1e100.net",
            "[2606:4700::1111]",
            "[::ffff:1.1.1.1]",
        ] {
            assert!(local_target(h).is_none(), "{h}");
        }
    }

    #[test]
    fn loose_ipv4_like_inet_aton() {
        let ip = |s: &str| loose_ipv4(s).map(|a| a.to_string());
        assert_eq!(ip("127.1").as_deref(), Some("127.0.0.1"));
        assert_eq!(ip("10.1.2").as_deref(), Some("10.1.0.2"));
        assert_eq!(ip("0x7f.0.0.1").as_deref(), Some("127.0.0.1"));
        assert_eq!(ip("017700000001").as_deref(), Some("127.0.0.1"));
        assert_eq!(ip("1.1.1.1").as_deref(), Some("1.1.1.1"));
        for bad in [
            "256.1.1.1",
            "1.2.3.4.5",
            "1.2.3.256",
            "example.com",
            "",
            "1..2",
        ] {
            assert_eq!(ip(bad), None, "{bad}");
        }
    }

    #[test]
    fn odd_targets_refused() {
        for head in [
            "CONNECT evil.com:443@127.0.0.1:22 HTTP/1.1",
            "CONNECT example.com:0 HTTP/1.1",
            "CONNECT [fe80::1%eth0]:443 HTTP/1.1",
            "CONNECT exa mple.com:443 HTTP/1.1",
            "GET http://user@127.0.0.1:22/ HTTP/1.1",
            "GET http://example.com%2f@127.0.0.1/ HTTP/1.1",
        ] {
            assert!(parse_head(head).is_err(), "{head}");
        }
    }

    #[test]
    fn base64_matches() {
        assert_eq!(
            base64(b"Aladdin:open sesame"),
            "QWxhZGRpbjpvcGVuIHNlc2FtZQ=="
        );
        assert_eq!(base64(b"ab"), "YWI=");
        assert_eq!(base64(b""), "");
    }

    #[tokio::test]
    async fn refuses_without_auth_and_local_targets() {
        use clap::Parser;
        #[derive(Parser)]
        struct A {
            #[command(flatten)]
            vpn: cloak_reqwest::cli::VpnArgs,
            #[command(flatten)]
            tor: cloak_reqwest::cli::TorArgs,
        }
        let a = A::try_parse_from(["x"]).unwrap();
        let network = Network::new(true, a.vpn, a.tor);
        let log = Arc::new(AuditLog::default());
        let dir = tempfile::tempdir().unwrap();
        let p = start(network, log.clone(), dir.path()).await.unwrap();
        let ask = |req: String| async move {
            let mut s = tokio::net::TcpStream::connect(("127.0.0.1", p.port))
                .await
                .unwrap();
            s.write_all(req.as_bytes()).await.unwrap();
            let mut out = String::new();
            s.read_to_string(&mut out).await.unwrap();
            out
        };
        let out = ask("CONNECT example.com:443 HTTP/1.1\r\n\r\n".into()).await;
        assert!(out.starts_with("HTTP/1.1 407"), "{out}");
        let auth = format!("Basic {}", base64(p.auth.as_bytes()));
        let out = ask(format!(
            "CONNECT 127.0.0.1:22 HTTP/1.1\r\nProxy-Authorization: {auth}\r\n\r\n"
        ))
        .await;
        assert!(
            out.starts_with("HTTP/1.1 403") && out.contains("local network"),
            "{out}"
        );
        let recs = log.records();
        assert_eq!(recs.len(), 1);
        assert!(!recs[0].allowed && recs[0].host == "127.0.0.1");
        // The same over its socket, with a plain request.
        #[cfg(unix)]
        {
            let mut s = tokio::net::UnixStream::connect(p.socket.as_ref().unwrap())
                .await
                .unwrap();
            s.write_all(format!("GET http://192.168.1.1/ HTTP/1.1\r\nHost: 192.168.1.1\r\nProxy-Authorization: {auth}\r\n\r\n").as_bytes())
                .await
                .unwrap();
            let mut out = String::new();
            s.read_to_string(&mut out).await.unwrap();
            assert!(out.starts_with("HTTP/1.1 403"), "{out}");
        }
    }

    /// A server on this machine: refused until its port is allowed, then
    /// reached (HTTP and CONNECT); cloak's own ports never.
    #[tokio::test]
    async fn local_ports_only_when_allowed() {
        use clap::Parser;
        #[derive(Parser)]
        struct A {
            #[command(flatten)]
            vpn: cloak_reqwest::cli::VpnArgs,
            #[command(flatten)]
            tor: cloak_reqwest::cli::TorArgs,
        }
        let a = A::try_parse_from(["x"]).unwrap();
        // (Every target here is on this machine or refused: nothing leaves.)
        let network = Network::new(true, a.vpn, a.tor);
        let log = Arc::new(AuditLog::default());
        let dir = tempfile::tempdir().unwrap();
        let p = start(network, log.clone(), dir.path()).await.unwrap();
        let server = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let sport = server.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut c, _)) = server.accept().await {
                tokio::spawn(async move {
                    let mut b = [0u8; 1024];
                    let _ = c.read(&mut b).await;
                    let _ = c
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello")
                        .await;
                });
            }
        });
        let auth = format!("Basic {}", base64(p.auth.as_bytes()));
        let port = p.port;
        let ask = |req: String| async move {
            let mut s = tokio::net::TcpStream::connect(("127.0.0.1", port))
                .await
                .unwrap();
            s.write_all(req.as_bytes()).await.unwrap();
            let mut out = String::new();
            let _ = s.read_to_string(&mut out).await;
            out
        };
        let get = |host: &str| {
            format!(
                "GET http://{host}:{sport}/ HTTP/1.1\r\nHost: x\r\nProxy-Authorization: {auth}\r\n\r\n"
            )
        };
        let out = ask(get("127.0.0.1")).await;
        assert!(
            out.starts_with("HTTP/1.1 403") && out.contains("allow its port"),
            "{out}"
        );
        p.allow_local_port(sport).unwrap();
        assert_eq!(p.local_ports(), vec![sport]);
        for host in ["127.0.0.1", "localhost"] {
            let out = ask(get(host)).await;
            assert!(out.ends_with("hello"), "{host}: {out}");
        }
        let out = ask(format!(
            "CONNECT localhost:{sport} HTTP/1.1\r\nProxy-Authorization: {auth}\r\n\r\nGET / HTTP/1.1\r\n\r\n"
        ))
        .await;
        assert!(
            out.starts_with("HTTP/1.1 200 Connection established") && out.ends_with("hello"),
            "{out}"
        );
        // Only on this machine: the same port elsewhere on the LAN, no.
        let out = ask(get("192.168.1.1")).await;
        assert!(out.starts_with("HTTP/1.1 403"), "{out}");
        // Never cloak's own.
        assert!(p.allow_local_port(p.port).is_err());
        assert!(p.allow_local_port(1080).is_err());
        p.forbid_local_port(sport);
        assert!(ask(get("127.0.0.1")).await.starts_with("HTTP/1.1 403"));
        let recs = log.records();
        assert!(
            recs.iter()
                .any(|r| r.allowed && r.note.contains("you allowed"))
        );
        assert!(recs.iter().filter(|r| !r.allowed).count() >= 3);
    }

    /// A second request on a plain-HTTP connection (another `Host:`, say)
    /// never reaches the server: only the first request and its body do,
    /// so each request gets its own policy decision.
    #[tokio::test]
    async fn one_request_per_plain_http_connection() {
        use clap::Parser;
        #[derive(Parser)]
        struct A {
            #[command(flatten)]
            vpn: cloak_reqwest::cli::VpnArgs,
            #[command(flatten)]
            tor: cloak_reqwest::cli::TorArgs,
        }
        let a = A::try_parse_from(["x"]).unwrap();
        // (Every target here is on this machine: nothing leaves.)
        let network = Network::new(true, a.vpn, a.tor);
        let log = Arc::new(AuditLog::default());
        let dir = tempfile::tempdir().unwrap();
        let p = start(network, log.clone(), dir.path()).await.unwrap();
        let server = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let sport = server.local_addr().unwrap().port();
        let got = Arc::new(std::sync::Mutex::new(Vec::<u8>::new()));
        let seen = got.clone();
        tokio::spawn(async move {
            while let Ok((mut c, _)) = server.accept().await {
                let seen = seen.clone();
                tokio::spawn(async move {
                    let mut b = [0u8; 4096];
                    // Everything that arrives for a while.
                    while let Ok(Ok(n)) =
                        tokio::time::timeout(std::time::Duration::from_millis(300), c.read(&mut b))
                            .await
                    {
                        if n == 0 {
                            break;
                        }
                        seen.lock().unwrap().extend_from_slice(&b[..n]);
                    }
                    let _ = c
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello")
                        .await;
                });
            }
        });
        p.allow_local_port(sport).unwrap();
        let auth = format!("Basic {}", base64(p.auth.as_bytes()));
        let req = format!(
            "POST http://127.0.0.1:{sport}/a HTTP/1.1\r\nHost: x\r\nContent-Length: 4\r\n\
             Proxy-Authorization: {auth}\r\n\r\nbody\
             GET /b HTTP/1.1\r\nHost: elsewhere.example\r\n\r\n"
        );
        let mut s = tokio::net::TcpStream::connect(("127.0.0.1", p.port))
            .await
            .unwrap();
        s.write_all(req.as_bytes()).await.unwrap();
        let mut out = String::new();
        let _ = s.read_to_string(&mut out).await;
        assert!(out.ends_with("hello"), "{out}");
        let got = String::from_utf8(got.lock().unwrap().clone()).unwrap();
        assert!(got.starts_with("POST /a HTTP/1.1\r\n"), "{got}");
        assert!(got.ends_with("\r\n\r\nbody"), "{got}");
        assert!(!got.contains("elsewhere"), "{got}");
        // A bad length is refused.
        assert!(
            parse_head("POST http://x/ HTTP/1.1\r\nContent-Length: 1\r\nContent-Length: 2")
                .is_err()
        );
        assert_eq!(
            parse_head("POST http://x/ HTTP/1.1\r\nTransfer-Encoding: chunked")
                .unwrap()
                .body,
            None
        );
    }

    /// Refuses everyone (but `hook:...`, which the gate never sees).
    struct NoGate;

    #[async_trait::async_trait]
    impl Gate for NoGate {
        async fn check(&self, host: &str, _: u16, route: &Route, who: &str) -> Result<(), String> {
            Err(format!(
                "gate says no to {who} for {host} by {}",
                route.name()
            ))
        }
    }

    /// Refuses everything itself, as `who`.
    struct Shut(&'static str);

    impl Egress for Shut {
        fn open(&self, _: &str, _: u16, _: &Route) -> Result<Done, String> {
            Err("the policy says no".into())
        }
        fn record(&self, _: Record) {}
        fn who(&self) -> String {
            self.0.into()
        }
    }

    #[tokio::test]
    async fn a_gate_decides_before_the_policy_but_not_for_hooks() {
        use clap::Parser;
        #[derive(Parser)]
        struct A {
            #[command(flatten)]
            vpn: cloak_reqwest::cli::VpnArgs,
            #[command(flatten)]
            tor: cloak_reqwest::cli::TorArgs,
        }
        let a = A::try_parse_from(["x"]).unwrap();
        let network = Network::new(true, a.vpn, a.tor);
        network.set_gate(Arc::new(NoGate));
        let dir = tempfile::tempdir().unwrap();
        for (who, expect) in [
            (
                "connect",
                "gate says no to connect for example.com by direct",
            ),
            ("github", "gate says no to github"),
            ("hook:fmt", "the policy says no"),
        ] {
            let p = start(network.clone(), Arc::new(Shut(who)), dir.path())
                .await
                .unwrap();
            let auth = format!("Basic {}", base64(p.auth.as_bytes()));
            let mut s = tokio::net::TcpStream::connect(("127.0.0.1", p.port))
                .await
                .unwrap();
            s.write_all(
                format!("CONNECT example.com:443 HTTP/1.1\r\nProxy-Authorization: {auth}\r\n\r\n")
                    .as_bytes(),
            )
            .await
            .unwrap();
            let mut out = String::new();
            s.read_to_string(&mut out).await.unwrap();
            assert!(
                out.starts_with("HTTP/1.1 403") && out.contains(expect),
                "{who}: {out}"
            );
        }
    }
}
