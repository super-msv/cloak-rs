//! Encrypted DNS for the lookups made before any tunnel exists: the
//! providers' API hosts and the VPN servers' names.
//!
//! A VPN can't be reached through itself, so a few names have to be
//! looked up from this machine first. By default they go over DNS over
//! HTTPS (RFC 8484) to a well-known public resolver, at addresses written
//! into cloak ([`DohResolver::defaults`]), so finding the resolver needs no
//! DNS of its own. Your network then sees a TLS connection to the
//! resolver's address, and the resolver's name in the TLS handshake (SNI),
//! but not the names asked for. Queries are padded (RFC 8467) so their
//! length doesn't give the name away either.
//!
//! The system's resolver (plain DNS, which anyone on the network can read)
//! is used only when asked for: [`BootstrapDns::System`], or
//! `--bootstrap-dns system` on the command line.
//!
//! Lookups inside a tunnel (the sites you visit) don't come here: they
//! are asked of the VPN's own resolver, through the tunnel.

use std::collections::VecDeque;
use std::fmt;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::dns::{self, Answer};

/// How long one resolver may take to answer.
const TIMEOUT: Duration = Duration::from_secs(8);
/// Queries are padded to a multiple of this (RFC 8467's recommendation).
const PAD_BLOCK: usize = 128;
/// The EDNS(0) Padding option (RFC 7830).
const OPT_PADDING: u16 = 12;
const TYPE_OPT: u16 = 41;

static PLAIN: AtomicU64 = AtomicU64::new(0);
static ENCRYPTED: AtomicU64 = AtomicU64::new(0);
/// The names last looked up in the clear (at most [`KEPT`]).
static PLAIN_NAMES: Mutex<VecDeque<String>> = Mutex::new(VecDeque::new());
const KEPT: usize = 1024;

/// How many names this process has looked up in the clear for cloak's own
/// requests: with the system's resolver, or plain DNS to a given server
/// (only ever with [`BootstrapDns::System`]). Tests and simulations check
/// it stays put.
pub fn plain_lookups() -> u64 {
    PLAIN.load(Ordering::SeqCst)
}

/// Whether `host` is among the last names looked up in the clear: for
/// tests running side by side, which can't rely on the count alone.
pub fn looked_up_in_the_clear(host: &str) -> bool {
    let names = PLAIN_NAMES.lock().unwrap_or_else(|e| e.into_inner());
    names.iter().any(|n| n.eq_ignore_ascii_case(host))
}

/// How many names this process has looked up over DNS over HTTPS.
pub fn encrypted_lookups() -> u64 {
    ENCRYPTED.load(Ordering::SeqCst)
}

/// Every lookup in the clear goes through here, so it's counted.
pub(crate) fn count_plain(host: &str) {
    PLAIN.fetch_add(1, Ordering::SeqCst);
    let mut names = PLAIN_NAMES.lock().unwrap_or_else(|e| e.into_inner());
    if names.len() == KEPT {
        names.pop_front();
    }
    names.push_back(host.to_string());
}

/// A DNS-over-HTTPS resolver at fixed addresses.
///
/// # Examples
///
/// ```
/// use cloak_reqwest::doh::DohResolver;
///
/// let quad9 = DohResolver::quad9();
/// assert_eq!(quad9.host(), "dns.quad9.net");
///
/// // Your own, written as URL@ADDRESS[+ADDRESS...]:
/// let mine: DohResolver = "https://doh.example.net/dns-query@192.0.2.53".parse().unwrap();
/// assert_eq!(mine.addresses(), ["192.0.2.53".parse::<std::net::IpAddr>().unwrap()]);
/// ```
#[derive(Clone)]
pub struct DohResolver {
    name: String,
    host: String,
    port: u16,
    path: String,
    addrs: Vec<IpAddr>,
    root: Option<reqwest::Certificate>,
}

impl fmt::Debug for DohResolver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DohResolver")
            .field("name", &self.name)
            .field("url", &self.url())
            .field("addrs", &self.addrs)
            .finish_non_exhaustive()
    }
}

impl DohResolver {
    /// A resolver answering at `https://host/dns-query`, reached at `addrs`
    /// (never looked up). `name` is for messages.
    pub fn new(name: &str, host: &str, addrs: impl IntoIterator<Item = IpAddr>) -> Self {
        DohResolver {
            name: name.into(),
            host: host.to_ascii_lowercase(),
            port: 443,
            path: "/dns-query".into(),
            addrs: addrs.into_iter().collect(),
            root: None,
        }
    }

    /// Quad9 (Switzerland, non-profit; no logging of addresses):
    /// `dns.quad9.net` at 9.9.9.9 and 149.112.112.112.
    pub fn quad9() -> Self {
        Self::new(
            "quad9",
            "dns.quad9.net",
            [v4(9, 9, 9, 9), v4(149, 112, 112, 112)],
        )
    }

    /// Mullvad's public resolver (no filtering): `dns.mullvad.net` at
    /// 194.242.2.2.
    pub fn mullvad() -> Self {
        Self::new("mullvad", "dns.mullvad.net", [v4(194, 242, 2, 2)])
    }

    /// Cloudflare: `cloudflare-dns.com` at 1.1.1.1 and 1.0.0.1.
    pub fn cloudflare() -> Self {
        Self::new(
            "cloudflare",
            "cloudflare-dns.com",
            [v4(1, 1, 1, 1), v4(1, 0, 0, 1)],
        )
    }

    /// The resolvers tried in turn by default: Quad9, then Mullvad, then
    /// Cloudflare (three operators in three jurisdictions, so one being
    /// blocked or down doesn't stop cloak).
    pub fn defaults() -> Vec<DohResolver> {
        vec![Self::quad9(), Self::mullvad(), Self::cloudflare()]
    }

    /// A different port than 443.
    pub fn port(mut self, port: u16) -> Self {
        self.port = port;
        self
    }

    /// A different path than `/dns-query`.
    pub fn path(mut self, path: &str) -> Self {
        self.path = if path.starts_with('/') {
            path.into()
        } else {
            format!("/{path}")
        };
        self
    }

    /// Trust only this CA (PEM) for the resolver's certificate, instead of
    /// the system's: for a private resolver with a certificate of its own.
    pub fn root_certificate(mut self, pem: &[u8]) -> crate::Result<Self> {
        let cert = reqwest::Certificate::from_pem(pem)
            .map_err(|e| crate::Error::Config(format!("{} certificate: {e}", self.name)))?;
        self.root = Some(cert);
        Ok(self)
    }

    /// Its short name (`quad9`), for messages.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The name in its certificate, sent in the TLS handshake (SNI).
    pub fn host(&self) -> &str {
        &self.host
    }

    /// The addresses it's reached at.
    pub fn addresses(&self) -> &[IpAddr] {
        &self.addrs
    }

    /// Its URL.
    pub fn url(&self) -> String {
        if self.port == 443 {
            format!("https://{}{}", self.host, self.path)
        } else {
            format!("https://{}:{}{}", self.host, self.port, self.path)
        }
    }

    /// The addresses and port it's reached at.
    pub fn socket_addrs(&self) -> Vec<SocketAddr> {
        self.addrs
            .iter()
            .map(|ip| SocketAddr::new(*ip, self.port))
            .collect()
    }
}

fn v4(a: u8, b: u8, c: u8, d: u8) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(a, b, c, d))
}

impl FromStr for DohResolver {
    type Err = String;

    /// `quad9`, `mullvad`, `cloudflare`, or `https://HOST[:PORT][/PATH]@ADDRESS[+ADDRESS...]`.
    fn from_str(s: &str) -> Result<Self, String> {
        let s = s.trim();
        match s.to_ascii_lowercase().as_str() {
            "quad9" => return Ok(Self::quad9()),
            "mullvad" => return Ok(Self::mullvad()),
            "cloudflare" => return Ok(Self::cloudflare()),
            _ => {}
        }
        let usage = || {
            format!(
                "`{s}` isn't a DNS-over-HTTPS resolver: use quad9, mullvad, cloudflare, or \
                 https://HOST/PATH@ADDRESS (addresses joined with +, so the resolver's own \
                 name needn't be looked up)"
            )
        };
        let rest = s.strip_prefix("https://").ok_or_else(usage)?;
        let (url, addrs) = rest.rsplit_once('@').ok_or_else(usage)?;
        let addrs: Vec<IpAddr> = addrs
            .split('+')
            .map(|a| a.trim().trim_start_matches('[').trim_end_matches(']'))
            .map(|a| a.parse().map_err(|_| usage()))
            .collect::<Result<_, _>>()?;
        let (authority, path) = match url.find('/') {
            Some(i) => (&url[..i], &url[i..]),
            None => (url, "/dns-query"),
        };
        let (host, port) = match authority.rsplit_once(':') {
            Some((h, p)) if !h.contains(':') => (h, p.parse().map_err(|_| usage())?),
            _ => (authority, 443),
        };
        if host.is_empty() || host.parse::<IpAddr>().is_ok() {
            // A name is what the certificate is checked against.
            return Err(usage());
        }
        Ok(Self::new(host, host, addrs).port(port).path(path))
    }
}

/// How cloak's own lookups before a tunnel exists are made.
///
/// # Examples
///
/// ```
/// use cloak_reqwest::doh::BootstrapDns;
///
/// assert!(matches!("system".parse(), Ok(BootstrapDns::System)));
/// let BootstrapDns::Encrypted(list) = "mullvad,quad9".parse().unwrap() else { panic!() };
/// assert_eq!(list[0].name(), "mullvad");
/// ```
#[derive(Clone, Debug)]
pub enum BootstrapDns {
    /// DNS over HTTPS to these resolvers, tried in turn (the default:
    /// [`DohResolver::defaults`]).
    Encrypted(Vec<DohResolver>),
    /// The system's resolver, or the plain DNS servers a
    /// [`Bootstrap`](crate::Bootstrap) was given: anyone on your network
    /// sees the names. Only on request.
    System,
}

impl Default for BootstrapDns {
    fn default() -> Self {
        BootstrapDns::Encrypted(DohResolver::defaults())
    }
}

impl BootstrapDns {
    /// From `--bootstrap-dns` values: `system`, `default`, or resolvers
    /// (see [`DohResolver`]'s `FromStr`).
    pub fn parse_list<S: AsRef<str>>(values: &[S]) -> Result<BootstrapDns, String> {
        let values: Vec<&str> = values
            .iter()
            .flat_map(|v| v.as_ref().split(','))
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .collect();
        match values.as_slice() {
            [] => Ok(BootstrapDns::default()),
            [one] if one.eq_ignore_ascii_case("system") => Ok(BootstrapDns::System),
            [one] if one.eq_ignore_ascii_case("default") => Ok(BootstrapDns::default()),
            list if list.iter().any(|v| v.eq_ignore_ascii_case("system")) => Err(
                "--bootstrap-dns system can't be mixed with encrypted resolvers: it's one or \
                 the other"
                    .into(),
            ),
            list => list
                .iter()
                .map(|v| v.parse())
                .collect::<Result<_, _>>()
                .map(BootstrapDns::Encrypted),
        }
    }

    /// From `CLOAK_BOOTSTRAP_DNS` (what `--bootstrap-dns` reads), else the
    /// default.
    pub fn from_env() -> Result<BootstrapDns, String> {
        match std::env::var("CLOAK_BOOTSTRAP_DNS") {
            Ok(v) => {
                BootstrapDns::parse_list(&[v]).map_err(|e| format!("CLOAK_BOOTSTRAP_DNS: {e}"))
            }
            Err(_) => Ok(BootstrapDns::default()),
        }
    }

    /// Whether names go over DNS over HTTPS.
    pub fn is_encrypted(&self) -> bool {
        matches!(self, BootstrapDns::Encrypted(_))
    }

    /// For messages: `DNS over HTTPS (quad9, mullvad)` or `the system's
    /// resolver (plain DNS)`.
    pub fn describe(&self) -> String {
        match self {
            BootstrapDns::Encrypted(list) => {
                let names: Vec<&str> = list.iter().map(|r| r.name()).collect();
                format!("DNS over HTTPS ({})", names.join(", "))
            }
            BootstrapDns::System => "the system's resolver (plain DNS)".into(),
        }
    }
}

impl FromStr for BootstrapDns {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, String> {
        BootstrapDns::parse_list(&[s])
    }
}

/// A SOCKS5 proxy the resolvers are reached through (around a kill
/// switch), and its login.
#[derive(Clone)]
pub(crate) struct Via {
    pub server: Arc<crate::SocksServer>,
    pub auth: crate::SocksAuth,
}

/// A DNS-over-HTTPS client for a list of resolvers.
pub(crate) struct Doh {
    resolvers: Vec<(DohResolver, reqwest::Client)>,
    /// Keeps the proxy up while the clients use it.
    _via: Option<Via>,
}

impl fmt::Debug for Doh {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let names: Vec<&str> = self.resolvers.iter().map(|(r, _)| r.name()).collect();
        f.debug_tuple("Doh").field(&names).finish()
    }
}

impl Doh {
    /// Clients for `resolvers`, connecting straight from this machine or
    /// through `via`. They can't look any name up: the resolvers' own
    /// names are pinned to their addresses.
    pub fn new(resolvers: &[DohResolver], via: Option<Via>) -> crate::Result<Doh> {
        let mut out = Vec::new();
        for r in resolvers {
            let mut b = reqwest::Client::builder()
                .no_proxy()
                .https_only(true)
                .timeout(TIMEOUT)
                .dns_resolver(Arc::new(NoLookups))
                .resolve_to_addrs(&r.host, &r.socket_addrs());
            if let Some(via) = &via {
                // socks5, not socks5h: the address (pinned above) goes to
                // the proxy, not the name.
                b = b.proxy(
                    reqwest::Proxy::all(format!("socks5://{}", via.server.addr()))?
                        .basic_auth(&via.auth.username, &via.auth.password),
                );
            }
            if let Some(root) = &r.root {
                b = b.tls_certs_only([root.clone()]);
            }
            out.push((r.clone(), b.build()?));
        }
        if out.is_empty() {
            return Err(crate::Error::Config(
                "no DNS-over-HTTPS resolver configured".into(),
            ));
        }
        Ok(Doh {
            resolvers: out,
            _via: via,
        })
    }

    /// The addresses of `host`: IPv4 if it has any, else IPv6. The first
    /// resolver that answers decides; a name it says doesn't exist is
    /// `NotFound`. If none answers, the error names them and the opt-in.
    pub async fn lookup(&self, host: &str) -> io::Result<Vec<IpAddr>> {
        if let Ok(ip) = host.trim_start_matches('[').trim_end_matches(']').parse() {
            return Ok(vec![ip]);
        }
        // `localhost` is this machine (RFC 6761): no resolver is asked.
        if let Some(v) = crate::connect::localhost(host) {
            return Ok(v);
        }
        crate::onion::check(host)?;
        let mut failures = Vec::new();
        for (resolver, client) in &self.resolvers {
            match self.ask(resolver, client, host).await {
                Ok(addrs) => return Ok(addrs),
                Err(e) if e.kind() == io::ErrorKind::NotFound => return Err(e),
                Err(e) => {
                    tracing::debug!("DNS over HTTPS to {}: {e}", resolver.name());
                    failures.push(format!("{}: {e}", resolver.name()));
                }
            }
        }
        Err(io::Error::new(
            io::ErrorKind::TimedOut,
            format!(
                "couldn't look up {host} over DNS over HTTPS ({}). If your network blocks \
                 these resolvers, name another with --bootstrap-dns https://HOST/PATH@ADDRESS, \
                 or look names up in the clear with --bootstrap-dns system",
                failures.join("; ")
            ),
        ))
    }

    async fn ask(
        &self,
        resolver: &DohResolver,
        client: &reqwest::Client,
        host: &str,
    ) -> io::Result<Vec<IpAddr>> {
        let a = self.query(resolver, client, host, dns::TYPE_A).await?;
        if !a.is_empty() {
            return Ok(a);
        }
        let aaaa = self.query(resolver, client, host, dns::TYPE_AAAA).await?;
        if aaaa.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("{host} has no address"),
            ));
        }
        Ok(aaaa)
    }

    /// One query: the addresses (none: the name exists without any of
    /// this type).
    async fn query(
        &self,
        resolver: &DohResolver,
        client: &reqwest::Client,
        host: &str,
        qtype: u16,
    ) -> io::Result<Vec<IpAddr>> {
        let msg = padded_query(host, qtype)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "bad host name"))?;
        ENCRYPTED.fetch_add(1, Ordering::SeqCst);
        let response = client
            .post(resolver.url())
            .header("content-type", "application/dns-message")
            .header("accept", "application/dns-message")
            .body(msg)
            .send()
            .await
            .map_err(|e| io::Error::other(error_chain(&e)))?;
        if !response.status().is_success() {
            return Err(io::Error::other(format!("HTTP {}", response.status())));
        }
        let body = response
            .bytes()
            .await
            .map_err(|e| io::Error::other(error_chain(&e)))?;
        match dns::parse_response(&body, qtype) {
            Some((0, Answer::Addresses(addrs))) => Ok(addrs),
            Some((0, Answer::NoData)) => Ok(Vec::new()),
            Some((0, Answer::NoSuchName)) => Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("{host} doesn't exist"),
            )),
            Some((0, Answer::ServerError(code))) => Err(io::Error::other(format!(
                "the resolver failed (rcode {code})"
            ))),
            _ => Err(io::Error::other("not a DNS answer")),
        }
    }
}

/// reqwest's errors keep their cause (a TLS or connect error) underneath.
fn error_chain(e: &dyn std::error::Error) -> String {
    let mut text = e.to_string();
    let mut source = e.source();
    while let Some(s) = source {
        text = format!("{text}: {s}");
        source = s.source();
    }
    text
}

/// A query for `name` (ID 0, as RFC 8484 asks), padded with EDNS(0) to a
/// multiple of [`PAD_BLOCK`] bytes.
pub(crate) fn padded_query(name: &str, qtype: u16) -> Option<Vec<u8>> {
    let mut msg = dns::query(0, name, qtype)?;
    msg[10..12].copy_from_slice(&1u16.to_be_bytes()); // ARCOUNT
    // OPT: root name, type, UDP size, extended rcode/flags, data length.
    let header = 1 + 2 + 2 + 4 + 2;
    let option = 4;
    let unpadded = msg.len() + header + option;
    let pad = (PAD_BLOCK - unpadded % PAD_BLOCK) % PAD_BLOCK;
    msg.push(0);
    msg.extend_from_slice(&TYPE_OPT.to_be_bytes());
    msg.extend_from_slice(&1232u16.to_be_bytes());
    msg.extend_from_slice(&[0, 0, 0, 0]);
    msg.extend_from_slice(&((option + pad) as u16).to_be_bytes());
    msg.extend_from_slice(&OPT_PADDING.to_be_bytes());
    msg.extend_from_slice(&(pad as u16).to_be_bytes());
    msg.resize(msg.len() + pad, 0);
    Some(msg)
}

/// For the resolvers' clients: every name they use is pinned, so any
/// other lookup is a mistake, and refused rather than sent in the clear.
struct NoLookups;

impl reqwest::dns::Resolve for NoLookups {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let name = name.as_str().to_string();
        Box::pin(async move {
            Err(format!("{name} isn't looked up: only pinned addresses are used").into())
        })
    }
}

/// How the clients for providers' APIs look names up: over DNS over HTTPS,
/// or (only on request) with the system's resolver, counted.
#[derive(Clone, Debug)]
pub(crate) enum Names {
    Doh(Arc<Doh>),
    System,
}

impl Names {
    /// The clients for `dns`.
    pub fn new(dns: &BootstrapDns) -> crate::Result<Names> {
        Ok(match dns {
            BootstrapDns::Encrypted(list) => Names::Doh(Arc::new(Doh::new(list, None)?)),
            BootstrapDns::System => Names::System,
        })
    }

    /// The addresses of `host`, IPv4 first.
    pub async fn lookup(&self, host: &str) -> io::Result<Vec<IpAddr>> {
        match self {
            Names::Doh(doh) => doh.lookup(host).await,
            Names::System => system_lookup(host).await,
        }
    }

    /// The same, as a reqwest resolver.
    pub fn resolver(&self) -> Arc<dyn reqwest::dns::Resolve> {
        Arc::new(self.clone())
    }
}

impl reqwest::dns::Resolve for Names {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let me = self.clone();
        let host = name.as_str().to_string();
        Box::pin(async move {
            let addrs = me.lookup(&host).await?;
            let addrs: reqwest::dns::Addrs =
                Box::new(addrs.into_iter().map(|ip| SocketAddr::new(ip, 0)));
            Ok(addrs)
        })
    }
}

/// The addresses of `host`, looked up as `dns` says, from code that isn't
/// async (on a thread of its own, with a runtime of its own), IPv4 first.
pub fn lookup_blocking(host: &str, dns: &BootstrapDns) -> io::Result<Vec<IpAddr>> {
    let host = host.to_string();
    let dns = dns.clone();
    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        rt.block_on(async {
            let names = Names::new(&dns).map_err(|e| io::Error::other(e.to_string()))?;
            names.lookup(&host).await
        })
    })
    .join()
    .map_err(|_| io::Error::other("the lookup failed"))?
}

/// The system's resolver, counted; IPv4 addresses first.
pub(crate) async fn system_lookup(host: &str) -> io::Result<Vec<IpAddr>> {
    // `localhost` is this machine (RFC 6761): never looked up.
    if let Some(v) = crate::connect::localhost(host) {
        return Ok(v);
    }
    crate::onion::check(host)?;
    count_plain(host);
    let mut addrs: Vec<IpAddr> = tokio::net::lookup_host((host, 0))
        .await?
        .map(|a| a.ip())
        .collect();
    addrs.sort_by_key(|ip| ip.is_ipv6());
    Ok(addrs)
}

/// An unspecified address, for configs whose server name is resolved
/// later.
pub(crate) const UNRESOLVED: IpAddr = IpAddr::V6(Ipv6Addr::UNSPECIFIED);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_resolvers() {
        let r: DohResolver = "https://doh.example:8443/q@192.0.2.1+[2001:db8::1]"
            .parse()
            .unwrap();
        assert_eq!(r.url(), "https://doh.example:8443/q");
        assert_eq!(r.addresses().len(), 2);
        let r: DohResolver = "https://doh.example@192.0.2.1".parse().unwrap();
        assert_eq!(r.url(), "https://doh.example/dns-query");
        for bad in [
            "doh.example@192.0.2.1",
            "https://doh.example/dns-query",
            "https://192.0.2.1/dns-query@192.0.2.1",
            "https://doh.example@nope",
            "http://doh.example@192.0.2.1",
        ] {
            assert!(bad.parse::<DohResolver>().is_err(), "{bad}");
        }
        assert!(BootstrapDns::parse_list(&["system", "quad9"]).is_err());
        assert!(
            BootstrapDns::parse_list::<&str>(&[])
                .unwrap()
                .is_encrypted()
        );
        assert!(!"SYSTEM".parse::<BootstrapDns>().unwrap().is_encrypted());
        let BootstrapDns::Encrypted(list) =
            BootstrapDns::parse_list(&["cloudflare", "quad9"]).unwrap()
        else {
            panic!()
        };
        assert_eq!(list[0].host(), "cloudflare-dns.com");
        assert_eq!(list[1].host(), "dns.quad9.net");
    }

    /// Every default resolver has addresses: none needs DNS to be found.
    #[test]
    fn defaults_are_pinned() {
        for r in DohResolver::defaults() {
            assert!(!r.addresses().is_empty(), "{}", r.name());
            assert!(r.url().starts_with("https://"));
        }
    }

    #[test]
    fn queries_are_padded() {
        for name in ["a.b", "api.mullvad.net", &"x".repeat(60)] {
            let q = padded_query(name, dns::TYPE_A).unwrap();
            assert_eq!(q.len() % PAD_BLOCK, 0, "{name}");
            assert_eq!(&q[..2], &[0, 0]);
            assert_eq!(&q[10..12], &[0, 1]);
        }
        // A short and a longer name can't be told apart by length.
        assert_eq!(
            padded_query("a.b", 1).unwrap().len(),
            padded_query("api.provider.example", 1).unwrap().len()
        );
    }
}
