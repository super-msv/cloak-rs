//! cloak's own requests from before any tunnel exists (provider logins,
//! server lists, server names), sent around a system-wide VPN route and
//! its kill switch.
//!
//! `cloak-vpn` keeps its kill switch up while it starts after a crash or
//! at boot, so nothing else gets out. Its own requests then have to carry
//! the [`Bypass`] the kill switch lets through (Linux: the mark; Windows:
//! cloak's program is allowed; macOS: the exact address, passed just
//! before each connection with [`Bootstrap::before_connect`]). reqwest
//! can't set socket options, so its requests go through a local SOCKS5
//! proxy (loopback, random login) whose outgoing sockets get the bypass.
//! Names are looked up over DNS over HTTPS ([`crate::doh`]), through that
//! proxy too, so the network sees only a TLS connection to a resolver;
//! with [`BootstrapDns::System`] (only on request), with the given DNS
//! servers over bypassed UDP sockets instead (never the system's resolver
//! itself, which the kill switch blocks).
//!
//! Set it with [`ClientBuilder::bootstrap`](crate::ClientBuilder::bootstrap).

use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use tokio::net::{TcpSocket, TcpStream, UdpSocket};

use tokio::sync::OnceCell;

use crate::Bypass;
use crate::doh::{BootstrapDns, Doh, Via};
use crate::socks::{self, SocksAuth, SocksServer};
use crate::tunnel::Host;

/// How long a connection or a lookup may take.
const TIMEOUT: Duration = Duration::from_secs(15);

/// Called with each address cloak is about to reach, and whether over TCP.
type BeforeConnect = Arc<dyn Fn(SocketAddr, bool) + Send + Sync>;

/// The DNS-over-HTTPS client, made on first use (it needs the proxy).
type DohCell = Arc<OnceCell<Arc<Doh>>>;

/// How cloak's own requests get out before a tunnel exists: the
/// [`Bypass`] for their sockets and how names are looked up.
#[derive(Clone)]
pub struct Bootstrap {
    bypass: Option<Bypass>,
    dns: Vec<SocketAddr>,
    lookups: BootstrapDns,
    /// None: this copy looks no names up (the one the resolvers are
    /// reached through, which is only ever given their addresses).
    doh: Option<DohCell>,
    before_connect: Option<BeforeConnect>,
}

impl std::fmt::Debug for Bootstrap {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Bootstrap")
            .field("bypass", &self.bypass)
            .field("dns", &self.dns)
            .field("lookups", &self.lookups)
            .finish_non_exhaustive()
    }
}

impl Bootstrap {
    /// Sockets get `bypass` (None: left as they are); names are looked up
    /// over DNS over HTTPS ([`BootstrapDns::default`]). `dns` is only used
    /// with [`lookups`](Self::lookups)`(BootstrapDns::System)`: plain DNS
    /// over UDP to those servers.
    pub fn new(bypass: Option<Bypass>, dns: Vec<SocketAddr>) -> Bootstrap {
        Bootstrap {
            bypass,
            dns,
            lookups: BootstrapDns::default(),
            doh: Some(DohCell::default()),
            before_connect: None,
        }
    }

    /// How names are looked up: over DNS over HTTPS to these resolvers, or
    /// in the clear with the DNS servers given to [`new`](Self::new).
    pub fn lookups(mut self, lookups: BootstrapDns) -> Self {
        self.lookups = lookups;
        self.doh = Some(DohCell::default());
        self
    }

    /// How names are looked up.
    pub fn lookup_mode(&self) -> &BootstrapDns {
        &self.lookups
    }

    /// Calls `f` with every address about to be reached (DNS servers too)
    /// and whether over TCP, before the first packet: for a firewall that
    /// lets through exact addresses (macOS's pf).
    pub fn before_connect(mut self, f: impl Fn(SocketAddr, bool) + Send + Sync + 'static) -> Self {
        self.before_connect = Some(Arc::new(f));
        self
    }

    fn announce(&self, addr: SocketAddr, tcp: bool) {
        if let Some(f) = &self.before_connect {
            f(addr, tcp);
        }
    }

    /// The IPv4 addresses of `host`: over DNS over HTTPS, or (with
    /// [`BootstrapDns::System`]) from the DNS servers in turn.
    pub async fn resolve(&self, host: &str) -> io::Result<Vec<Ipv4Addr>> {
        if let Ok(ip) = host.parse::<Ipv4Addr>() {
            return Ok(vec![ip]);
        }
        crate::onion::check(host)?;
        let Some(cell) = &self.doh else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("{host}: only the resolvers' pinned addresses go this way"),
            ));
        };
        let list = match &self.lookups {
            BootstrapDns::System => {
                for server in &self.dns {
                    self.announce(*server, false);
                }
                return resolve_with(host, &self.dns, self.bypass.as_ref()).await;
            }
            BootstrapDns::Encrypted(list) => list,
        };
        let doh = cell
            .get_or_try_init(|| async {
                let (server, auth) = self.serve_addresses().await?;
                let via = Via {
                    server: Arc::new(server),
                    auth,
                };
                Doh::new(list, Some(via))
                    .map(Arc::new)
                    .map_err(|e| io::Error::other(e.to_string()))
            })
            .await?;
        let v4: Vec<Ipv4Addr> = doh
            .lookup(host)
            .await?
            .into_iter()
            .filter_map(|ip| match ip {
                IpAddr::V4(v4) => Some(v4),
                IpAddr::V6(_) => None,
            })
            .collect();
        if v4.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("{host} has no IPv4 address"),
            ));
        }
        Ok(v4)
    }

    /// A copy that connects to addresses only, for reaching the resolvers.
    fn pinned_only(&self) -> Bootstrap {
        Bootstrap {
            doh: None,
            ..self.clone()
        }
    }

    /// A TCP connection to `addr`, around the VPN.
    pub async fn connect(&self, addr: SocketAddr) -> io::Result<TcpStream> {
        let socket = match addr {
            SocketAddr::V4(_) => TcpSocket::new_v4()?,
            SocketAddr::V6(_) => TcpSocket::new_v6()?,
        };
        if let Some(bypass) = &self.bypass {
            bypass.apply(&socket, addr.is_ipv6())?;
        }
        self.announce(addr, true);
        match tokio::time::timeout(TIMEOUT, socket.connect(addr)).await {
            Ok(r) => r,
            Err(_) => Err(io::Error::new(io::ErrorKind::TimedOut, "timed out")),
        }
    }

    /// A TCP connection to `host` (a name or an address) and `port`.
    async fn connect_host(&self, host: Host, port: u16) -> io::Result<TcpStream> {
        let addrs: Vec<IpAddr> = match host {
            Host::Ip(ip) => vec![ip],
            Host::Name(name) | Host::PublicName(name) => self
                .resolve(&name)
                .await?
                .into_iter()
                .map(IpAddr::V4)
                .collect(),
        };
        let mut last = io::Error::new(io::ErrorKind::NotFound, "no address");
        for ip in addrs {
            match self.connect((ip, port).into()).await {
                Ok(s) => return Ok(s),
                Err(e) => last = e,
            }
        }
        Err(last)
    }

    /// A local SOCKS5 proxy whose connections go out this way, and the
    /// login it wants.
    pub(crate) async fn serve(&self) -> io::Result<(SocksServer, SocksAuth)> {
        let me = Arc::new(self.clone());
        proxy(move |host, port| {
            let me = me.clone();
            async move { me.connect_host(host, port).await }
        })
        .await
    }

    /// The same, for addresses only: what the DNS-over-HTTPS resolvers are
    /// reached through (a name is refused, so nothing comes back here).
    async fn serve_addresses(&self) -> io::Result<(SocksServer, SocksAuth)> {
        let me = Arc::new(self.pinned_only());
        proxy(move |host, port| {
            let me = me.clone();
            async move {
                match host {
                    Host::Ip(ip) => me.connect((ip, port).into()).await,
                    Host::Name(name) | Host::PublicName(name) => Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("{name}: only the resolvers' pinned addresses go this way"),
                    )),
                }
            }
        })
        .await
    }
}

/// A local SOCKS5 proxy (random login) whose connections `connect` makes.
async fn proxy<F, Fut>(connect: F) -> io::Result<(SocksServer, SocksAuth)>
where
    F: Fn(Host, u16) -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = io::Result<TcpStream>> + Send + 'static,
{
    let auth = SocksAuth::random();
    let login = Arc::new(auth.clone());
    let connect = Arc::new(connect);
    let server = SocksServer::spawn((Ipv4Addr::LOCALHOST, 0).into(), move |mut socket| {
        let login = login.clone();
        let connect = connect.clone();
        async move {
            let (host, port, _) = socks::handshake(&mut socket, Some(&login)).await?;
            let mut out = match connect(host, port).await {
                Ok(s) => s,
                Err(e) => {
                    socks::reply(&mut socket, socks::reply_code(&e)).await?;
                    return Err(e);
                }
            };
            socks::reply(&mut socket, socks::REPLY_OK).await?;
            tokio::io::copy_bidirectional(&mut socket, &mut out)
                .await
                .map(drop)
        }
    })
    .await?;
    Ok((server, auth))
}

/// Looks `host` up (A records) with `servers` in turn, from a UDP socket
/// with `bypass`: a missing name is `NotFound`, no answer `TimedOut`.
async fn resolve_with(
    host: &str,
    servers: &[SocketAddr],
    bypass: Option<&Bypass>,
) -> io::Result<Vec<Ipv4Addr>> {
    use crate::dns::{Answer, TYPE_A, parse_response, query};
    crate::onion::check(host)?;
    crate::doh::count_plain(host);
    let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).await?;
    if let Some(bypass) = bypass {
        bypass.apply(&socket, false)?;
    }
    let id: u16 = rand::random();
    let msg = query(id, host, TYPE_A)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "bad host name"))?;
    for server in servers.iter().filter(|s| s.is_ipv4()) {
        for _ in 0..2 {
            socket.send_to(&msg, server).await?;
            let mut buf = [0u8; 1500];
            let Ok(Ok((n, from))) =
                tokio::time::timeout(Duration::from_secs(2), socket.recv_from(&mut buf)).await
            else {
                continue;
            };
            if from != *server {
                continue;
            }
            match parse_response(&buf[..n], TYPE_A) {
                Some((rid, Answer::Addresses(addrs))) if rid == id => {
                    let v4: Vec<Ipv4Addr> = addrs
                        .into_iter()
                        .filter_map(|a| match a {
                            IpAddr::V4(v4) => Some(v4),
                            IpAddr::V6(_) => None,
                        })
                        .collect();
                    if !v4.is_empty() {
                        return Ok(v4);
                    }
                }
                Some((rid, Answer::NoSuchName | Answer::NoData)) if rid == id => {
                    return Err(io::Error::new(
                        io::ErrorKind::NotFound,
                        format!("{host} doesn't exist"),
                    ));
                }
                _ => {}
            }
        }
    }
    Err(io::Error::new(
        io::ErrorKind::TimedOut,
        format!("couldn't resolve {host} directly"),
    ))
}

#[cfg(test)]
#[path = "../tests/common/fake_doh.rs"]
mod fake_doh;

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// A DNS server on loopback that answers every A query with `ip`.
    async fn fake_dns(ip: Ipv4Addr) -> SocketAddr {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            while let Ok((n, from)) = socket.recv_from(&mut buf).await {
                let q = &buf[..n];
                let mut r = q.to_vec();
                r[2] = 0x81; // response, recursion desired
                r[3] = 0x80; // recursion available, NOERROR
                r[7] = 1; // one answer
                r.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
                r.extend_from_slice(&ip.octets());
                let _ = socket.send_to(&r, from).await;
            }
        });
        addr
    }

    use super::fake_doh;

    /// By default, around the kill switch: the API's name goes over DNS
    /// over HTTPS to the resolver's pinned address (through the same
    /// bypass, announced first), with its name in the TLS handshake; the
    /// plain DNS servers the bootstrap was given are never asked, nor the
    /// system's resolver.
    #[tokio::test]
    async fn names_go_over_https_by_default() {
        let target = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = target.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut s, _) = target.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let _ = s.read(&mut buf).await;
            s.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok")
                .await
                .unwrap();
        });
        let api = format!("api.boot-{:x}.test", rand::random::<u32>());
        let server = format!("wg.boot-{:x}.test", rand::random::<u32>());
        let doh = fake_doh::FakeDoh::start(&[
            (&api, Ipv4Addr::LOCALHOST.into()),
            (&server, Ipv4Addr::new(192, 0, 2, 9).into()),
        ])
        .await;
        // A plain DNS server that would answer: it mustn't be asked.
        let plain = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let seen: Arc<Mutex<Vec<(SocketAddr, bool)>>> = Arc::default();
        let record = seen.clone();
        let boot = Bootstrap::new(None, vec![plain.local_addr().unwrap()])
            .lookups(BootstrapDns::Encrypted(vec![doh.resolver()]))
            .before_connect(move |a, tcp| record.lock().unwrap().push((a, tcp)));
        let fetch = crate::provider::Fetch::bootstrapped(&boot, None)
            .await
            .unwrap();
        let text = fetch
            .http()
            .get(format!("http://{api}:{port}/servers"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert_eq!(text, "ok");
        let ips = fetch.resolve_hosts([server.clone()]).await;
        assert_eq!(
            ips.get(&server),
            Some(&IpAddr::V4(Ipv4Addr::new(192, 0, 2, 9)))
        );

        let seen = seen.lock().unwrap().clone();
        assert!(seen.iter().all(|(_, tcp)| *tcp), "no UDP at all: {seen:?}");
        assert_eq!(
            seen[0],
            (doh.addr, true),
            "the resolver comes first: {seen:?}"
        );
        assert!(seen.contains(&((Ipv4Addr::LOCALHOST, port).into(), true)));
        let asked = doh.seen.lock().unwrap();
        assert!(asked.queries.iter().all(|(sni, ..)| sni == "doh.test"));
        assert!(asked.queries.iter().any(|(_, n, t)| *n == api && *t == 1));
        assert!(asked.queries.iter().any(|(_, n, _)| *n == server));
        assert!(
            asked.lengths.iter().all(|l| l % 128 == 0),
            "{:?}",
            asked.lengths
        );
        let mut buf = [0u8; 512];
        assert!(
            plain.try_recv_from(&mut buf).is_err(),
            "plain DNS was asked"
        );
        assert!(!crate::doh::looked_up_in_the_clear(&api));
        assert!(!crate::doh::looked_up_in_the_clear(&server));
    }

    /// A resolver that can't be reached is an error that says how to opt
    /// in to plain DNS, and nothing falls back to it.
    #[tokio::test]
    async fn unreachable_resolvers_fail_with_the_fix() {
        let closed = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = closed.local_addr().unwrap();
        drop(closed);
        let plain = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let dead = crate::doh::DohResolver::new("dead", "doh.test", [addr.ip()]).port(addr.port());
        let boot = Bootstrap::new(None, vec![plain.local_addr().unwrap()])
            .lookups(BootstrapDns::Encrypted(vec![dead]));
        let name = format!("api.dead-{:x}.test", rand::random::<u32>());
        let e = boot.resolve(&name).await.unwrap_err().to_string();
        assert!(e.contains("--bootstrap-dns system"), "{e}");
        assert!(e.contains("dead:"), "{e}");
        let mut buf = [0u8; 512];
        assert!(plain.try_recv_from(&mut buf).is_err());
        assert!(!crate::doh::looked_up_in_the_clear(&name));
    }

    /// A name the resolver says doesn't exist is NotFound, at once.
    #[tokio::test]
    async fn missing_names_are_not_found() {
        let doh = fake_doh::FakeDoh::start(&[]).await;
        let boot =
            Bootstrap::new(None, vec![]).lookups(BootstrapDns::Encrypted(vec![doh.resolver()]));
        let e = boot.resolve("nothing.test").await.unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::NotFound);
    }

    /// With `--bootstrap-dns system`: a request through the bootstrap
    /// proxy has its name looked up with the given DNS server, not the
    /// system's, and both the DNS server and the destination are announced
    /// before they're reached.
    #[tokio::test]
    async fn proxy_resolves_with_its_own_servers_and_announces() {
        let target = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = target.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut s, _) = target.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let _ = s.read(&mut buf).await;
            let body = "ok";
            let reply = format!(
                "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                body.len()
            );
            s.write_all(reply.as_bytes()).await.unwrap();
        });
        let dns = fake_dns(Ipv4Addr::LOCALHOST).await;
        let seen: Arc<Mutex<Vec<(SocketAddr, bool)>>> = Arc::default();
        let record = seen.clone();
        let boot = Bootstrap::new(None, vec![dns])
            .lookups(BootstrapDns::System)
            .before_connect(move |a, tcp| record.lock().unwrap().push((a, tcp)));
        let fetch = crate::provider::Fetch::bootstrapped(&boot, None)
            .await
            .unwrap();
        assert!(!fetch.is_tunnelled());
        let url = format!("http://api.provider.invalid:{port}/servers");
        let text = fetch
            .http()
            .get(url)
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert_eq!(text, "ok");
        let seen = seen.lock().unwrap().clone();
        assert_eq!(seen[0], (dns, false), "{seen:?}");
        assert!(seen.contains(&((Ipv4Addr::LOCALHOST, port).into(), true)));
        // Server names too.
        let ips = fetch
            .resolve_hosts(["wg.provider.invalid".to_string()])
            .await;
        assert_eq!(
            ips.get("wg.provider.invalid"),
            Some(&IpAddr::V4(Ipv4Addr::LOCALHOST))
        );
    }

    /// No answer is a timeout, not a fall back to the system's resolver.
    #[tokio::test]
    async fn no_answer_is_an_error() {
        let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let boot =
            Bootstrap::new(None, vec![silent.local_addr().unwrap()]).lookups(BootstrapDns::System);
        let e = boot.resolve("localhost").await.unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::TimedOut);
    }
}
