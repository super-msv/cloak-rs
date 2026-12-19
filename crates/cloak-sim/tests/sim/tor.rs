//! Tor's edges: onion addresses off Tor, and bridges.
//!
//! `onion`: random onion addresses (any case, a trailing dot, under a
//! subdomain, `onion` itself) mixed with ordinary names, each sent down a
//! random one of cloak's paths that would look a name up off Tor: DNS over
//! HTTPS (a fake resolver on loopback with a test CA, for a provider's API),
//! plain DNS to a given server (`--bootstrap-dns system`, a fake server),
//! the kill switch's bootstrap, a connection out of a VPN endpoint (a fake
//! WireGuard server whose resolver records what it's asked), a SOCKS
//! client of that connector, and cloak-web fetching through it. Checked:
//!
//! - `onion_never_resolved_in_clear`: no onion name reaches any resolver:
//!   none of the fakes is asked for one, nor the system's resolver; every
//!   onion request fails saying to use `--tor` (a SOCKS client gets "not
//!   allowed"), and the ordinary names on the same paths still work (so
//!   the paths were live).
//!
//! `bridges` (Unix): Arti (the real one) with random bridge lists: none,
//! plain bridges, bridges behind a pluggable transport (a fake transport
//! program, a shell script, whose SOCKS proxy records where it's asked to
//! go), a mix, or one whose transport program is missing. Every
//! connection Arti makes is seen first (cloak-reqwest's `sim` seam) and
//! refused, except to the fake transport. Checked:
//!
//! - `bridges_only_when_configured`: with bridges set, Arti connects only
//!   to plain bridges and the transport program, and the transport is
//!   asked only for its bridges: never a public relay, directory authority
//!   or fallback directory. A bridge whose transport can't run is an error
//!   naming the program to install, never a start without it. Without
//!   bridges, no bridge is used and the route says so.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use cloak_reqwest::doh::{self, BootstrapDns};
use cloak_reqwest::{Bootstrap, Client};
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

// The fakes are loaded once, by vpn_crypto.
use crate::vpn_crypto::{fake, fake_doh};

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
}

/// Names unique to this process, so runs side by side never share one.
fn unique(prefix: &str) -> String {
    static N: AtomicUsize = AtomicUsize::new(0);
    format!(
        "{prefix}-{}-{}.test",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    )
}

/// Whether a name is an onion address: the simulation's own judgement,
/// not the code's under test.
fn onion_name(name: &str) -> bool {
    let n = name.trim_end_matches('.').to_ascii_lowercase();
    n == "onion" || n.ends_with(".onion")
}

/// A random onion address, in one of the spellings that must still count.
fn onion(rng: &mut StdRng) -> String {
    const B32: &[u8] = b"abcdefghijklmnopqrstuvwxyz234567";
    if rng.random_bool(0.05) {
        return "onion".into();
    }
    let len = if rng.random_bool(0.8) { 56 } else { 16 };
    let mut name: String = (0..len)
        .map(|_| B32[rng.random_range(0..B32.len())] as char)
        .collect();
    if rng.random_bool(0.3) {
        name = format!("www.{name}");
    }
    name.push_str(".onion");
    if rng.random_bool(0.3) {
        name = name
            .chars()
            .map(|c| {
                if rng.random_bool(0.5) {
                    c.to_ascii_uppercase()
                } else {
                    c
                }
            })
            .collect();
    }
    if rng.random_bool(0.2) {
        name.push('.');
    }
    name
}

/// A plain DNS server on loopback answering every A query with 127.0.0.1,
/// recording the names asked.
async fn plain_dns(names: Arc<Mutex<Vec<String>>>) -> SocketAddr {
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 512];
        while let Ok((n, from)) = socket.recv_from(&mut buf).await {
            let mut labels = Vec::new();
            let mut pos = 12;
            while pos < n && buf[pos] != 0 {
                let len = buf[pos] as usize;
                let end = (pos + 1 + len).min(n);
                labels.push(String::from_utf8_lossy(&buf[pos + 1..end]).to_ascii_lowercase());
                pos = end;
            }
            names.lock().unwrap().push(labels.join("."));
            let mut r = buf[..n].to_vec();
            r[2] = 0x81;
            r[3] = 0x80;
            r[7] = 1;
            r.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
            r.extend_from_slice(&Ipv4Addr::LOCALHOST.octets());
            let _ = socket.send_to(&r, from).await;
        }
    });
    addr
}

/// An HTTP server on loopback answering `ok`.
async fn api() -> u16 {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let _ = s.read(&mut buf).await;
                let _ = s
                    .write_all(
                        b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok",
                    )
                    .await;
            });
        }
    });
    port
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Path {
    /// A provider-API fetch from this machine, names over DNS over HTTPS.
    Doh,
    /// The kill switch's bootstrap: DNS over HTTPS through it.
    BootstrapDoh,
    /// The bootstrap with plain DNS asked for, to a given server.
    BootstrapPlain,
    /// A connection out of a VPN endpoint (the VPN's resolver).
    Vpn,
    /// A SOCKS client of the VPN connector (`cloak socks`, the tunnel).
    Socks,
    /// cloak-web fetching through the VPN.
    Web,
}

const PATHS: [Path; 6] = [
    Path::Doh,
    Path::BootstrapDoh,
    Path::BootstrapPlain,
    Path::Vpn,
    Path::Socks,
    Path::Web,
];

pub fn run_onion(seed: u64) -> Result<String, String> {
    let mut rng = StdRng::seed_from_u64(seed ^ 0x0710_0710);
    runtime().block_on(onion_scenario(&mut rng))
}

async fn onion_scenario(rng: &mut StdRng) -> Result<String, String> {
    let ops: Vec<(Path, bool)> = (0..rng.random_range(4..12))
        .map(|_| {
            (
                PATHS[rng.random_range(0..PATHS.len())],
                rng.random_bool(0.6),
            )
        })
        .collect();
    let names: Vec<String> = ops
        .iter()
        .map(|(path, is_onion)| {
            if *is_onion || *path == Path::Web {
                onion(rng)
            } else {
                unique("tor-api.sim")
            }
        })
        .collect();
    let table: Vec<(&str, IpAddr)> = names
        .iter()
        .map(|n| (n.as_str(), IpAddr::V4(Ipv4Addr::LOCALHOST)))
        .collect();
    let doh_fake = fake_doh::FakeDoh::start(&table).await;
    let encrypted = BootstrapDns::Encrypted(vec![doh_fake.resolver()]);
    let plain_names: Arc<Mutex<Vec<String>>> = Arc::default();
    let plain_server = plain_dns(plain_names.clone()).await;
    let port = api().await;
    let endpoint = fake::fake_server("onion-sim").await;
    let connector = Client::builder()
        .server_cache(None)
        .provider(vec![endpoint])
        .handshake_timeout(Duration::from_secs(2))
        .build_connector()
        .await
        .map_err(|e| format!("building the VPN: {e}"))?;
    let socks = connector
        .serve_socks("127.0.0.1:0".parse().unwrap(), None)
        .await
        .map_err(|e| e.to_string())?;
    let web = cloak_web::Web::new(cloak_web::Network::from_connector(connector.clone()));

    let mut digest = Vec::new();
    for ((path, _), name) in ops.iter().zip(&names) {
        let is_onion = onion_name(name);
        let outcome: Result<(), String> = match path {
            Path::Doh => match cloak_reqwest::provider::Fetch::direct_with(None, &encrypted) {
                Ok(fetch) => fetch
                    .text(&unique("tor-list"), &format!("http://{name}:{port}/"))
                    .await
                    .map(drop)
                    .map_err(|e| format!("{e:?}")),
                Err(e) => Err(e.to_string()),
            },
            Path::BootstrapDoh | Path::BootstrapPlain => {
                let lookups = if *path == Path::BootstrapPlain {
                    BootstrapDns::System
                } else {
                    encrypted.clone()
                };
                Bootstrap::new(None, vec![plain_server])
                    .lookups(lookups)
                    .resolve(name)
                    .await
                    .map(drop)
                    .map_err(|e| e.to_string())
            }
            Path::Vpn => match connector.connect(name, 80).await {
                Ok(_) => Ok(()),
                Err(e) => Err(e.to_string()),
            },
            Path::Socks => socks_connect(socks.addr(), name).await,
            Path::Web => web
                .fetch(
                    &format!("http://{name}/"),
                    &cloak_web::FetchOptions::default(),
                )
                .await
                .map(drop)
                .map_err(|e| e.to_string()),
        };
        let got = match (&outcome, is_onion) {
            (Ok(()), false) => "ok",
            (Err(e), true) if e.contains("--tor") || e == "not allowed" => "refused",
            (Ok(()), true) => {
                return Err(format!(
                    "onion_never_resolved_in_clear: {name} via {path:?} went through"
                ));
            }
            (Err(e), true) => {
                return Err(format!(
                    "onion_never_resolved_in_clear: {name} via {path:?} failed without saying \
                     to use --tor: {e}"
                ));
            }
            (Err(e), false) => return Err(format!("{name} via {path:?} failed: {e}")),
        };
        digest.push(format!("{path:?}:{got}"));
    }

    // onion_never_resolved_in_clear
    let asked: Vec<String> = doh_fake
        .seen
        .lock()
        .unwrap()
        .queries
        .iter()
        .map(|q| q.1.clone())
        .chain(plain_names.lock().unwrap().iter().cloned())
        .chain(fake::DNS_NAMES.lock().unwrap().iter().cloned())
        .collect();
    if let Some(n) = asked.iter().find(|n| onion_name(n)) {
        return Err(format!(
            "onion_never_resolved_in_clear: a resolver was asked for {n}"
        ));
    }
    if let Some(n) = names
        .iter()
        .find(|n| onion_name(n) && doh::looked_up_in_the_clear(n))
    {
        return Err(format!(
            "onion_never_resolved_in_clear: {n} went to the system's resolver"
        ));
    }
    Ok(digest.join("|"))
}

/// A SOCKS5 CONNECT to `name`: `Ok` if granted, else the reply.
async fn socks_connect(proxy: SocketAddr, name: &str) -> Result<(), String> {
    let mut s = tokio::net::TcpStream::connect(proxy)
        .await
        .map_err(|e| e.to_string())?;
    s.write_all(&[5, 1, 0]).await.map_err(|e| e.to_string())?;
    let mut hello = [0u8; 2];
    s.read_exact(&mut hello).await.map_err(|e| e.to_string())?;
    let mut req = vec![5, 1, 0, 3, name.len() as u8];
    req.extend_from_slice(name.as_bytes());
    req.extend_from_slice(&80u16.to_be_bytes());
    s.write_all(&req).await.map_err(|e| e.to_string())?;
    let mut reply = [0u8; 10];
    s.read_exact(&mut reply).await.map_err(|e| e.to_string())?;
    match reply[1] {
        0 => Ok(()),
        2 => Err("not allowed".into()),
        code => Err(format!("SOCKS reply {code}")),
    }
}

#[cfg(unix)]
pub use bridges::run as run_bridges;

#[cfg(unix)]
mod bridges {
    use super::*;
    use cloak_reqwest::tor::{SimDialer, Tor};

    /// A made-up RSA identity, 40 hex digits.
    fn fingerprint(rng: &mut StdRng) -> String {
        (0..40)
            .map(|_| b"0123456789ABCDEF"[rng.random_range(0..16)] as char)
            .collect()
    }

    fn address(rng: &mut StdRng) -> SocketAddr {
        let nets = [[192, 0, 2], [198, 51, 100], [203, 0, 113]];
        let [a, b, c] = nets[rng.random_range(0..nets.len())];
        SocketAddr::from((
            [a, b, c, rng.random_range(1..255)],
            rng.random_range(1024..65535),
        ))
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Setup {
        None,
        Plain,
        Transport,
        Mixed,
        /// A transport bridge whose program isn't installed.
        Missing,
    }

    /// A fake pluggable transport: a script that says it provides obfs4
    /// at `port`, where a SOCKS5 server records each bridge it's asked for
    /// (and refuses it).
    async fn fake_transport(
        dir: &std::path::Path,
    ) -> (std::path::PathBuf, u16, Arc<Mutex<Vec<SocketAddr>>>) {
        use std::os::unix::fs::PermissionsExt;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let asked: Arc<Mutex<Vec<SocketAddr>>> = Arc::default();
        let record = asked.clone();
        tokio::spawn(async move {
            while let Ok((s, _)) = listener.accept().await {
                let record = record.clone();
                tokio::spawn(async move {
                    if let Some(target) = socks_target(s).await {
                        record.lock().unwrap().push(target);
                    }
                });
            }
        });
        let script = dir.join("fake-lyrebird");
        std::fs::write(
            &script,
            format!(
                "#!/bin/sh\necho 'VERSION 1'\necho 'CMETHOD obfs4 socks5 127.0.0.1:{port}'\n\
                 echo 'CMETHODS DONE'\nexec cat >/dev/null\n"
            ),
        )
        .unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        (script, port, asked)
    }

    /// Reads a SOCKS5 (or SOCKS4) request to its destination, and refuses it.
    async fn socks_target(mut s: tokio::net::TcpStream) -> Option<SocketAddr> {
        let mut head = [0u8; 2];
        s.read_exact(&mut head).await.ok()?;
        if head[0] == 4 {
            // SOCKS4: port, IPv4, user id up to NUL.
            let mut rest = [0u8; 6];
            s.read_exact(&mut rest).await.ok()?;
            let port = u16::from_be_bytes([rest[0], rest[1]]);
            let ip = Ipv4Addr::new(rest[2], rest[3], rest[4], rest[5]);
            let mut b = [0u8; 1];
            while s.read_exact(&mut b).await.is_ok() && b[0] != 0 {}
            let _ = s.write_all(&[0, 0x5b, 0, 0, 0, 0, 0, 0]).await;
            return Some(SocketAddr::from((ip, port)));
        }
        let mut methods = vec![0u8; head[1] as usize];
        s.read_exact(&mut methods).await.ok()?;
        if methods.contains(&2) {
            s.write_all(&[5, 2]).await.ok()?;
            let mut v = [0u8; 2];
            s.read_exact(&mut v).await.ok()?;
            let mut user = vec![0u8; v[1] as usize];
            s.read_exact(&mut user).await.ok()?;
            let mut plen = [0u8; 1];
            s.read_exact(&mut plen).await.ok()?;
            let mut pass = vec![0u8; plen[0] as usize];
            s.read_exact(&mut pass).await.ok()?;
            s.write_all(&[1, 0]).await.ok()?;
        } else {
            s.write_all(&[5, 0]).await.ok()?;
        }
        let mut req = [0u8; 4];
        s.read_exact(&mut req).await.ok()?;
        let ip: IpAddr = match req[3] {
            1 => {
                let mut a = [0u8; 4];
                s.read_exact(&mut a).await.ok()?;
                a.into()
            }
            4 => {
                let mut a = [0u8; 16];
                s.read_exact(&mut a).await.ok()?;
                a.into()
            }
            _ => return None,
        };
        let mut p = [0u8; 2];
        s.read_exact(&mut p).await.ok()?;
        let _ = s.write_all(&[5, 5, 0, 1, 0, 0, 0, 0, 0, 0]).await;
        Some(SocketAddr::new(ip, u16::from_be_bytes(p)))
    }

    pub fn run(seed: u64) -> Result<String, String> {
        let mut rng = StdRng::seed_from_u64(seed ^ 0x0b21_d9e5);
        // Arti's own tasks want a runtime that keeps running.
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(scenario(&mut rng))
    }

    async fn scenario(rng: &mut StdRng) -> Result<String, String> {
        let setup = [
            Setup::None,
            Setup::Plain,
            Setup::Transport,
            Setup::Mixed,
            Setup::Missing,
        ][rng.random_range(0..5)];
        let dir = tempfile::tempdir().map_err(|e| e.to_string())?;
        let (script, pt_port, pt_asked) = fake_transport(dir.path()).await;
        let pt = SocketAddr::from((Ipv4Addr::LOCALHOST, pt_port));
        let plain: Vec<SocketAddr> = match setup {
            Setup::Plain | Setup::Mixed => {
                (0..rng.random_range(1..4)).map(|_| address(rng)).collect()
            }
            _ => vec![],
        };
        let behind: Vec<SocketAddr> = match setup {
            Setup::Transport | Setup::Mixed | Setup::Missing => {
                (0..rng.random_range(1..3)).map(|_| address(rng)).collect()
            }
            _ => vec![],
        };
        let mut lines: Vec<String> = Vec::new();
        for a in &plain {
            lines.push(format!("{a} {}", fingerprint(rng)));
        }
        for a in &behind {
            lines.push(format!(
                "obfs4 {a} {} cert=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA \
                 iat-mode=0",
                fingerprint(rng)
            ));
        }
        if rng.random_bool(0.3) {
            lines = lines.into_iter().map(|l| format!("Bridge {l}")).collect();
        }
        let transports: Vec<String> = match setup {
            Setup::Transport | Setup::Mixed => vec![format!("obfs4={}", script.display())],
            Setup::Missing if rng.random_bool(0.5) => {
                vec![format!(
                    "obfs4={}",
                    dir.path().join("not-installed").display()
                )]
            }
            _ => vec![],
        };
        let dialled: Arc<Mutex<Vec<SocketAddr>>> = Arc::default();
        let record = dialled.clone();
        let tor = Tor::new()
            .dir(dir.path().join("tor"))
            .bridges(lines.clone())
            .transports(&transports)?
            .sim_dialer(SimDialer(Arc::new(move |addr| {
                record.lock().unwrap().push(addr);
                addr == pt
            })));
        let built = Client::builder().tor(tor).build_connector().await;
        let mut digest = vec![format!("{setup:?} {}+{}", plain.len(), behind.len())];
        let connector = match (built, setup) {
            (Err(e), Setup::Missing) => {
                let e = e.to_string();
                if !e.contains("lyrebird") || !e.contains("--tor-transport") {
                    return Err(format!(
                        "bridges_only_when_configured: a missing transport's error doesn't \
                         say what to install: {e}"
                    ));
                }
                digest.push("refused".into());
                return Ok(digest.join("|"));
            }
            (Ok(_), Setup::Missing) => {
                return Err(
                    "bridges_only_when_configured: started with a bridge whose transport \
                     can't run"
                        .into(),
                );
            }
            (Err(e), _) => return Err(format!("building: {e}")),
            (Ok(c), _) => c,
        };
        match (connector.tor_bridges(), lines.is_empty()) {
            (None, true) | (Some(_), false) => {}
            (b, _) => {
                return Err(format!(
                    "bridges_only_when_configured: the route says {b:?} with {} bridges",
                    lines.len()
                ));
            }
        }

        // A few connections, each for a while: Arti bootstraps meanwhile.
        let targets = rng.random_range(1..3);
        let mut tasks = Vec::new();
        for i in 0..targets {
            let connector = connector.clone();
            let host = if i % 2 == 0 {
                "example.com".to_string()
            } else {
                "duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion".to_string()
            };
            tasks.push(tokio::spawn(async move {
                let _ = connector.connect(&host, 443).await;
            }));
        }
        let wait = Duration::from_millis(rng.random_range(1500..3000));
        let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
        tokio::time::sleep(wait).await;
        while dialled.lock().unwrap().is_empty() && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        for t in tasks {
            t.abort();
        }
        drop(connector);

        // bridges_only_when_configured
        let dialled = dialled.lock().unwrap().clone();
        let asked = pt_asked.lock().unwrap().clone();
        if dialled.is_empty() {
            return Err("Arti made no connection at all".into());
        }
        if lines.is_empty() {
            if let Some(a) = dialled.iter().find(|a| **a == pt) {
                return Err(format!(
                    "bridges_only_when_configured: without bridges, a connection to {a}"
                ));
            }
        } else {
            if let Some(a) = dialled
                .iter()
                .find(|a| !plain.contains(a) && !(**a == pt && !behind.is_empty()))
            {
                return Err(format!(
                    "bridges_only_when_configured: a connection to {a}, not a bridge \
                     (bridges {plain:?}, transport {behind:?})"
                ));
            }
            if plain.is_empty() && (asked.is_empty() || !dialled.contains(&pt)) {
                return Err(format!(
                    "the transport wasn't used (dialled {dialled:?}, asked {asked:?})"
                ));
            }
            if let Some(a) = asked.iter().find(|a| !behind.contains(a)) {
                return Err(format!(
                    "bridges_only_when_configured: the transport was asked for {a}, not a \
                     bridge"
                ));
            }
        }
        digest.push("ok".into());
        Ok(digest.join("|"))
    }
}
