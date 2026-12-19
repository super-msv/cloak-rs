//! cloak-reqwest's VPN layer before and around the tunnel: the lookups made
//! before a tunnel exists, and post-quantum tunnels. Real loopback sockets
//! with fakes behind them (a DNS-over-HTTPS resolver with a test CA, a
//! WireGuard server with Mullvad's tunnel config service inside its
//! tunnel); what varies by seed is the configuration and how the fakes
//! behave.
//!
//! `bootstrap_dns`: random lists of resolvers (answering, dead, or saying
//! no name exists), random lookups of providers' API names and servers'
//! names, through the kill switch's bootstrap or straight from this
//! machine, sometimes with `--bootstrap-dns system` (plain DNS to a fake
//! server). Checked:
//!
//! - `bootstrap_dns_encrypted`: unless plain DNS was asked for, no name is
//!   looked up in the clear (not with the system's resolver, not with
//!   plain DNS to any server), every connection the bootstrap makes is
//!   TCP to a resolver's pinned address or to the destination itself,
//!   every query arrives over TLS with the resolver's name in the
//!   handshake and padded to 128 bytes, and an answer comes only from the
//!   first resolver that answers (no resolver up: an error naming the
//!   opt-in, never a quiet fallback). With plain DNS asked for, the
//!   resolvers hear nothing.
//!
//! `quantum`: random pools of fake servers, some offering the exchange
//! (a service that works, refuses, answers garbage, the wrong number of
//! ciphertexts, a short one, or hangs up), some not, with
//! `--quantum-resistant` on or off. Checked:
//!
//! - `pq_psk_used_when_negotiated`: with it on, no web packet ever reaches
//!   a server under the account's key alone, every session after the
//!   exchange is under a PSK the service derived for a key cloak
//!   registered, servers without the exchange are never used, and a
//!   request succeeds exactly when some server's exchange works; with it
//!   off, no exchange is made.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use cloak_reqwest::doh::{self, BootstrapDns, DohResolver};
use cloak_reqwest::{Bootstrap, Client};
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};

#[path = "../../../cloak-reqwest/tests/common/config_service.rs"]
mod config_service;
#[path = "../../../cloak-reqwest/tests/common/fake.rs"]
pub(crate) mod fake;
#[path = "../../../cloak-reqwest/tests/common/fake_doh.rs"]
pub(crate) mod fake_doh;
#[path = "../../../cloak-reqwest/tests/common/quantum_fake.rs"]
mod quantum_fake;

use config_service::Behaviour;

/// Names unique to this process, so runs side by side (and a seed run
/// twice) never share one.
fn unique(prefix: &str) -> String {
    static N: AtomicUsize = AtomicUsize::new(0);
    format!(
        "{prefix}-{}-{}.test",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    )
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    /// Knows every name of the scenario.
    Answers,
    /// Nothing listens.
    Dead,
    /// Says no name exists.
    Empty,
}

/// A plain DNS server on loopback that answers every A query with `ip`,
/// counting the queries.
async fn plain_dns(ip: Ipv4Addr, count: Arc<AtomicUsize>) -> SocketAddr {
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 512];
        while let Ok((n, from)) = socket.recv_from(&mut buf).await {
            count.fetch_add(1, Ordering::Relaxed);
            let mut r = buf[..n].to_vec();
            r[2] = 0x81;
            r[3] = 0x80;
            r[7] = 1;
            r.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
            r.extend_from_slice(&ip.octets());
            let _ = socket.send_to(&r, from).await;
        }
    });
    addr
}

/// An HTTP server on loopback answering `ok` to everything.
async fn api() -> u16 {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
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

pub fn run_bootstrap(seed: u64) -> Result<String, String> {
    let mut rng = StdRng::seed_from_u64(seed ^ 0xd0d0_b007);
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(bootstrap_scenario(&mut rng))
}

async fn bootstrap_scenario(rng: &mut StdRng) -> Result<String, String> {
    let plain = rng.random_bool(0.2);
    let kinds: Vec<Kind> = (0..rng.random_range(1..=3))
        .map(|_| [Kind::Answers, Kind::Answers, Kind::Dead, Kind::Empty][rng.random_range(0..4)])
        .collect();
    let ops: Vec<bool> = (0..rng.random_range(2..6))
        .map(|_| rng.random_bool(0.5)) // true: around a kill switch
        .collect();
    let names: Vec<String> = ops.iter().map(|_| unique("api.sim")).collect();
    let table: Vec<(&str, IpAddr)> = names
        .iter()
        .map(|n| (n.as_str(), IpAddr::V4(Ipv4Addr::LOCALHOST)))
        .collect();

    let mut fakes = Vec::new();
    let mut resolvers = Vec::new();
    for kind in &kinds {
        match kind {
            Kind::Answers | Kind::Empty => {
                let f = fake_doh::FakeDoh::start(if *kind == Kind::Answers { &table } else { &[] })
                    .await;
                resolvers.push(f.resolver());
                fakes.push(Some(f));
            }
            Kind::Dead => {
                let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
                let addr = l.local_addr().unwrap();
                drop(l);
                resolvers.push(
                    DohResolver::new("dead", "doh.test", [addr.ip()])
                        .port(addr.port())
                        .root_certificate(fake_doh::CA)
                        .unwrap(),
                );
                fakes.push(None);
            }
        }
    }
    let lookups = if plain {
        BootstrapDns::System
    } else {
        BootstrapDns::Encrypted(resolvers.clone())
    };
    let plain_count = Arc::new(AtomicUsize::new(0));
    let plain_server = plain_dns(Ipv4Addr::LOCALHOST, plain_count.clone()).await;
    let port = api().await;
    let announced: Arc<Mutex<Vec<(SocketAddr, bool)>>> = Arc::default();
    let record = announced.clone();
    let boot = Bootstrap::new(None, vec![plain_server])
        .lookups(lookups.clone())
        .before_connect(move |a, tcp| record.lock().unwrap().push((a, tcp)));

    // What should happen: the first resolver that answers decides.
    let expected = if plain {
        "ok"
    } else {
        match kinds.iter().find(|k| **k != Kind::Dead) {
            Some(Kind::Answers) => "ok",
            Some(Kind::Empty) => "not found",
            _ => "no resolver",
        }
    };
    let mut digest = vec![format!("{kinds:?} plain={plain}")];
    for (around, name) in ops.iter().zip(&names) {
        let url = format!("http://{name}:{port}/servers");
        let outcome: Result<String, String> = if *around {
            match cloak_reqwest::provider::Fetch::bootstrapped(&boot, None).await {
                Ok(fetch) => fetch
                    .text(&unique("list"), &url)
                    .await
                    .map_err(|e| e.to_string()),
                Err(e) => Err(e.to_string()),
            }
        } else if plain {
            // Straight from this machine, plain means the system's
            // resolver, which can't know `.test` names: skip.
            continue;
        } else {
            match cloak_reqwest::provider::Fetch::direct_with(None, &lookups) {
                Ok(fetch) => fetch
                    .text(&unique("list"), &url)
                    .await
                    .map_err(|e| format!("{e:?}")),
                Err(e) => Err(e.to_string()),
            }
        };
        let got = match &outcome {
            Ok(t) if t == "ok" => "ok",
            Ok(_) => "wrong body",
            Err(e) if e.contains("doesn't exist") || e.contains("NotFound") => "not found",
            Err(e) if e.contains("--bootstrap-dns system") => "no resolver",
            Err(_) if expected != "ok" => expected, // through reqwest, the kind is all that's left
            Err(e) => return Err(format!("{name}: unexpected error {e}")),
        };
        if got != expected {
            return Err(format!(
                "bootstrap_dns_encrypted: {name} via {}: {got}, expected {expected} ({outcome:?})",
                if *around {
                    "the bootstrap"
                } else {
                    "this machine"
                }
            ));
        }
        digest.push(format!("{around}:{got}"));
    }

    // bootstrap_dns_encrypted
    let pinned: Vec<SocketAddr> = resolvers.iter().flat_map(|r| r.socket_addrs()).collect();
    if plain {
        for f in fakes.iter().flatten() {
            if !f.seen.lock().unwrap().queries.is_empty() {
                return Err(
                    "bootstrap_dns_encrypted: a resolver was asked with plain DNS chosen".into(),
                );
            }
        }
        if ops.iter().any(|a| *a) && plain_count.load(Ordering::Relaxed) == 0 {
            return Err("plain DNS was chosen but not used".into());
        }
    } else {
        for name in &names {
            if doh::looked_up_in_the_clear(name) {
                return Err(format!(
                    "bootstrap_dns_encrypted: {name} looked up in the clear"
                ));
            }
        }
        if plain_count.load(Ordering::Relaxed) > 0 {
            return Err("bootstrap_dns_encrypted: the plain DNS server was asked".into());
        }
        for (addr, tcp) in announced.lock().unwrap().iter() {
            if !tcp || addr.port() == 53 {
                return Err(format!("bootstrap_dns_encrypted: UDP or DNS to {addr}"));
            }
            if !pinned.contains(addr) && *addr != SocketAddr::from((Ipv4Addr::LOCALHOST, port)) {
                return Err(format!("bootstrap_dns_encrypted: a connection to {addr}"));
            }
        }
        for (f, r) in fakes.iter().zip(&resolvers) {
            let Some(f) = f else { continue };
            let seen = f.seen.lock().unwrap();
            if let Some(q) = seen.queries.iter().find(|q| q.0 != r.host()) {
                return Err(format!(
                    "bootstrap_dns_encrypted: SNI {} for {}",
                    q.0,
                    r.host()
                ));
            }
            if let Some(l) = seen.lengths.iter().find(|l| *l % 128 != 0) {
                return Err(format!("bootstrap_dns_encrypted: a query of {l} bytes"));
            }
        }
    }
    Ok(digest.join("|"))
}

pub fn run_quantum(seed: u64) -> Result<String, String> {
    let mut rng = StdRng::seed_from_u64(seed ^ 0x9a17_0b3e);
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(quantum_scenario(&mut rng))
}

const NAMES: [&str; 4] = ["s0", "s1", "s2", "s3"];

async fn quantum_scenario(rng: &mut StdRng) -> Result<String, String> {
    let on = rng.random_bool(0.7);
    let n = rng.random_range(1..=4);
    let mut endpoints = Vec::new();
    // Per server: its behaviour (None: no exchange offered), what it saw.
    let mut servers = Vec::new();
    for name in NAMES.iter().take(n) {
        if rng.random_bool(0.75) {
            let behaviour = [
                Behaviour::Normal,
                Behaviour::Normal,
                Behaviour::Normal,
                Behaviour::Refuse,
                Behaviour::Garbage,
                Behaviour::TwoCiphertexts,
                Behaviour::ShortCiphertext,
                Behaviour::HangUp,
            ][rng.random_range(0..8)];
            let (e, seen, registered) = quantum_fake::server(name, behaviour).await;
            endpoints.push(e);
            servers.push((Some(behaviour), Some((seen, registered))));
        } else {
            endpoints.push(fake::fake_server(name).await);
            servers.push((None, None));
        }
    }
    let requests = rng.random_range(1..4);
    let built = Client::builder()
        .server_cache(None)
        .provider(endpoints)
        .quantum_resistant(on)
        .strategy(cloak_reqwest::strategy::Sequential::default())
        .max_attempts(n)
        .handshake_timeout(Duration::from_secs(2))
        .build_connector()
        .await;
    let any_pq = servers.iter().any(|s| s.0.is_some());
    let working = servers.iter().any(|s| match s.0 {
        Some(b) => b == Behaviour::Normal || !on,
        None => !on,
    });
    let mut digest = vec![format!(
        "on={on} {:?}",
        servers.iter().map(|s| s.0).collect::<Vec<_>>()
    )];
    let connector = match built {
        Ok(c) => {
            if on && !any_pq {
                return Err("pq_psk_used_when_negotiated: built with no server offering it".into());
            }
            c
        }
        Err(e) if on && !any_pq => {
            digest.push("refused".into());
            if !e.to_string().contains("--quantum-resistant") {
                return Err(format!("unhelpful error: {e}"));
            }
            return Ok(digest.join("|"));
        }
        Err(e) => return Err(format!("building: {e}")),
    };
    if connector.is_quantum_resistant() != on {
        return Err("pq_psk_used_when_negotiated: the route's label is wrong".into());
    }
    if on
        && connector
            .endpoints()
            .iter()
            .any(|e| e.wireguard.quantum == cloak_reqwest::Quantum::None)
    {
        return Err("pq_psk_used_when_negotiated: a server without the exchange is in use".into());
    }
    for _ in 0..requests {
        let ok = match connector.connect(fake::SERVER_IP, 80).await {
            Ok(stream) => http_get(stream).await,
            Err(_) => false,
        };
        if ok != working {
            return Err(format!(
                "pq_psk_used_when_negotiated: request {} but expected {}",
                if ok { "worked" } else { "failed" },
                if working { "to work" } else { "to fail" }
            ));
        }
        digest.push(ok.to_string());
    }

    for (name, (behaviour, seen)) in NAMES.iter().zip(&servers) {
        let Some((seen, registered)) = seen else {
            continue;
        };
        let registered = registered.lock().unwrap().clone();
        let sessions = seen.sessions.lock().unwrap().clone();
        let parent = seen.web_parent.load(Ordering::Relaxed);
        let psk = seen.web_psk.load(Ordering::Relaxed);
        if !on {
            if !registered.is_empty() || psk > 0 {
                return Err(format!(
                    "pq_psk_used_when_negotiated: {name}: an exchange while off"
                ));
            }
            continue;
        }
        if parent > 0 {
            return Err(format!(
                "pq_psk_used_when_negotiated: {name}: {parent} web packets under the account's key alone"
            ));
        }
        for s in sessions.iter().flatten() {
            if !registered.iter().any(|r| r.psk == *s) {
                return Err(format!(
                    "pq_psk_used_when_negotiated: {name}: a session under an unknown PSK"
                ));
            }
        }
        if *behaviour != Some(Behaviour::Normal) && psk > 0 {
            return Err(format!(
                "pq_psk_used_when_negotiated: {name}: traffic after a failed exchange"
            ));
        }
    }
    Ok(digest.join("|"))
}

/// A GET through `stream`; whether the fake web server answered.
async fn http_get(mut stream: cloak_reqwest::Stream) -> bool {
    let request = format!("GET / HTTP/1.1\r\nHost: {}\r\n\r\n", fake::SERVER_IP);
    if stream.tx.send(request.into_bytes().into()).await.is_err() {
        return false;
    }
    let mut got = Vec::new();
    while let Ok(Some(chunk)) = tokio::time::timeout(Duration::from_secs(5), stream.rx.recv()).await
    {
        got.extend_from_slice(&chunk);
        if got.windows(4).any(|w| w == b"\r\n\r\n") && got.starts_with(b"HTTP/1.1 200") {
            return true;
        }
    }
    false
}
