//! Runs the client against fake WireGuard servers on localhost.

mod common;

use std::time::Duration;

use cloak_reqwest::Client;
use cloak_reqwest::strategy::{RoundRobin, Sequential};
use common::fake::{
    BIG, SERVER_IP, TCP_TTLS, behind_udp_over_tcp, fake_entry, fake_server, fake_server_psk,
};

fn url(path: &str) -> String {
    format!("http://{SERVER_IP}{path}")
}

#[tokio::test]
async fn round_robin_rotates_connections() {
    let endpoints = vec![fake_server("alpha").await, fake_server("beta").await];
    let client = Client::builder()
        .provider(endpoints)
        .strategy(RoundRobin::default())
        // A new connection, and so a new pick, for every request.
        .reqwest(|b| b.pool_max_idle_per_host(0))
        .build()
        .await
        .unwrap();

    let mut seen = vec![];
    for _ in 0..4 {
        seen.push(
            client
                .get(url("/"))
                .send()
                .await
                .unwrap()
                .text()
                .await
                .unwrap(),
        );
    }
    assert_eq!(seen, ["alpha", "beta", "alpha", "beta"]);
}

#[tokio::test]
async fn sequential_skips_dead_endpoint() {
    let mut dead = fake_server("dead").await;
    // Nothing listens here, so the handshake never completes.
    let unused = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    dead.wireguard.server = unused.local_addr().unwrap();
    drop(unused);

    let client = Client::builder()
        .provider(vec![dead, fake_server("live").await])
        .strategy(Sequential::default())
        .handshake_timeout(Duration::from_millis(500))
        .build()
        .await
        .unwrap();

    for _ in 0..2 {
        let body = client
            .get(url("/"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert_eq!(body, "live");
    }
}

/// A server that never answers the handshake is skipped under all its
/// routes at once (a provider's multihop routes share their entry
/// server's address), not tried route by route.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn a_silent_server_is_skipped_under_every_route() {
    let mut first = fake_server("first").await;
    let mut second = fake_server("second").await;
    // One silent server (another loopback address), two routes to it.
    for (e, port) in [(&mut first, 1), (&mut second, 2)] {
        let socket = std::net::UdpSocket::bind("127.0.0.2:0").unwrap();
        let addr = socket.local_addr().unwrap();
        drop(socket);
        e.wireguard.server = std::net::SocketAddr::new(addr.ip(), addr.port() + port);
    }
    let client = Client::builder()
        .provider(vec![first, second, fake_server("live").await])
        .strategy(RoundRobin::default())
        .handshake_timeout(Duration::from_millis(800))
        .build()
        .await
        .unwrap();
    let started = std::time::Instant::now();
    let body = client
        .get(url("/"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert_eq!(body, "live");
    // One handshake timeout, not two.
    assert!(
        started.elapsed() < Duration::from_millis(1500),
        "{:?}",
        started.elapsed()
    );
}

/// A tunnel started ahead (`Connector::prepare`) is the one the
/// connection under the same isolation key then takes: the default
/// strategy keeps each key on its pick.
#[tokio::test]
async fn a_prepared_tunnel_is_the_one_used() {
    let connector = Client::builder()
        .provider(vec![fake_server("alpha").await, fake_server("beta").await])
        .server_cache(None)
        .build_connector()
        .await
        .unwrap();
    connector.prepare(SERVER_IP, 80, "a").await;
    connector.prepare(SERVER_IP, 80, "b").await;
    // In the other order: a fresh pick would now be alpha's turn.
    for (key, name) in [("b", "beta"), ("a", "alpha")] {
        let (_, endpoint) = connector
            .connect_isolated_via(SERVER_IP, 80, key)
            .await
            .unwrap();
        assert_eq!(endpoint.unwrap().name, name);
    }
}

/// A server that didn't answer is remembered (in the cache folder) by the
/// next program, which goes straight to another one instead of waiting
/// for its handshake again.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn a_dead_server_is_skipped_by_the_next_program_too() {
    let cache = std::env::temp_dir().join(format!("cloak-e2e-unreachable-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&cache);
    // Silent, at another address than the live one (a server that doesn't
    // answer is skipped under every route at its address).
    let mut dead = fake_server("dead").await;
    let unused = std::net::UdpSocket::bind("127.0.0.2:0").unwrap();
    dead.wireguard.server = unused.local_addr().unwrap();
    drop(unused);
    let live = fake_server("live").await;
    let client = || {
        Client::builder()
            .provider(vec![dead.clone(), live.clone()])
            .strategy(RoundRobin::default())
            .server_cache(Some(cache.clone()))
            .handshake_timeout(Duration::from_millis(800))
    };
    let get = |client: Client| async move {
        let started = std::time::Instant::now();
        let body = client
            .get(url("/"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        (body, started.elapsed())
    };
    let (body, took) = get(client().build().await.unwrap()).await;
    assert_eq!(body, "live");
    assert!(took >= Duration::from_millis(800), "{took:?}");
    let remembered = std::fs::read_to_string(cache.join("unreachable")).unwrap();
    assert!(
        remembered.contains(&dead.wireguard.server.to_string()),
        "{remembered}"
    );
    assert!(
        !remembered.contains(&live.wireguard.server.to_string()),
        "{remembered}"
    );
    // The next program: no handshake timeout.
    let (body, took) = get(client().build().await.unwrap()).await;
    assert_eq!(body, "live");
    assert!(took < Duration::from_millis(800), "{took:?}");
    let _ = std::fs::remove_dir_all(&cache);
}

/// What goes into the tunnel has Windows' TTL, as the browsers cloak
/// impersonates claim Windows.
#[tokio::test]
async fn packets_have_windows_ttl() {
    let client = Client::builder()
        .provider(vec![fake_server("ttl").await])
        .build()
        .await
        .unwrap();
    client.get(url("/echo")).send().await.unwrap();
    let ttls: Vec<u8> = TCP_TTLS
        .lock()
        .unwrap()
        .iter()
        .filter(|(n, _)| *n == "ttl")
        .map(|(_, t)| *t)
        .collect();
    assert!(!ttls.is_empty());
    assert!(ttls.iter().all(|&t| t == 128), "{ttls:?}");
}

#[tokio::test]
async fn large_download() {
    let client = Client::builder()
        .provider(vec![fake_server("big").await])
        .build()
        .await
        .unwrap();
    let body = client
        .get(url("/big"))
        .send()
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();
    assert_eq!(body.len(), BIG);
    assert!(body.iter().all(|&b| b == b'x'));
}

#[tokio::test]
async fn custom_closure_strategy() {
    let client = Client::builder()
        .provider(vec![
            fake_server("first").await,
            fake_server("second").await,
        ])
        .strategy(|s: &cloak_reqwest::strategy::Selection<'_>| s.endpoints.len() - 1)
        .build()
        .await
        .unwrap();
    let body = client
        .get(url("/"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert_eq!(body, "second");
}

#[tokio::test]
async fn shuffled_provider_visits_every_server() {
    use cloak_reqwest::provider::ProviderExt;

    let mut servers = vec![];
    for name in ["s0", "s1", "s2", "s3", "s4", "s5"] {
        servers.push(fake_server(name).await);
    }
    let client = Client::builder()
        .provider(servers.shuffled())
        .strategy(RoundRobin::default())
        .reqwest(|b| b.pool_max_idle_per_host(0))
        .build()
        .await
        .unwrap();

    let order: Vec<_> = client.endpoints().iter().map(|e| e.name.clone()).collect();
    let mut seen = vec![];
    for _ in 0..6 {
        seen.push(
            client
                .get(url("/"))
                .send()
                .await
                .unwrap()
                .text()
                .await
                .unwrap(),
        );
    }
    // Round robin follows the shuffled order and still covers every server.
    assert_eq!(seen, order);
    let mut sorted = seen.clone();
    sorted.sort();
    assert_eq!(sorted, ["s0", "s1", "s2", "s3", "s4", "s5"]);
}

#[tokio::test]
async fn preshared_key_must_match() {
    let psk = Some(rand::random::<[u8; 32]>());

    let client = Client::builder()
        .provider(vec![fake_server_psk("psk", psk).await])
        .build()
        .await
        .unwrap();
    let body = client
        .get(url("/"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert_eq!(body, "psk");

    // The server answers, but its reply can't be verified without the key.
    // That is reported straight away instead of waiting out the timeout.
    let mut endpoint = fake_server_psk("psk", psk).await;
    endpoint.wireguard.preshared_key = None;
    let client = Client::builder()
        .provider(vec![endpoint])
        .handshake_timeout(Duration::from_secs(10))
        .max_attempts(1)
        .build()
        .await
        .unwrap();
    let started = std::time::Instant::now();
    assert!(client.get(url("/")).send().await.is_err());
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "{:?}",
        started.elapsed()
    );
}

mod failures {
    //! Each failure is classified as the VPN's or the destination's.

    use super::*;
    use cloak_reqwest::Connector;
    use std::io::ErrorKind;

    async fn connector(names: &[&'static str], timeout: Duration, attempts: usize) -> Connector {
        let mut endpoints = vec![];
        for name in names {
            endpoints.push(fake_server(name).await);
        }
        Client::builder()
            .provider(endpoints)
            .strategy(Sequential::default())
            .connect_timeout(timeout)
            .max_attempts(attempts)
            .build_connector()
            .await
            .unwrap()
    }

    /// Which fake server a fresh request through `connector` lands on.
    async fn landing(connector: &Connector) -> String {
        landing_at(connector, "example.test").await
    }

    /// Like [`landing`], connecting to `host`.
    async fn landing_at(connector: &Connector, host: &str) -> String {
        let mut stream = connector.connect(host, 80).await.unwrap();
        stream
            .tx
            .send("GET / HTTP/1.1\r\nHost: x\r\n\r\n".into())
            .await
            .unwrap();
        let mut response = Vec::new();
        while let Some(chunk) = stream.rx.recv().await {
            response.extend_from_slice(&chunk);
        }
        let text = String::from_utf8(response).unwrap();
        text.rsplit("\r\n\r\n").next().unwrap().to_string()
    }

    #[tokio::test]
    async fn names_resolve_through_the_tunnel() {
        let c = connector(&["alpha"], Duration::from_secs(5), 3).await;
        assert_eq!(landing(&c).await, "alpha");
    }

    #[tokio::test]
    async fn missing_name_is_the_destinations_fault() {
        let c = connector(&["alpha", "beta"], Duration::from_secs(5), 3).await;
        let e = c.connect("nxdomain.test", 80).await.err().unwrap();
        assert_eq!(e.kind(), ErrorKind::NotFound, "{e}");
        assert!(e.to_string().contains("NXDOMAIN"), "{e}");
        // No endpoint was blamed: sequential is still on the first one.
        assert_eq!(landing(&c).await, "alpha");

        let e = c.connect("noaddr.test", 80).await.err().unwrap();
        assert_eq!(e.kind(), ErrorKind::NotFound, "{e}");
        assert_eq!(landing(&c).await, "alpha");
    }

    /// A name the VPN's resolver answers with a private address (here the
    /// fake server's own, 10.0.0.1) isn't connected to when only public
    /// ones may be: a website's name can't lead into the VPN's network.
    #[tokio::test]
    async fn public_only_refuses_names_that_resolve_privately() {
        let c = connector(&["alpha"], Duration::from_secs(5), 3).await;
        let e = c
            .connect_public_via("example.test", 80, "k")
            .await
            .err()
            .unwrap();
        assert_eq!(e.kind(), ErrorKind::PermissionDenied, "{e}");
        assert!(e.to_string().contains("10.0.0.1"), "{e}");
        // The same name, when private addresses are fine.
        assert_eq!(landing(&c).await, "alpha");
    }

    #[tokio::test]
    async fn resolver_error_gets_a_second_opinion() {
        let c = connector(&["alpha", "beta"], Duration::from_secs(5), 3).await;
        let e = c.connect("servfail.test", 80).await.err().unwrap();
        assert_eq!(e.kind(), ErrorKind::NotFound, "{e}");
        assert!(e.to_string().contains("SERVFAIL"), "{e}");
        assert!(e.to_string().contains("2 VPN endpoints"), "{e}");
    }

    #[tokio::test]
    async fn refused_port_is_the_destinations_fault() {
        let c = connector(&["alpha", "beta"], Duration::from_secs(5), 3).await;
        let e = c.connect(SERVER_IP, 81).await.err().unwrap();
        assert_eq!(e.kind(), ErrorKind::ConnectionRefused, "{e}");
        assert_eq!(landing(&c).await, "alpha");
    }

    #[tokio::test]
    async fn silent_destination_over_a_working_tunnel() {
        let c = connector(&["alpha", "beta"], Duration::from_secs(1), 3).await;
        // Nothing answers at this address, but the resolver still does.
        let e = c.connect("10.0.0.9", 80).await.err().unwrap();
        assert_eq!(e.kind(), ErrorKind::TimedOut, "{e}");
        assert!(e.to_string().contains("tunnel itself is working"), "{e}");
        assert_eq!(landing(&c).await, "alpha");
    }

    #[tokio::test]
    async fn dead_tunnel_is_the_vpns_fault() {
        let c = connector(&["alpha"], Duration::from_secs(1), 1).await;
        // Makes the fake server stop forwarding (and never answer this lookup).
        let e = c.connect("blackhole.test", 80).await.err().unwrap();
        assert_eq!(e.kind(), ErrorKind::NotConnected, "{e}");

        let c = connector(&["beta"], Duration::from_secs(1), 1).await;
        let _ = c.connect("blackhole.test", 80).await;
        // Connecting by address: a timeout, then the probe finds the tunnel dead.
        let e = c.connect(SERVER_IP, 80).await.err().unwrap();
        assert_eq!(e.kind(), ErrorKind::NotConnected, "{e}");
        assert!(e.to_string().contains("isn't passing traffic"), "{e}");
    }

    /// A tunnel that went dead while up isn't waited on for the whole
    /// connect timeout: the early probe gives up on it, and the next
    /// endpoint carries the connection.
    #[tokio::test]
    async fn dead_tunnel_fails_over_early() {
        let timeout = Duration::from_secs(6);
        let c = connector(&["alpha", "beta"], timeout, 2).await;
        // Alpha's tunnel comes up, then stops passing traffic (the lookup
        // that does it is given up on at once, so nothing fails over yet).
        assert_eq!(landing(&c).await, "alpha");
        let _ =
            tokio::time::timeout(Duration::from_millis(300), c.connect("blackhole.test", 80)).await;

        // By address, so no lookup: it's the connection that stalls.
        let started = std::time::Instant::now();
        assert_eq!(landing_at(&c, SERVER_IP).await, "beta");
        // A third of the timeout, then as long for the probe: well before
        // the timeout itself (and the probe after it) would have run out.
        assert!(started.elapsed() < timeout, "{:?}", started.elapsed());
    }
}

#[tokio::test]
async fn country_filter_keeps_only_matching_exits() {
    let mut alpha = fake_server("alpha").await;
    alpha.country = Some("CH".into());
    let mut beta = fake_server("beta").await;
    beta.country = Some("GB".into());
    let gamma = fake_server("gamma").await; // unknown country

    let pick = |countries: &'static [&'static str]| {
        let endpoints = vec![alpha.clone(), beta.clone(), gamma.clone()];
        async move {
            Client::builder()
                .provider(endpoints)
                .countries(countries)
                .build_connector()
                .await
                .map(|c| {
                    c.endpoints()
                        .iter()
                        .map(|e| e.name.clone())
                        .collect::<Vec<_>>()
                })
        }
    };
    assert_eq!(pick(&["ch"]).await.unwrap(), ["alpha"]);
    assert_eq!(pick(&["uk", "CH"]).await.unwrap(), ["alpha", "beta"]);
    assert_eq!(pick(&[]).await.unwrap().len(), 3);
    let e = pick(&["jp"]).await.unwrap_err().to_string();
    assert!(
        e.contains("no endpoint exits in JP; available: CH, GB"),
        "{e}"
    );
}

#[tokio::test]
async fn multihop_enters_through_another_provider() {
    let (mut entry, forwarded) = fake_entry("entry").await;
    entry.provider = "first".into();
    let mut exit = fake_server("exit").await;
    exit.provider = "second".into();

    let client = Client::builder()
        .provider(vec![entry, exit])
        .entry("first", None::<&str>)
        .build()
        .await
        .unwrap();
    let names: Vec<_> = client.endpoints().iter().map(|e| e.name.as_str()).collect();
    assert_eq!(
        names,
        ["exit"],
        "the entry provider's servers are not exits"
    );

    let body = client.get(url("/")).send().await.unwrap().text().await;
    assert_eq!(body.unwrap(), "exit");
    assert!(forwarded.load(std::sync::atomic::Ordering::Relaxed) > 0);

    // Full-size packets fit inside the entry tunnel.
    let body = client.get(url("/big")).send().await.unwrap().bytes().await;
    let body = body.unwrap();
    assert_eq!(body.len(), BIG);
    assert!(body.iter().all(|&b| b == b'x'));
}

/// A UDP address nothing answers on.
async fn dead_udp_address() -> std::net::SocketAddr {
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    drop(socket);
    addr
}

#[tokio::test]
async fn udp_over_tcp_carries_the_tunnel() {
    let mut endpoint = fake_server("over-tcp").await;
    let unwrapped = behind_udp_over_tcp(&mut endpoint).await;
    // Plain UDP to the server would go nowhere.
    endpoint.wireguard.server = dead_udp_address().await;
    let client = Client::builder()
        .provider(vec![endpoint])
        .handshake_timeout(Duration::from_secs(3))
        .build()
        .await
        .unwrap();

    let body = client.get(url("/")).send().await.unwrap().text().await;
    assert_eq!(body.unwrap(), "over-tcp");
    assert!(unwrapped.load(std::sync::atomic::Ordering::Relaxed) > 0);

    let body = client.get(url("/big")).send().await.unwrap().bytes().await;
    let body = body.unwrap();
    assert_eq!(body.len(), BIG);
    assert!(body.iter().all(|&b| b == b'x'));
}

#[tokio::test]
async fn multihop_entry_over_tcp() {
    let (mut entry, forwarded) = fake_entry("entry").await;
    entry.provider = "first".into();
    let unwrapped = behind_udp_over_tcp(&mut entry).await;
    entry.wireguard.server = dead_udp_address().await;
    let mut exit = fake_server("exit").await;
    exit.provider = "second".into();

    let client = Client::builder()
        .provider(vec![entry, exit])
        .entry("first", None::<&str>)
        .handshake_timeout(Duration::from_secs(3))
        .build()
        .await
        .unwrap();
    let body = client.get(url("/")).send().await.unwrap().text().await;
    assert_eq!(body.unwrap(), "exit");
    assert!(unwrapped.load(std::sync::atomic::Ordering::Relaxed) > 0);
    assert!(forwarded.load(std::sync::atomic::Ordering::Relaxed) > 0);
}

#[tokio::test]
async fn multihop_entry_must_be_configured() {
    let mut entry = fake_server("entry").await;
    entry.provider = "first".into();
    entry.country = Some("CH".into());
    let exit = fake_server("exit").await;
    let build = |provider: &'static str, country: &'static str| {
        let endpoints = vec![entry.clone(), exit.clone()];
        async move {
            Client::builder()
                .provider(endpoints)
                .entry(provider, [country])
                .build_connector()
                .await
                .err()
                .map(|e| e.to_string())
        }
    };
    let e = build("other", "").await.unwrap();
    assert!(e.contains("entry provider other is not configured"), "{e}");
    let e = build("first", "se").await.unwrap();
    assert!(
        e.contains("no first entry server in SE; available: CH"),
        "{e}"
    );
    assert_eq!(build("first", "ch").await, None);
}

/// Tor over a VPN: Arti's own connections to Tor relays go through the VPN
/// pool (here a fake WireGuard server on localhost, so nothing reaches the
/// real Tor network), by IP address; the destination's name never does:
/// only the Tor exit would look it up.
#[cfg(feature = "tor")]
#[tokio::test]
async fn tor_over_vpn_reaches_relays_through_the_tunnels() {
    use std::sync::{Arc, Mutex};
    use std::time::Instant;

    use cloak_reqwest::strategy::Selection;
    use cloak_reqwest::tor::Tor;

    let dir = std::env::temp_dir().join(format!("cloak-tor-e2e-{:x}", rand::random::<u64>()));
    let hosts = Arc::new(Mutex::new(Vec::<String>::new()));
    let seen = hosts.clone();
    let connector = Client::builder()
        .provider(vec![fake_server("alpha").await])
        .strategy(move |s: &Selection<'_>| {
            seen.lock().unwrap().push(s.host.to_string());
            0
        })
        .connect_timeout(Duration::from_secs(1))
        .tor(Tor::new().dir(&dir).over_vpn())
        .build_connector()
        .await
        .unwrap();
    assert!(connector.is_tor());
    assert_eq!(connector.endpoints().len(), 1);

    let connecting = tokio::spawn({
        let connector = connector.clone();
        async move { connector.connect("destination.example", 443).await }
    });
    let deadline = Instant::now() + Duration::from_secs(30);
    while hosts.lock().unwrap().is_empty() && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    connecting.abort();

    let hosts = hosts.lock().unwrap().clone();
    assert!(!hosts.is_empty(), "Arti didn't connect through the VPN");
    for host in &hosts {
        assert!(
            host.parse::<std::net::IpAddr>().is_ok(),
            "{host}: only Tor relays, by address, go through the VPN"
        );
    }
    drop(connector);
    let _ = std::fs::remove_dir_all(&dir);
}
