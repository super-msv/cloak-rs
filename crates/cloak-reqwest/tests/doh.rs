//! The lookups made before a tunnel exists go over DNS over HTTPS, to a
//! fake resolver on loopback; the system's resolver is never asked unless
//! `--bootstrap-dns system` says so.

mod common;

use std::net::{IpAddr, Ipv4Addr};

use cloak_reqwest::Client;
use cloak_reqwest::doh::{self, BootstrapDns};
use cloak_reqwest::provider::{Fetch, WgQuick};
use common::fake::{SERVER_IP, fake_server};
use common::fake_doh::FakeDoh;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn unique(prefix: &str) -> String {
    format!("{prefix}-{:x}.test", rand::random::<u64>())
}

/// A WireGuard config for `endpoint` whose Endpoint is `name:port`.
fn config(endpoint: &cloak_reqwest::Endpoint, name: &str) -> String {
    let wg = &endpoint.wireguard;
    format!(
        "[Interface]\nPrivateKey = {}\nAddress = 10.0.0.2/32\nDNS = {SERVER_IP}\n\n\
         [Peer]\nPublicKey = {}\nAllowedIPs = 0.0.0.0/0\nEndpoint = {name}:{}\n",
        wg.private_key.to_base64(),
        wg.peer_public_key.to_base64(),
        wg.server.port()
    )
}

/// A provider's API by name, straight from this machine: looked up over
/// HTTPS (with the resolver's name in the TLS handshake, the query
/// padded), never in the clear. `.test` names can't be resolved by the
/// system at all, so the request working shows where the answer came from.
#[tokio::test]
async fn provider_api_names_go_over_https() {
    let api = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = api.local_addr().unwrap().port();
    tokio::spawn(async move {
        let (mut s, _) = api.accept().await.unwrap();
        let mut buf = [0u8; 1024];
        let _ = s.read(&mut buf).await;
        s.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\n[]")
            .await
            .unwrap();
    });
    let name = unique("api.provider");
    let fake = FakeDoh::start(&[(&name, Ipv4Addr::LOCALHOST.into())]).await;
    let fetch = Fetch::direct_with(None, &BootstrapDns::Encrypted(vec![fake.resolver()])).unwrap();
    let list: serde_json::Value = fetch
        .json("test-list", &format!("http://{name}:{port}/servers"))
        .await
        .unwrap();
    assert!(list.as_array().unwrap().is_empty());
    let seen = fake.seen.lock().unwrap();
    assert!(seen.queries.contains(&("doh.test".into(), name.clone(), 1)));
    assert!(seen.lengths.iter().all(|l| l % 128 == 0));
    assert!(!doh::looked_up_in_the_clear(&name));
}

/// A WireGuard config naming its server: the name is looked up over HTTPS
/// when the pool is built, and the tunnel works.
#[tokio::test]
async fn server_names_go_over_https() {
    let endpoint = fake_server("named").await;
    let name = unique("wg.server");
    let fake = FakeDoh::start(&[(&name, Ipv4Addr::LOCALHOST.into())]).await;
    let configs = WgQuick::new()
        .config("test", "named", &config(&endpoint, &name))
        .unwrap();
    let client = Client::builder()
        .server_cache(None)
        .provider(configs)
        .bootstrap_dns(BootstrapDns::Encrypted(vec![fake.resolver()]))
        .build()
        .await
        .unwrap();
    assert_eq!(
        client.endpoints()[0].wireguard.server.ip(),
        IpAddr::V4(Ipv4Addr::LOCALHOST)
    );
    let body = client
        .get(format!("http://{SERVER_IP}/"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert_eq!(body, "named");
    assert!(
        fake.seen
            .lock()
            .unwrap()
            .queries
            .iter()
            .any(|q| q.1 == name)
    );
    assert!(!doh::looked_up_in_the_clear(&name));
}

/// A name the resolver can't find is an error that says what to do, and
/// the system's resolver isn't tried instead.
#[tokio::test]
async fn unknown_server_names_fail_without_falling_back() {
    let endpoint = fake_server("unknown").await;
    let fake = FakeDoh::start(&[]).await;
    let name = unique("missing");
    let configs = WgQuick::new()
        .config("test", "unknown", &config(&endpoint, &name))
        .unwrap();
    let e = Client::builder()
        .server_cache(None)
        .provider(configs)
        .bootstrap_dns(BootstrapDns::Encrypted(vec![fake.resolver()]))
        .build()
        .await
        .err()
        .unwrap()
        .to_string();
    assert!(
        e.contains("IP address") && e.contains("--bootstrap-dns"),
        "{e}"
    );
    assert!(
        fake.seen
            .lock()
            .unwrap()
            .queries
            .iter()
            .any(|q| q.1 == name)
    );
    assert!(!doh::looked_up_in_the_clear(&name));
}

/// `--bootstrap-dns system`: the system's resolver, counted; `localhost`
/// is this machine (RFC 6761), never looked up, so never counted.
#[tokio::test]
async fn system_lookups_only_when_asked() {
    let endpoint = fake_server("system").await;
    let configs = WgQuick::new()
        .config("test", "system", &config(&endpoint, "localhost"))
        .unwrap();
    let before = doh::plain_lookups();
    let client = Client::builder()
        .server_cache(None)
        .provider(configs)
        .bootstrap_dns(BootstrapDns::System)
        .build()
        .await
        .unwrap();
    assert!(client.endpoints()[0].wireguard.server.ip().is_loopback());
    assert_eq!(doh::plain_lookups(), before);
    assert!(!doh::looked_up_in_the_clear("localhost"));
}
