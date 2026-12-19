//! Post-quantum tunnels against a fake Mullvad-like server: the fake
//! WireGuard server with a fake tunnel config service inside its tunnel.

mod common;

use std::sync::atomic::Ordering;
use std::time::Duration;

use cloak_reqwest::Client;
use common::config_service::Behaviour;
use common::fake::{SERVER_IP, fake_server};
use common::quantum_fake;

fn url(path: &str) -> String {
    format!("http://{SERVER_IP}{path}")
}

/// With --quantum-resistant: the tunnel registers an ephemeral key, takes
/// the PSK the service derived, and every web packet arrives under it,
/// none under the account's own key. Without it, nothing of that happens.
#[tokio::test]
async fn traffic_goes_under_the_negotiated_psk() {
    let (endpoint, seen, registered) = quantum_fake::server("pq", Behaviour::Normal).await;
    let parent = endpoint.wireguard.private_key.clone();
    let client = Client::builder()
        .server_cache(None)
        .provider(vec![endpoint])
        .quantum_resistant(true)
        .build()
        .await
        .unwrap();
    assert!(client.connector().is_quantum_resistant());
    if let Err(e) = client.connector().connect(SERVER_IP, 80).await {
        panic!("{e}");
    }
    let body = client
        .get(url("/"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert_eq!(body, "pq");

    let registered = registered.lock().unwrap().clone();
    assert_eq!(registered.len(), 1, "one exchange per tunnel");
    let r = &registered[0];
    assert_ne!(r.ephemeral, r.parent);
    assert_ne!(cloak_reqwest::Key::from_bytes(r.ephemeral), parent);
    let sessions = seen.sessions.lock().unwrap().clone();
    assert_eq!(sessions.first(), Some(&None), "first under the parent key");
    assert_eq!(sessions.last(), Some(&Some(r.psk)), "then under the PSK");
    // A handshake with the parent key would unload the ephemeral peer.
    assert!(
        sessions[1..].iter().all(|s| *s == Some(r.psk)),
        "a handshake with the parent key after the switch: {sessions:?}"
    );
    assert!(seen.web_psk.load(Ordering::Relaxed) > 0);
    assert_eq!(seen.web_parent.load(Ordering::Relaxed), 0);
}

#[tokio::test]
async fn off_by_default() {
    let (endpoint, seen, registered) = quantum_fake::server("classic", Behaviour::Normal).await;
    let client = Client::builder()
        .server_cache(None)
        .provider(vec![endpoint])
        .build()
        .await
        .unwrap();
    assert!(!client.connector().is_quantum_resistant());
    let body = client
        .get(url("/"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert_eq!(body, "classic");
    assert!(registered.lock().unwrap().is_empty());
    assert_eq!(seen.web_psk.load(Ordering::Relaxed), 0);
}

/// A service that refuses: the request fails (saying why) and nothing goes
/// to the web server under the account's key alone.
#[tokio::test]
async fn a_failed_exchange_never_falls_back() {
    for behaviour in [Behaviour::Refuse, Behaviour::Garbage, Behaviour::HangUp] {
        let (endpoint, seen, _) = quantum_fake::server("refuses", behaviour).await;
        let connector = Client::builder()
            .server_cache(None)
            .provider(vec![endpoint])
            .quantum_resistant(true)
            .max_attempts(1)
            .handshake_timeout(Duration::from_secs(2))
            .build_connector()
            .await
            .unwrap();
        let text = match connector.connect(SERVER_IP, 80).await {
            Ok(_) => panic!("{behaviour:?}: connected"),
            Err(e) => e.to_string(),
        };
        assert!(text.contains("post-quantum"), "{behaviour:?}: {text}");
        assert_eq!(seen.web_parent.load(Ordering::Relaxed), 0, "{behaviour:?}");
        assert_eq!(seen.web_psk.load(Ordering::Relaxed), 0, "{behaviour:?}");
    }
}

/// Servers without the exchange are left out; with none left, building
/// fails and says what to do.
#[tokio::test]
async fn servers_without_it_are_left_out() {
    let (pq, _, _) = quantum_fake::server("pq", Behaviour::Normal).await;
    let plain = fake_server("plain").await;
    let client = Client::builder()
        .server_cache(None)
        .provider(vec![plain.clone(), pq])
        .quantum_resistant(true)
        .build()
        .await
        .unwrap();
    let names: Vec<&str> = client.endpoints().iter().map(|e| e.name.as_str()).collect();
    assert_eq!(names, ["pq"]);

    let e = Client::builder()
        .server_cache(None)
        .provider(vec![plain])
        .quantum_resistant(true)
        .build()
        .await
        .err()
        .unwrap()
        .to_string();
    assert!(
        e.contains("Mullvad") && e.contains("--quantum-resistant"),
        "{e}"
    );
}
