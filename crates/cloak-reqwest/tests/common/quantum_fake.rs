//! A fake Mullvad-like server: the fake WireGuard server with the fake
//! tunnel config service inside its tunnel, wired so each peer the service
//! registers becomes a peer of the server.
#![allow(dead_code)]

use std::sync::{Arc, Mutex};

use cloak_reqwest::Endpoint;

use super::config_service::{self, Behaviour, Registration};
use super::fake::{self, Quantum, Service};

/// The port the fake service listens on inside the tunnel (Mullvad's).
pub const PORT: u16 = 1337;

/// A fake server offering the exchange, answering as `behaviour` says:
/// the endpoint, what the server saw, and the peers the service
/// registered.
pub async fn server(
    name: &'static str,
    behaviour: Behaviour,
) -> (Endpoint, Arc<Quantum>, Arc<Mutex<Vec<Registration>>>) {
    let quantum = Arc::new(Quantum::default());
    let (rekey_tx, rekey_rx) = std::sync::mpsc::channel();
    *quantum.rekeys.lock().unwrap() = Some(rekey_rx);
    let registered: Arc<Mutex<Vec<Registration>>> = Arc::default();
    let record = registered.clone();
    // The server takes the peer before the answer goes out.
    let on_register: config_service::OnRegister = Arc::new(move |r: Registration| {
        let _ = rekey_tx.send((r.ephemeral, r.psk));
        record.lock().unwrap().push(r);
    });
    let service: Service = Arc::new(move |io| {
        tokio::spawn(config_service::serve(io, behaviour, on_register.clone()));
    });
    let endpoint = fake::fake_server_quantum(name, PORT, service, quantum.clone()).await;
    (endpoint, quantum, registered)
}
