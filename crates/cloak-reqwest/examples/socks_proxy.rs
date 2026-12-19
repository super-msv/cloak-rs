//! A SOCKS5 proxy on 127.0.0.1:1080 that sends each connection through the
//! VPN, for programs that take a proxy.
//!
//!     PROTON_PRIVATE_KEY=... cargo run --example socks_proxy
//!     curl --proxy socks5h://127.0.0.1:1080 https://api.ipify.org
//!
//! Any local program can use it while it runs: there is no password.

use cloak_reqwest::Client;
use cloak_reqwest::provider::Proton;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let key = std::env::var("PROTON_PRIVATE_KEY")?;
    let connector = Client::builder()
        .provider(Proton::new().key(&key, "10.2.0.2")?)
        .build_connector()
        .await?;
    let server = connector
        .serve_socks("127.0.0.1:1080".parse()?, None)
        .await?;
    println!(
        "SOCKS5 on {}, through {} endpoints; Ctrl-C to stop",
        server.addr(),
        connector.endpoints().len()
    );
    tokio::signal::ctrl_c().await?;
    Ok(())
}
