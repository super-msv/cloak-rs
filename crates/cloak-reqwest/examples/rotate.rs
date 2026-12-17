//! Prints the exit IP of several requests, each on a fresh VPN connection.
//!
//! IVPN_PRIVATE_KEY=... IVPN_PRESHARED_KEY=... IVPN_ADDRESS=172.x.y.z \
//! PROTON_CONFIG_DIR=~/proton-wg \
//!     cargo run --example rotate
//!
//! Set either or both providers. IVPN_MULTIHOP=1 routes IVPN traffic through
//! two servers (IVPN_ENTRY_COUNTRY picks where it enters). RUST_LOG=cloak_reqwest=debug shows which tunnel is used.

use cloak_reqwest::Client;
use cloak_reqwest::provider::{Ivpn, Proton, ProviderExt};
use cloak_reqwest::strategy::RoundRobin;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(std::env::var("RUST_LOG").unwrap_or_else(|_| "cloak_reqwest=info".into()))
        .init();

    let mut builder = Client::builder()
        .strategy(RoundRobin::default())
        .reqwest(|b| b.pool_max_idle_per_host(0));

    if let (Ok(key), Ok(addr)) = (
        std::env::var("IVPN_PRIVATE_KEY"),
        std::env::var("IVPN_ADDRESS"),
    ) {
        let mut ivpn = Ivpn::new(&key, &addr)?;
        if let Ok(psk) = std::env::var("IVPN_PRESHARED_KEY") {
            ivpn = ivpn.preshared_key(&psk)?;
        }
        if let Ok(country) = std::env::var("IVPN_COUNTRY") {
            ivpn = ivpn.country(&country);
        }
        if std::env::var("IVPN_MULTIHOP").is_ok_and(|v| !matches!(v.as_str(), "" | "0" | "false")) {
            ivpn = ivpn.multihop();
            if let Ok(country) = std::env::var("IVPN_ENTRY_COUNTRY") {
                ivpn = ivpn.entry_country(&country);
            }
        }
        builder = builder.provider(ivpn.shuffled());
    }
    if let Ok(dir) = std::env::var("PROTON_CONFIG_DIR") {
        builder = builder.provider(Proton::new().config_dir(dir)?.shuffled());
    }

    let client = builder.build().await?;
    println!("{} endpoints", client.endpoints().len());

    for _ in 0..4 {
        let ip = client
            .get("https://api.ipify.org")
            .send()
            .await?
            .text()
            .await?;
        println!("exit IP: {ip}");
    }
    Ok(())
}
