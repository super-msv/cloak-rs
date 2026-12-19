//! Fetches a URL through the VPN, with the same options and saved settings
//! as the `cloak` tools (`cloak setup` writes them).
//!
//!     cargo run --example settings --features cli -- https://api.ipify.org
//!     cargo run --example settings --features cli -- --country ch --help

use clap::Parser;
use cloak_reqwest::cli::VpnArgs;

#[derive(Parser)]
struct Args {
    #[command(flatten)]
    vpn: VpnArgs,
    /// The URL to fetch.
    url: String,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // The settings files first, so they count as environment variables.
    for warning in cloak_reqwest::envfile::load_default() {
        eprintln!("{warning}");
    }
    let args = Args::parse();
    let client = args.vpn.builder()?.build().await?;
    let response = client.get(&args.url).send().await?;
    eprintln!(
        "{} endpoints, status {}",
        client.endpoints().len(),
        response.status()
    );
    println!("{}", response.text().await?);
    Ok(())
}
