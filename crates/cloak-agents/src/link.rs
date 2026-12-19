//! The link to cloak-send's relay from your settings, as `cloak send`
//! makes it (feature `link`): through your VPN, over Tor when none is set
//! up, directly only if you asked (`CLOAK_SEND_DIRECT=1`).
//!
//! ```no_run
//! # async fn run() -> Result<(), String> {
//! // The way `cloak send` reaches the relay.
//! let link = cloak_agents::link::build().await?;
//!
//! // Or through a connector the host already has, so messages leave the
//! // way the rest of its traffic does.
//! let connector: cloak_reqwest::Connector = todo!("your VPN pool, or Tor");
//! let link = cloak_agents::link::over(Some(connector))?;
//! # let _ = link; Ok(()) }
//! ```

use clap::Parser;
use cloak_reqwest::cli::{TorArgs, VpnArgs};
use cloak_send::net::Plan;
use cloak_send::{RelayUrl, Route};
use tokio::sync::OnceCell;

use crate::tool::{BoxFuture, LinkSource};

pub use cloak_send::Link;

/// The VPN options, read from the environment and the settings files.
#[derive(Parser)]
#[command(name = "cloak", no_binary_name = true)]
struct Options {
    #[command(flatten)]
    vpn: VpnArgs,
    #[command(flatten)]
    tor: TorArgs,
}

/// The relay link from your settings, made on first use and kept.
#[derive(Default)]
pub struct DefaultLink {
    cell: OnceCell<Link>,
}

impl DefaultLink {
    /// A link made when first needed.
    pub fn new() -> DefaultLink {
        DefaultLink::default()
    }
}

impl LinkSource for DefaultLink {
    fn link(&self) -> BoxFuture<'_, Result<Link, String>> {
        Box::pin(async move { self.cell.get_or_try_init(build).await.cloned() })
    }
}

fn env_flag(name: &str) -> bool {
    std::env::var(name).is_ok_and(|v| {
        !matches!(
            v.trim().to_ascii_lowercase().as_str(),
            "" | "0" | "false" | "no" | "off"
        )
    })
}

/// The relay: `CLOAK_RELAY`, else cloak's.
fn relay() -> Result<RelayUrl, String> {
    let relay = std::env::var("CLOAK_RELAY")
        .ok()
        .filter(|r| !r.is_empty())
        .unwrap_or_else(|| cloak_send::net::DEFAULT_RELAY.to_string());
    RelayUrl::parse(&relay)
}

/// The relay (`CLOAK_RELAY`, else cloak's) through a connector the host
/// already has (its VPN pool, or Tor), so messages leave the way the rest
/// of its traffic does; `None`: directly, for a host that was asked to
/// connect directly.
pub fn over(connector: Option<cloak_reqwest::Connector>) -> Result<Link, String> {
    let route = match connector {
        Some(c) => Route::Vpn(std::sync::Arc::new(c)),
        None => Route::Direct,
    };
    Ok(Link::new(relay()?, route))
}

/// The relay (`CLOAK_RELAY`, else cloak's), reached the way `cloak send`
/// would.
pub async fn build() -> Result<Link, String> {
    let relay = relay()?;
    let options = Options::try_parse_from(Vec::<String>::new()).map_err(|e| e.to_string())?;
    let direct = env_flag("CLOAK_SEND_DIRECT");
    let builder = options.tor.builder(&options.vpn);
    let route = match cloak_send::net::plan(direct, builder, cloak_reqwest::envfile::locked())? {
        Plan::Direct => Route::Direct,
        Plan::Configured(b) => Route::Vpn(std::sync::Arc::new(
            b.build_connector().await.map_err(|e| e.to_string())?,
        )),
        Plan::Tor => Route::tor().await?,
    };
    Ok(Link::new(relay, route))
}
