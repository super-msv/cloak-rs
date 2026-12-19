//! Sources of VPN endpoints.
//!
//! See `docs/providers.md` for which commercial VPNs are supported and how to
//! get the credentials each one needs.

use std::collections::HashMap;
use std::future::Future;
use std::net::IpAddr;
use std::pin::Pin;

use crate::{Endpoint, Error, Result};

mod airvpn;
mod azirevpn;
mod fetch;
mod ivpn;
mod mullvad;
mod nordvpn;
mod ovpn;
mod pia;
mod proton;
mod shuffle;
mod surfshark;
mod wg_quick;
mod windscribe;

pub use airvpn::AirVpn;
pub use azirevpn::AzireVpn;
pub use fetch::{FRESH, Fetch, STALE, cache_dir};
pub(crate) use fetch::{Stale, refresh_through};
pub use ivpn::Ivpn;
pub use mullvad::Mullvad;
pub use nordvpn::NordVpn;
pub use ovpn::Ovpn;
pub use pia::Pia;
pub use proton::Proton;
pub use shuffle::{ProviderExt, Shuffled};
pub use surfshark::Surfshark;
pub use wg_quick::WgQuick;
pub use windscribe::Windscribe;

/// A boxed, sendable future, as [`Provider::endpoints`] returns.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// A VPN provider: turns credentials into the list of servers that can be used.
///
/// `fetch` reaches the provider's API (directly, or through a tunnel) and
/// caches public server lists ([`Fetch::json`]).
pub trait Provider: Send + Sync + 'static {
    /// Fetches the servers (if needed) and returns one endpoint per server.
    /// `fetch` reaches the provider's API: directly, or through a tunnel
    /// (with multihop, the entry's).
    fn endpoints<'a>(&'a self, fetch: &'a Fetch) -> BoxFuture<'a, Result<Vec<Endpoint>>>;

    /// The name its endpoints carry ([`Endpoint::provider`]), if it's
    /// known before they're fetched. With multihop, a provider that isn't
    /// the entry and says so here reaches its API through the entry
    /// tunnel; others (offline ones, like config files) are asked first.
    fn name(&self) -> Option<&str> {
        None
    }
}

/// Endpoints listed up front are a provider too.
impl Provider for Vec<Endpoint> {
    fn endpoints<'a>(&'a self, _: &'a Fetch) -> BoxFuture<'a, Result<Vec<Endpoint>>> {
        Box::pin(async move { Ok(self.clone()) })
    }
}

/// Keeps servers whose country is one of `countries` (case-insensitive), or
/// all of them if `countries` is empty.
pub(crate) fn country_matches(countries: &[String], country: Option<&str>) -> bool {
    countries.is_empty()
        || country.is_some_and(|c| countries.iter().any(|want| want.eq_ignore_ascii_case(c)))
}

/// Parses a config's `Address` value: one or more comma-separated IPs, each
/// with an optional `/prefix` (e.g. `10.64.1.2/32, fc00::1:2/128`).
pub(crate) fn parse_addresses(provider: &str, text: &str) -> Result<Vec<IpAddr>> {
    let addresses = text
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|a| {
            let ip = a.split('/').next().unwrap_or(a);
            ip.parse()
                .map_err(|_| Error::Config(format!("invalid {provider} address `{a}`")))
        })
        .collect::<Result<Vec<IpAddr>>>()?;
    if addresses.is_empty() {
        return Err(Error::Config(format!("{provider} address is empty")));
    }
    Ok(addresses)
}

/// ISO 3166 codes as providers spell them: uppercase, and `UK` is `GB`.
pub(crate) fn iso_country(code: &str) -> String {
    match code.to_ascii_uppercase().as_str() {
        "UK" => "GB".into(),
        code => code.into(),
    }
}

/// How servers' names are looked up before a tunnel exists.
#[derive(Clone)]
pub(crate) enum Lookup {
    /// Around a kill switch.
    Bootstrap(crate::Bootstrap),
    /// From this machine: over DNS over HTTPS, or the system's resolver.
    Names(crate::doh::Names),
}

/// Resolves server hostnames concurrently; see [`Fetch::resolve_hosts`].
pub(crate) async fn resolve_hosts_with(
    hosts: impl IntoIterator<Item = String>,
    lookup: Lookup,
) -> HashMap<String, IpAddr> {
    let mut tasks = tokio::task::JoinSet::new();
    for host in hosts {
        let lookup = lookup.clone();
        tasks.spawn(async move {
            let found: std::io::Result<Vec<IpAddr>> = match &lookup {
                Lookup::Bootstrap(b) => b
                    .resolve(&host)
                    .await
                    .map(|v| v.into_iter().map(IpAddr::V4).collect()),
                Lookup::Names(names) => names.lookup(&host).await,
            };
            let addrs = found.unwrap_or_else(|e| {
                tracing::warn!("cannot resolve VPN server {host}: {e}");
                Vec::new()
            });
            let ip = addrs
                .iter()
                .find(|ip| ip.is_ipv4())
                .or(addrs.first())
                .copied();
            (host, ip)
        });
    }
    let mut resolved = HashMap::new();
    while let Some(joined) = tasks.join_next().await {
        if let Ok((host, Some(ip))) = joined {
            resolved.insert(host, ip);
        }
    }
    resolved
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses() {
        let got = parse_addresses("x", "10.64.1.2/32, fc00:bbbb::1/128").unwrap();
        assert_eq!(got.len(), 2);
        assert!(parse_addresses("x", "").is_err());
        assert!(parse_addresses("x", "nope").is_err());
        assert_eq!(iso_country("uk"), "GB");
        assert_eq!(iso_country("ch"), "CH");
    }
}
