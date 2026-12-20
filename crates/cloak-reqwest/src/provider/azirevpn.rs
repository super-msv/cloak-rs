use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};

use serde::Deserialize;

use super::{BoxFuture, Fetch, Provider, country_matches, iso_country, parse_addresses};
use crate::{Endpoint, Key, Result, WireGuard};

/// AzireVPN's public list of locations (<https://www.azirevpn.com/docs/api/locations>;
/// authentication is optional and only adds custom locations).
const SERVERS_URL: &str = "https://api.azirevpn.com/v3/locations";

/// The in-tunnel resolver AzireVPN returns for a device (`dns` in the example
/// at <https://www.azirevpn.com/docs/api/ips>).
const DNS: &str = "10.0.0.1";

/// AzireVPN over WireGuard.
///
/// A WireGuard "IP" (device) in AzireVPN has one address and up to three keys,
/// and works at every location. Create one by downloading a WireGuard config
/// from your account (<https://www.azirevpn.com/cfg/wireguard>) and copy its
/// `PrivateKey` and `Address`; or create it with the API (`POST
/// https://api.azirevpn.com/v3/ips` with your token and public key) and use
/// the returned `ipv4_address`.
///
/// Each location is a hostname pool (e.g. `se-sto.azirevpn.net`), resolved when
/// the provider loads; WireGuard listens on port 51820, as in vopono's
/// AzireVPN support.
///
/// # Examples
///
/// ```
/// # fn run() -> cloak_reqwest::Result<()> {
/// use cloak_reqwest::provider::AzireVpn;
///
/// let key = "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=";
/// let azire = AzireVpn::new(key, "10.0.12.34")?.country("SE");
/// # Ok(()) }
/// ```
#[derive(Clone, Debug)]
pub struct AzireVpn {
    private_key: Key,
    addresses: Vec<IpAddr>,
    countries: Vec<String>,
}

impl AzireVpn {
    /// `private_key` is base64; `address` is the config's `Address`.
    pub fn new(private_key: &str, address: &str) -> Result<Self> {
        Ok(AzireVpn {
            private_key: private_key.parse()?,
            addresses: parse_addresses("AzireVPN", address)?,
            countries: Vec::new(),
        })
    }

    /// Only use locations in these countries (ISO codes, e.g. `"SE"`).
    pub fn country(mut self, code: &str) -> Self {
        self.countries.push(code.to_string());
        self
    }

    fn select(&self, list: LocationList) -> Vec<Location> {
        list.locations
            .into_iter()
            .filter(|l| !l.pool.is_empty())
            .filter(|l| country_matches(&self.countries, Some(&iso_country(&l.iso))))
            .collect()
    }

    pub(crate) fn endpoints_from(
        &self,
        list: Vec<Location>,
        ips: &HashMap<String, IpAddr>,
    ) -> Vec<Endpoint> {
        let mut endpoints = Vec::new();
        for location in list {
            let (Some(ip), Ok(peer_public_key)) =
                (ips.get(&location.pool), location.pubkey.parse::<Key>())
            else {
                continue;
            };
            endpoints.push(Endpoint {
                provider: "azirevpn".into(),
                name: location.name,
                country: Some(iso_country(&location.iso)),
                city: Some(location.city),
                wireguard: WireGuard {
                    private_key: self.private_key.clone(),
                    peer_public_key,
                    preshared_key: None,
                    server: SocketAddr::new(*ip, 51820),
                    addresses: self.addresses.clone(),
                    dns: vec![DNS.parse().unwrap()],
                    mtu: 1420,
                    keepalive: Some(25),
                    obfuscation: Default::default(),
                    quantum: Default::default(),
                },
            });
        }
        endpoints
    }
}

impl Provider for AzireVpn {
    fn name(&self) -> Option<&str> {
        Some("azirevpn")
    }

    fn endpoints<'a>(&'a self, fetch: &'a Fetch) -> BoxFuture<'a, Result<Vec<Endpoint>>> {
        Box::pin(async move {
            let list = self.select(fetch.json("azirevpn", SERVERS_URL).await?);
            let ips = fetch
                .resolve_hosts(list.iter().map(|l| l.pool.clone()))
                .await;
            Ok(self.endpoints_from(list, &ips))
        })
    }
}

#[derive(Deserialize)]
pub(crate) struct LocationList {
    locations: Vec<Location>,
}

#[derive(Deserialize)]
pub(crate) struct Location {
    name: String,
    #[serde(default)]
    city: String,
    #[serde(default)]
    iso: String,
    #[serde(default)]
    pool: String,
    #[serde(default)]
    pubkey: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str = "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=";
    const JSON: &str = r#"{"status":"success","locations":[
      {"name":"se-sto","city":"Stockholm","country":"Sweden","iso":"se","pool":"se-sto.azirevpn.net","pubkey":"HjziGvLqDPeFpsmU6aOT6DIEUleQ2bkppPmWeAy8fT0="},
      {"name":"ca-tor","city":"Toronto","country":"Canada","iso":"ca","pool":"ca-tor.azirevpn.net","pubkey":"p2NGYP6\/RzLq8zfWjRaRFIIFywLGcK8lRWkdrXRE+Ho="}
    ]}"#;

    fn azire() -> AzireVpn {
        AzireVpn::new(KEY, "10.0.1.136/32").unwrap()
    }

    #[test]
    fn locations_on_resolved_pools() {
        let list = azire().select(serde_json::from_str(JSON).unwrap());
        assert_eq!(list.len(), 2);
        let ips = HashMap::from([(
            "se-sto.azirevpn.net".to_string(),
            "192.0.2.1".parse().unwrap(),
        )]);
        let endpoints = azire().endpoints_from(list, &ips);
        assert_eq!(endpoints.len(), 1);
        let e = &endpoints[0];
        assert_eq!(e.country.as_deref(), Some("SE"));
        assert_eq!(e.wireguard.server, "192.0.2.1:51820".parse().unwrap());
        assert_eq!(e.wireguard.dns, ["10.0.0.1".parse::<IpAddr>().unwrap()]);
    }

    #[test]
    fn country_filter() {
        let list = azire()
            .country("CA")
            .select(serde_json::from_str(JSON).unwrap());
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].name, "ca-tor");
    }

    #[tokio::test]
    #[ignore = "network"]
    async fn fetches_live_server_list() {
        let endpoints = azire()
            .endpoints(&Fetch::direct(None).unwrap())
            .await
            .unwrap();
        assert!(endpoints.len() > 30, "{}", endpoints.len());
    }
}
