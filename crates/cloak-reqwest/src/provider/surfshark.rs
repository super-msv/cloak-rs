use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};

use serde::Deserialize;

use super::{BoxFuture, Fetch, Provider, country_matches, iso_country, parse_addresses};
use crate::{Endpoint, Key, Result, WireGuard};

/// Surfshark's public list of regular servers (the "generic" cluster type; the
/// same API serves `static`, `obfuscated` and `double`, and the last is empty).
const SERVERS_URL: &str = "https://api.surfshark.com/v4/server/clusters/generic";

/// Surfshark's resolvers, from its WireGuard setup guides (e.g. "How to set up
/// WireGuard on OpenWRT router").
const DNS: &str = "162.252.172.57";

/// Surfshark over WireGuard.
///
/// In the Surfshark web app go to VPN → Manual setup → (device) → WireGuard,
/// choose "I don't have a key pair" and generate one; copy the **private
/// key**. Then download any location's config and copy its `Address` (usually
/// `10.14.0.2/16`, the default here). One key and address work on every server.
///
/// The server list is fetched from Surfshark's public API, which names servers
/// by hostname; they are resolved when the provider loads.
///
/// # Examples
///
/// ```
/// # fn run() -> cloak_reqwest::Result<()> {
/// use cloak_reqwest::provider::Surfshark;
///
/// let surfshark = Surfshark::new("yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=")?.country("CH");
/// # Ok(()) }
/// ```
#[derive(Clone, Debug)]
pub struct Surfshark {
    private_key: Key,
    addresses: Vec<IpAddr>,
    countries: Vec<String>,
}

impl Surfshark {
    /// `private_key` is base64.
    pub fn new(private_key: &str) -> Result<Self> {
        Ok(Surfshark {
            private_key: private_key.parse()?,
            addresses: vec!["10.14.0.2".parse().unwrap()],
            countries: Vec::new(),
        })
    }

    /// Our address inside the tunnel: the `Address` of a downloaded config
    /// (default `10.14.0.2`).
    pub fn address(mut self, address: &str) -> Result<Self> {
        self.addresses = parse_addresses("Surfshark", address)?;
        Ok(self)
    }

    /// Only use servers in these countries (ISO codes, e.g. `"NL"`).
    pub fn country(mut self, code: &str) -> Self {
        self.countries.push(code.to_string());
        self
    }

    /// The servers to use, before their hostnames are resolved.
    fn select(&self, list: Vec<Server>) -> Vec<Server> {
        list.into_iter()
            .filter(|s| !s.pub_key.is_empty() && !s.connection_name.is_empty())
            .filter(|s| country_matches(&self.countries, Some(&iso_country(&s.country_code))))
            .collect()
    }

    pub(crate) fn endpoints_from(
        &self,
        list: Vec<Server>,
        ips: &HashMap<String, IpAddr>,
    ) -> Vec<Endpoint> {
        let mut endpoints = Vec::new();
        for server in list {
            let (Some(ip), Ok(peer_public_key)) = (
                ips.get(&server.connection_name),
                server.pub_key.parse::<Key>(),
            ) else {
                continue;
            };
            endpoints.push(Endpoint {
                provider: "surfshark".into(),
                country: Some(iso_country(&server.country_code)),
                city: Some(server.location),
                name: server.connection_name,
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

impl Provider for Surfshark {
    fn name(&self) -> Option<&str> {
        Some("surfshark")
    }

    fn endpoints<'a>(&'a self, fetch: &'a Fetch) -> BoxFuture<'a, Result<Vec<Endpoint>>> {
        Box::pin(async move {
            let list = self.select(fetch.json("surfshark", SERVERS_URL).await?);
            let ips = fetch
                .resolve_hosts(list.iter().map(|s| s.connection_name.clone()))
                .await;
            Ok(self.endpoints_from(list, &ips))
        })
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Server {
    #[serde(default)]
    country_code: String,
    #[serde(default)]
    location: String,
    #[serde(default)]
    connection_name: String,
    #[serde(default)]
    pub_key: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str = "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=";
    const JSON: &str = r#"[
      {"country":"Albania","countryCode":"AL","region":"Europe","location":"Tirana","connectionName":"al-tia.prod.surfshark.com","pubKey":"l8EOWPyzt/njrb74CADY4VOhns/TbUN6KFTbytHcFQw=","tags":["virtual","p2p"],"type":"generic"},
      {"country":"United Kingdom","countryCode":"UK","location":"London","connectionName":"uk-lon.prod.surfshark.com","pubKey":"l8EOWPyzt/njrb74CADY4VOhns/TbUN6KFTbytHcFQw="},
      {"countryCode":"NL","location":"Amsterdam","connectionName":"nl-ams.prod.surfshark.com","pubKey":""}
    ]"#;

    #[test]
    fn builds_resolved_servers() {
        let s = Surfshark::new(KEY).unwrap();
        let list = s.select(serde_json::from_str(JSON).unwrap());
        assert_eq!(list.len(), 2);
        let ips = HashMap::from([(
            "al-tia.prod.surfshark.com".to_string(),
            "192.0.2.1".parse().unwrap(),
        )]);
        let endpoints = s.endpoints_from(list, &ips);
        // The unresolved server is dropped.
        assert_eq!(endpoints.len(), 1);
        let e = &endpoints[0];
        assert_eq!(e.country.as_deref(), Some("AL"));
        assert_eq!(e.wireguard.server, "192.0.2.1:51820".parse().unwrap());
        assert_eq!(
            e.wireguard.addresses,
            ["10.14.0.2".parse::<IpAddr>().unwrap()]
        );
    }

    #[test]
    fn country_filter_maps_uk() {
        let s = Surfshark::new(KEY).unwrap().country("GB");
        let list = s.select(serde_json::from_str(JSON).unwrap());
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].connection_name, "uk-lon.prod.surfshark.com");
    }

    #[tokio::test]
    #[ignore = "network"]
    async fn fetches_live_server_list() {
        let endpoints = Surfshark::new(KEY)
            .unwrap()
            .endpoints(&Fetch::direct(None).unwrap())
            .await
            .unwrap();
        assert!(endpoints.len() > 50, "{}", endpoints.len());
    }
}
