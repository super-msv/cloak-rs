use std::net::{IpAddr, SocketAddr};

use serde::Deserialize;

use super::{BoxFuture, Fetch, Provider, country_matches};
use crate::{Endpoint, Error, Key, Result, WireGuard};

const SERVERS_URL: &str = "https://api.ivpn.net/v5/servers.json";

/// IVPN over WireGuard.
///
/// Generate a key pair in the IVPN client area (Account → WireGuard → Add key),
/// or upload the public half of your own key; IVPN then shows the internal IP
/// address assigned to that key. The server list is fetched from IVPN's
/// public API.
///
/// # Examples
///
/// ```
/// # fn run() -> cloak_reqwest::Result<()> {
/// use cloak_reqwest::provider::Ivpn;
///
/// let key = "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=";
/// // Every two-country route, entering in the US.
/// let ivpn = Ivpn::new(key, "172.16.1.2")?.preshared_key(key)?.multihop().entry_country("US");
/// # Ok(()) }
/// ```
#[derive(Clone, Debug)]
pub struct Ivpn {
    private_key: Key,
    preshared_key: Option<Key>,
    address: IpAddr,
    port: u16,
    countries: Vec<String>,
    multihop: bool,
    entry_countries: Vec<String>,
}

impl Ivpn {
    /// `private_key` is base64; `address` is the IP IVPN assigned to the key
    /// (e.g. `172.27.1.2`, a `/32` suffix is accepted).
    pub fn new(private_key: &str, address: &str) -> Result<Self> {
        let address = address.split('/').next().unwrap_or(address);
        Ok(Ivpn {
            private_key: private_key.parse()?,
            preshared_key: None,
            address: address
                .parse()
                .map_err(|_| Error::Config(format!("invalid IVPN address `{address}`")))?,
            port: 2049,
            countries: Vec::new(),
            multihop: false,
            entry_countries: Vec::new(),
        })
    }

    /// The preshared key IVPN pairs with your key, if it has one (base64).
    /// IVPN accepts the handshake without it, but the reply then fails to
    /// verify on our side.
    pub fn preshared_key(mut self, key: &str) -> Result<Self> {
        self.preshared_key = Some(key.parse()?);
        Ok(self)
    }

    /// Only use servers in these countries (ISO codes, e.g. `"CH"`). With
    /// [`multihop`](Self::multihop) this filters the exit servers.
    pub fn country(mut self, code: &str) -> Self {
        self.countries.push(code.to_string());
        self
    }

    /// The server's UDP port. IVPN listens on several, including 53, 80, 443
    /// and 2049 (the default); see `config.ports.wireguard` in its server list.
    pub fn port(mut self, port: u16) -> Self {
        self.port = port;
        self
    }

    /// Route each connection through two IVPN servers: traffic enters at one
    /// and leaves the internet from another, in a different country. Every
    /// valid (entry, exit) pair becomes an endpoint.
    ///
    /// The tunnel goes to the entry server's IP on the exit server's multi-hop
    /// port, keyed to the exit server; the entry server forwards it on, as
    /// IVPN's own client does. [`port`](Self::port) is not used.
    pub fn multihop(mut self) -> Self {
        self.multihop = true;
        self
    }

    /// With [`multihop`](Self::multihop), only enter through servers in these
    /// countries.
    pub fn entry_country(mut self, code: &str) -> Self {
        self.entry_countries.push(code.to_string());
        self
    }

    pub(crate) fn endpoints_from(&self, list: ServerList) -> Vec<Endpoint> {
        if self.multihop {
            return self.multihop_endpoints(list);
        }
        let mut endpoints = Vec::new();
        for location in list.wireguard {
            if !country_matches(&self.countries, Some(&location.country_code)) {
                continue;
            }
            for host in location.hosts {
                let (Ok(ip), Ok(peer_public_key)) =
                    (host.host.parse::<IpAddr>(), host.public_key.parse::<Key>())
                else {
                    continue;
                };
                // The server's tunnel address doubles as its DNS resolver.
                let dns = host.local_ip.split('/').next().and_then(|s| s.parse().ok());
                endpoints.push(Endpoint {
                    provider: "ivpn".into(),
                    name: host.hostname,
                    country: Some(location.country_code.clone()),
                    city: Some(location.city.clone()),
                    wireguard: WireGuard {
                        private_key: self.private_key.clone(),
                        peer_public_key,
                        preshared_key: self.preshared_key.clone(),
                        server: SocketAddr::new(ip, self.port),
                        addresses: vec![self.address],
                        dns: dns.into_iter().collect(),
                        mtu: 1420,
                        keepalive: Some(25),
                        obfuscation: Default::default(),
                        quantum: Default::default(),
                    },
                });
            }
        }
        endpoints
    }

    fn multihop_endpoints(&self, list: ServerList) -> Vec<Endpoint> {
        let hosts: Vec<(&Location, &Host, IpAddr, Key)> = list
            .wireguard
            .iter()
            .flat_map(|loc| loc.hosts.iter().map(move |h| (loc, h)))
            .filter_map(|(loc, h)| Some((loc, h, h.host.parse().ok()?, h.public_key.parse().ok()?)))
            .collect();

        let mut endpoints = Vec::new();
        for (entry_loc, entry, entry_ip, _) in &hosts {
            if !country_matches(&self.entry_countries, Some(&entry_loc.country_code)) {
                continue;
            }
            for (exit_loc, exit, _, exit_key) in &hosts {
                let Some(port) = exit.multihop_port else {
                    continue;
                };
                if entry_loc
                    .country_code
                    .eq_ignore_ascii_case(&exit_loc.country_code)
                    || !country_matches(&self.countries, Some(&exit_loc.country_code))
                {
                    continue;
                }
                endpoints.push(Endpoint {
                    provider: "ivpn".into(),
                    name: format!("{} -> {}", entry.hostname, exit.hostname),
                    // Where traffic appears to come from.
                    country: Some(exit_loc.country_code.clone()),
                    city: Some(exit_loc.city.clone()),
                    wireguard: WireGuard {
                        private_key: self.private_key.clone(),
                        peer_public_key: exit_key.clone(),
                        preshared_key: self.preshared_key.clone(),
                        server: SocketAddr::new(*entry_ip, port),
                        addresses: vec![self.address],
                        dns: entry.dns().into_iter().collect(),
                        mtu: 1420,
                        keepalive: Some(25),
                        obfuscation: Default::default(),
                        quantum: Default::default(),
                    },
                });
            }
        }
        endpoints
    }
}

impl Provider for Ivpn {
    fn name(&self) -> Option<&str> {
        Some("ivpn")
    }

    fn endpoints<'a>(&'a self, fetch: &'a Fetch) -> BoxFuture<'a, Result<Vec<Endpoint>>> {
        Box::pin(async move {
            let list: ServerList = fetch.json("ivpn", SERVERS_URL).await?;
            Ok(self.endpoints_from(list))
        })
    }
}

#[derive(Deserialize)]
pub(crate) struct ServerList {
    wireguard: Vec<Location>,
}

#[derive(Deserialize)]
struct Location {
    country_code: String,
    city: String,
    hosts: Vec<Host>,
}

#[derive(Deserialize)]
struct Host {
    hostname: String,
    host: String,
    public_key: String,
    local_ip: String,
    #[serde(default)]
    multihop_port: Option<u16>,
}

impl Host {
    /// The server's tunnel address doubles as its DNS resolver.
    fn dns(&self) -> Option<IpAddr> {
        self.local_ip.split('/').next()?.parse().ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str = "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=";
    const JSON: &str = r#"{"wireguard":[{"gateway":"ch.wg.ivpn.net","country_code":"CH","country":"Switzerland","city":"Zurich","hosts":[{"hostname":"ch1.wg.ivpn.net","host":"185.212.170.141","public_key":"jVZJ61i1xxkAfriDHpwvF/GDuTvZUqhwoWSjkOJvaUA=","local_ip":"172.16.0.1/12","multihop_port":20100,"load":10}]},{"country_code":"US","city":"Dallas","hosts":[{"hostname":"us1.wg.ivpn.net","host":"1.2.3.4","public_key":"jVZJ61i1xxkAfriDHpwvF/GDuTvZUqhwoWSjkOJvaUA=","local_ip":"172.16.0.1/12","multihop_port":20200},{"hostname":"us2.wg.ivpn.net","host":"1.2.3.5","public_key":"jVZJ61i1xxkAfriDHpwvF/GDuTvZUqhwoWSjkOJvaUA=","local_ip":"172.16.0.1/12","multihop_port":20300}]}]}"#;

    fn list() -> ServerList {
        serde_json::from_str(JSON).unwrap()
    }

    #[test]
    fn single_hop() {
        let ivpn = Ivpn::new(KEY, "172.27.1.2/32").unwrap().country("ch");
        let endpoints = ivpn.endpoints_from(list());
        assert_eq!(endpoints.len(), 1);
        let wg = &endpoints[0].wireguard;
        assert_eq!(wg.server, "185.212.170.141:2049".parse().unwrap());
        assert_eq!(wg.dns, vec!["172.16.0.1".parse::<IpAddr>().unwrap()]);
    }

    #[test]
    fn multihop_pairs_across_countries() {
        let ivpn = Ivpn::new(KEY, "172.27.1.2").unwrap().multihop();
        let names: Vec<_> = ivpn
            .endpoints_from(list())
            .into_iter()
            .map(|e| e.name)
            .collect();
        // US servers never pair with each other, and no server with itself.
        assert_eq!(
            names,
            [
                "ch1.wg.ivpn.net -> us1.wg.ivpn.net",
                "ch1.wg.ivpn.net -> us2.wg.ivpn.net",
                "us1.wg.ivpn.net -> ch1.wg.ivpn.net",
                "us2.wg.ivpn.net -> ch1.wg.ivpn.net",
            ]
        );
    }

    #[test]
    fn multihop_dials_entry_on_exit_port_with_exit_key() {
        let ivpn = Ivpn::new(KEY, "172.27.1.2")
            .unwrap()
            .multihop()
            .entry_country("CH")
            .country("US");
        let endpoints = ivpn.endpoints_from(list());
        assert_eq!(endpoints.len(), 2);
        let e = &endpoints[1];
        assert_eq!(e.name, "ch1.wg.ivpn.net -> us2.wg.ivpn.net");
        assert_eq!(e.country.as_deref(), Some("US"));
        assert_eq!(e.wireguard.server, "185.212.170.141:20300".parse().unwrap());
    }

    #[tokio::test]
    #[ignore = "network"]
    async fn fetches_live_server_list() {
        let http = Fetch::direct(None).unwrap();
        let single = Ivpn::new(KEY, "172.27.1.2").unwrap();
        let endpoints = single.endpoints(&http).await.unwrap();
        assert!(endpoints.len() > 50, "{}", endpoints.len());

        let multi = Ivpn::new(KEY, "172.27.1.2")
            .unwrap()
            .multihop()
            .entry_country("CH");
        let endpoints = multi.endpoints(&http).await.unwrap();
        assert!(!endpoints.is_empty());
        assert!(endpoints.iter().all(|e| e.country.as_deref() != Some("CH")));
    }
}
