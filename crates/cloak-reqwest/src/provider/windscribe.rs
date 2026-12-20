use std::net::{IpAddr, SocketAddr};

use serde::Deserialize;

use super::{BoxFuture, Fetch, Provider, country_matches, iso_country, parse_addresses};
use crate::{Endpoint, Key, Result, WireGuard};

/// Windscribe's server list as its apps fetch it (no login needed), for Pro
/// accounts. The last path segment is only a cache breaker. Also read by
/// gluetun's Windscribe updater (`internal/provider/windscribe/updater/api.go`).
const SERVERS_URL: &str = "https://assets.windscribe.com/serverlist/mob-v2/1/";

/// The same list for free accounts: only the free locations, each group with
/// `pro: 0`.
const FREE_SERVERS_URL: &str = "https://assets.windscribe.com/serverlist/mob-v2/0/";

/// The resolver Windscribe's desktop client configures for WireGuard
/// (`setClientDnsAddress("10.255.255.1")` in Windscribe/Desktop-App
/// `getwireguardconfig.cpp`).
const DNS: &str = "10.255.255.1";

/// Windscribe over WireGuard.
///
/// Generate a WireGuard config at <https://windscribe.com/getconfig/wireguard>
/// (any location) and copy its `PrivateKey`, `Address` and `PresharedKey`. The
/// key, address and preshared key are tied to your account, not to the server,
/// so they work on every Windscribe server.
///
/// The WireGuard endpoint of each node is its third IP (`ip3`), as gluetun
/// uses it.
///
/// # Examples
///
/// ```
/// # fn run() -> cloak_reqwest::Result<()> {
/// use cloak_reqwest::provider::Windscribe;
///
/// let key = "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=";
/// let windscribe = Windscribe::new(key, key, "100.64.1.2")?.port(443).country("CA");
/// # Ok(()) }
/// ```
#[derive(Clone, Debug)]
pub struct Windscribe {
    private_key: Key,
    preshared_key: Key,
    addresses: Vec<IpAddr>,
    port: u16,
    countries: Vec<String>,
    free_only: bool,
}

impl Windscribe {
    /// All three values come from a generated config (base64 keys; `address`
    /// may keep its `/32`).
    pub fn new(private_key: &str, preshared_key: &str, address: &str) -> Result<Self> {
        Ok(Windscribe {
            private_key: private_key.parse()?,
            preshared_key: preshared_key.parse()?,
            addresses: parse_addresses("Windscribe", address)?,
            port: 443,
            countries: Vec::new(),
            free_only: false,
        })
    }

    /// The server's UDP port. Windscribe offers 53, 80, 123, 443 (the
    /// default), 1194 and 65142 for WireGuard.
    pub fn port(mut self, port: u16) -> Self {
        self.port = port;
        self
    }

    /// Only use servers in these countries (ISO codes, e.g. `"CA"`).
    pub fn country(mut self, code: &str) -> Self {
        self.countries.push(code.to_string());
        self
    }

    /// Only use locations open to Windscribe's free plan (fetches the free
    /// server list instead).
    pub fn free_only(mut self) -> Self {
        self.free_only = true;
        self
    }

    pub(crate) fn endpoints_from(&self, list: ServerList) -> Vec<Endpoint> {
        let mut endpoints = Vec::new();
        for region in list.data {
            let country = iso_country(&region.country_code);
            if !country_matches(&self.countries, Some(&country))
                || (self.free_only && region.premium_only != 0)
            {
                continue;
            }
            for group in region.groups {
                if self.free_only && group.pro != 0 {
                    continue;
                }
                let Ok(peer_public_key) = group.wg_pubkey.parse::<Key>() else {
                    continue;
                };
                for node in group.nodes {
                    let Some(ip) = node.ip3.as_deref().and_then(|ip| ip.parse::<IpAddr>().ok())
                    else {
                        continue;
                    };
                    endpoints.push(Endpoint {
                        provider: "windscribe".into(),
                        name: node.hostname,
                        country: Some(country.clone()),
                        city: Some(group.city.clone()),
                        wireguard: WireGuard {
                            private_key: self.private_key.clone(),
                            peer_public_key: peer_public_key.clone(),
                            preshared_key: Some(self.preshared_key.clone()),
                            server: SocketAddr::new(ip, self.port),
                            addresses: self.addresses.clone(),
                            dns: vec![DNS.parse().unwrap()],
                            mtu: 1420,
                            keepalive: Some(25),
                            obfuscation: Default::default(),
                            quantum: Default::default(),
                        },
                    });
                }
            }
        }
        endpoints
    }
}

impl Provider for Windscribe {
    fn name(&self) -> Option<&str> {
        Some("windscribe")
    }

    fn endpoints<'a>(&'a self, fetch: &'a Fetch) -> BoxFuture<'a, Result<Vec<Endpoint>>> {
        Box::pin(async move {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            let (base, name) = if self.free_only {
                (FREE_SERVERS_URL, "windscribe-free")
            } else {
                (SERVERS_URL, "windscribe")
            };
            let list = fetch.json(name, &format!("{base}{now}")).await?;
            Ok(self.endpoints_from(list))
        })
    }
}

#[derive(Deserialize)]
pub(crate) struct ServerList {
    data: Vec<Region>,
}

#[derive(Deserialize)]
struct Region {
    #[serde(default)]
    country_code: String,
    #[serde(default)]
    premium_only: u8,
    #[serde(default)]
    groups: Vec<Group>,
}

#[derive(Deserialize)]
struct Group {
    #[serde(default)]
    city: String,
    #[serde(default)]
    pro: u8,
    #[serde(default)]
    wg_pubkey: String,
    #[serde(default)]
    nodes: Vec<Node>,
}

#[derive(Deserialize)]
struct Node {
    hostname: String,
    #[serde(default)]
    ip3: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str = "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=";
    const JSON: &str = r#"{"data":[
      {"id":65,"name":"US Central","country_code":"US","status":1,"premium_only":0,"groups":[
        {"id":86,"city":"Dallas","nick":"Ranch","pro":1,"wg_pubkey":"pASG4FD9LwOfJukT/wYbUF10gD6v8DVuv5hrNbiOnHQ=","wg_endpoint":"dfw-86-wg.whiskergalaxy.com","nodes":[
          {"ip":"198.44.137.35","ip2":"198.44.137.36","ip3":"198.44.137.37","hostname":"us-central-112.whiskergalaxy.com","weight":1,"health":5},
          {"ip":"198.44.137.38","ip2":"198.44.137.39","hostname":"us-central-113.whiskergalaxy.com"}]},
        {"id":87,"city":"Chicago","pro":0,"wg_pubkey":"pASG4FD9LwOfJukT/wYbUF10gD6v8DVuv5hrNbiOnHQ=","nodes":[
          {"ip":"192.0.2.1","ip2":"192.0.2.2","ip3":"192.0.2.3","hostname":"us-central-200.whiskergalaxy.com"}]}]},
      {"id":7,"name":"Canada East","country_code":"CA","premium_only":1,"groups":[
        {"city":"Montreal","pro":1,"wg_pubkey":"pASG4FD9LwOfJukT/wYbUF10gD6v8DVuv5hrNbiOnHQ=","nodes":[
          {"ip":"192.0.2.4","ip2":"192.0.2.5","ip3":"192.0.2.6","hostname":"ca-001.whiskergalaxy.com"}]}]}
    ]}"#;

    fn windscribe() -> Windscribe {
        Windscribe::new(KEY, KEY, "100.64.1.2/32").unwrap()
    }

    fn list() -> ServerList {
        serde_json::from_str(JSON).unwrap()
    }

    #[test]
    fn wireguard_nodes_use_ip3() {
        let endpoints = windscribe().endpoints_from(list());
        // The node without ip3 has no WireGuard endpoint.
        assert_eq!(endpoints.len(), 3);
        let e = &endpoints[0];
        assert_eq!(e.wireguard.server, "198.44.137.37:443".parse().unwrap());
        assert!(e.wireguard.preshared_key.is_some());
        assert_eq!(e.wireguard.dns, ["10.255.255.1".parse::<IpAddr>().unwrap()]);
        assert_eq!(e.city.as_deref(), Some("Dallas"));
    }

    #[test]
    fn filters() {
        let free = windscribe().free_only().endpoints_from(list());
        assert_eq!(free.len(), 1);
        assert_eq!(free[0].name, "us-central-200.whiskergalaxy.com");
        assert_eq!(windscribe().country("ca").endpoints_from(list()).len(), 1);
        let e = &windscribe().port(1194).endpoints_from(list())[0];
        assert_eq!(e.wireguard.server.port(), 1194);
    }

    #[tokio::test]
    #[ignore = "network"]
    async fn fetches_live_server_list() {
        let http = Fetch::direct(None).unwrap();
        let endpoints = windscribe().endpoints(&http).await.unwrap();
        assert!(endpoints.len() > 100, "{}", endpoints.len());
        let free = windscribe().free_only().endpoints(&http).await.unwrap();
        assert!(!free.is_empty() && free.len() < endpoints.len());
    }
}
