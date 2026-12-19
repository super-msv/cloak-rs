use std::net::{IpAddr, SocketAddr};

use serde::Deserialize;

use super::{BoxFuture, Fetch, Provider, country_matches, iso_country, parse_addresses};
use crate::{Endpoint, Key, Result, WireGuard};

/// AirVPN's public server status API.
const SERVERS_URL: &str = "https://airvpn.org/api/status/";

/// Every AirVPN server shares one WireGuard public key. This is the key
/// gluetun hardcodes (`internal/provider/airvpn/updater/servers.go`) and the
/// only one in its AirVPN server list.
const SERVER_PUBLIC_KEY: &str = "PyLCXAQT8KkM4T+dUsOQfn+Ub3pGxfGlxkIApuig+hk=";

/// The resolver in AirVPN's generated configs (`DNS = 10.128.0.1`, see the
/// AirVPN forum's OPNsense WireGuard how-to).
const DNS: &str = "10.128.0.1";

/// AirVPN over WireGuard.
///
/// In the AirVPN Client Area open the Config Generator, pick WireGuard and any
/// server, generate, and copy the config's `PrivateKey`, `PresharedKey` and
/// `Address`. These belong to your device, not to the server, so they work on
/// every AirVPN server.
///
/// Servers come from AirVPN's public status API; WireGuard listens on each
/// server's first entry IP (`ip_v4_in1`), as gluetun uses it.
///
/// # Examples
///
/// ```
/// # fn run() -> cloak_reqwest::Result<()> {
/// use cloak_reqwest::provider::AirVpn;
///
/// let key = "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=";
/// let airvpn = AirVpn::new(key, key, "10.128.0.2")?.country("NL").port(47107);
/// # Ok(()) }
/// ```
#[derive(Clone, Debug)]
pub struct AirVpn {
    private_key: Key,
    preshared_key: Key,
    addresses: Vec<IpAddr>,
    port: u16,
    countries: Vec<String>,
}

impl AirVpn {
    /// All three values come from a generated config (base64 keys; `address`
    /// may be `10.x.y.z/32, fd7d:…/128`).
    pub fn new(private_key: &str, preshared_key: &str, address: &str) -> Result<Self> {
        Ok(AirVpn {
            private_key: private_key.parse()?,
            preshared_key: preshared_key.parse()?,
            addresses: parse_addresses("AirVPN", address)?,
            port: 1637,
            countries: Vec::new(),
        })
    }

    /// The server's UDP port: 1637 (the default) or 47107.
    pub fn port(mut self, port: u16) -> Self {
        self.port = port;
        self
    }

    /// Only use servers in these countries (ISO codes, e.g. `"NL"`).
    pub fn country(mut self, code: &str) -> Self {
        self.countries.push(code.to_string());
        self
    }

    pub(crate) fn endpoints_from(&self, list: ServerList) -> Vec<Endpoint> {
        let peer_public_key: Key = SERVER_PUBLIC_KEY.parse().unwrap();
        let mut endpoints = Vec::new();
        for server in list.servers {
            let country = iso_country(&server.country_code);
            let Ok(ip) = server.ip_v4_in1.parse::<IpAddr>() else {
                continue;
            };
            if !country_matches(&self.countries, Some(&country)) {
                continue;
            }
            endpoints.push(Endpoint {
                provider: "airvpn".into(),
                name: server.public_name,
                country: Some(country),
                city: Some(server.location),
                wireguard: WireGuard {
                    private_key: self.private_key.clone(),
                    peer_public_key: peer_public_key.clone(),
                    preshared_key: Some(self.preshared_key.clone()),
                    server: SocketAddr::new(ip, self.port),
                    addresses: self.addresses.clone(),
                    dns: vec![DNS.parse().unwrap()],
                    // AirVPN's generated configs use MTU 1320 and keepalive 15.
                    mtu: 1320,
                    keepalive: Some(15),
                    obfuscation: Default::default(),
                    quantum: Default::default(),
                },
            });
        }
        endpoints
    }
}

impl Provider for AirVpn {
    fn name(&self) -> Option<&str> {
        Some("airvpn")
    }

    fn endpoints<'a>(&'a self, fetch: &'a Fetch) -> BoxFuture<'a, Result<Vec<Endpoint>>> {
        Box::pin(async move { Ok(self.endpoints_from(fetch.json("airvpn", SERVERS_URL).await?)) })
    }
}

#[derive(Deserialize)]
pub(crate) struct ServerList {
    servers: Vec<Server>,
}

#[derive(Deserialize)]
struct Server {
    public_name: String,
    #[serde(default)]
    country_code: String,
    #[serde(default)]
    location: String,
    #[serde(default)]
    ip_v4_in1: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str = "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=";
    const JSON: &str = r#"{"servers":[
      {"public_name":"Achernar","country_name":"Switzerland","country_code":"ch","location":"Zurich","continent":"Europe","ip_v4_in1":"185.156.175.170","ip_v4_in2":"185.156.175.172","ip_v6_in1":"2001:ac8:28:8:c4d0:d13a:3b31:4d","health":"ok"},
      {"public_name":"Alathfar","country_code":"gb","location":"London","ip_v4_in1":"192.0.2.1"}
    ],"result":"ok"}"#;

    fn airvpn() -> AirVpn {
        AirVpn::new(KEY, KEY, "10.150.1.2/32, fd7d:76ee:e68f:a993::2/128").unwrap()
    }

    #[test]
    fn servers_on_first_entry_ip() {
        let endpoints = airvpn().endpoints_from(serde_json::from_str(JSON).unwrap());
        assert_eq!(endpoints.len(), 2);
        let e = &endpoints[0];
        assert_eq!(e.country.as_deref(), Some("CH"));
        assert_eq!(e.wireguard.server, "185.156.175.170:1637".parse().unwrap());
        assert_eq!(e.wireguard.addresses.len(), 2);
        assert!(e.wireguard.preshared_key.is_some());
    }

    #[test]
    fn filters() {
        let endpoints = airvpn()
            .country("GB")
            .port(47107)
            .endpoints_from(serde_json::from_str(JSON).unwrap());
        assert_eq!(endpoints.len(), 1);
        assert_eq!(endpoints[0].wireguard.server.port(), 47107);
    }

    #[tokio::test]
    #[ignore = "network"]
    async fn fetches_live_server_list() {
        let endpoints = airvpn()
            .endpoints(&Fetch::direct(None).unwrap())
            .await
            .unwrap();
        assert!(endpoints.len() > 100, "{}", endpoints.len());
    }
}
