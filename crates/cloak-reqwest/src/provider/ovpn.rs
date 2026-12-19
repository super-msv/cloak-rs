use std::net::{IpAddr, SocketAddr};

use serde::Deserialize;

use super::{BoxFuture, Fetch, Provider, country_matches, iso_country, parse_addresses};
use crate::{Endpoint, Key, Result, WireGuard};

/// OVPN's public server list, as used by its apps.
const SERVERS_URL: &str = "https://www.ovpn.com/v2/api/client/entry";

/// OVPN's resolver (`dns02.prd.tallberg.ovpn.com`), reached through the
/// tunnel.
const DNS: &str = "192.165.9.158";

/// OVPN over WireGuard.
///
/// Log in at ovpn.com, open the WireGuard configuration download for your
/// device, and copy the generated config's `PrivateKey` and `Address`. OVPN
/// registers the key (and its address) on your account, not on one server, so
/// it works on every OVPN server.
///
/// Servers come from OVPN's public API: each server's `public_key` and
/// `wireguard_ports` (9929).
///
/// # Examples
///
/// ```
/// # fn run() -> cloak_reqwest::Result<()> {
/// use cloak_reqwest::provider::Ovpn;
///
/// let ovpn = Ovpn::new("yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=", "10.128.1.2")?.country("SE");
/// # Ok(()) }
/// ```
#[derive(Clone, Debug)]
pub struct Ovpn {
    private_key: Key,
    addresses: Vec<IpAddr>,
    countries: Vec<String>,
}

impl Ovpn {
    /// `private_key` is base64; `address` is the config's `Address`.
    pub fn new(private_key: &str, address: &str) -> Result<Self> {
        Ok(Ovpn {
            private_key: private_key.parse()?,
            addresses: parse_addresses("OVPN", address)?,
            countries: Vec::new(),
        })
    }

    /// Only use servers in these countries (ISO codes, e.g. `"SE"`).
    pub fn country(mut self, code: &str) -> Self {
        self.countries.push(code.to_string());
        self
    }

    pub(crate) fn endpoints_from(&self, list: ServerList) -> Vec<Endpoint> {
        let mut endpoints = Vec::new();
        for datacenter in list.datacenters {
            let country = iso_country(&datacenter.country);
            if !country_matches(&self.countries, Some(&country)) {
                continue;
            }
            for server in datacenter.servers {
                let (true, Ok(ip), Ok(peer_public_key), Some(&port)) = (
                    server.online,
                    server.ip.parse::<IpAddr>(),
                    server.public_key.parse::<Key>(),
                    server.wireguard_ports.first(),
                ) else {
                    continue;
                };
                endpoints.push(Endpoint {
                    provider: "ovpn".into(),
                    name: server.ptr,
                    country: Some(country.clone()),
                    city: Some(datacenter.city.clone()),
                    wireguard: WireGuard {
                        private_key: self.private_key.clone(),
                        peer_public_key,
                        preshared_key: None,
                        server: SocketAddr::new(ip, port),
                        addresses: self.addresses.clone(),
                        dns: vec![DNS.parse().unwrap()],
                        mtu: 1320,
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

impl Provider for Ovpn {
    fn name(&self) -> Option<&str> {
        Some("ovpn")
    }

    fn endpoints<'a>(&'a self, fetch: &'a Fetch) -> BoxFuture<'a, Result<Vec<Endpoint>>> {
        Box::pin(async move { Ok(self.endpoints_from(fetch.json("ovpn", SERVERS_URL).await?)) })
    }
}

#[derive(Deserialize)]
pub(crate) struct ServerList {
    datacenters: Vec<Datacenter>,
}

#[derive(Deserialize)]
struct Datacenter {
    #[serde(default)]
    city: String,
    #[serde(default)]
    country: String,
    #[serde(default)]
    servers: Vec<Server>,
}

#[derive(Deserialize)]
struct Server {
    ip: String,
    #[serde(default)]
    ptr: String,
    #[serde(default)]
    online: bool,
    #[serde(default)]
    public_key: String,
    #[serde(default)]
    wireguard_ports: Vec<u16>,
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str = "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=";
    const JSON: &str = r#"{"success":true,"datacenters":[
      {"slug":"vienna","city":"Vienna","country":"AT","country_name":"Austria","pools":["pool-1.prd.at.vienna.ovpn.com"],"servers":[
        {"ip":"37.120.212.227","ptr":"vpn44.prd.vienna.ovpn.com","name":"VPN44 - Vienna","online":true,"load":20,"public_key":"r83LIc0Q2F8s3dY9x5y17Yz8wTADJc7giW1t5eSmoXc=","public_key_ipv4":"wFbSRyjSXBmkjJodlqz7DoYn3WNDPYFUIXyIUS2QU2A=","wireguard_ports":[9929],"multihop_openvpn_port":20044,"multihop_wireguard_port":30044},
        {"ip":"192.0.2.1","ptr":"vpn45.prd.vienna.ovpn.com","online":false,"public_key":"r83LIc0Q2F8s3dY9x5y17Yz8wTADJc7giW1t5eSmoXc=","wireguard_ports":[9929]}]},
      {"city":"Stockholm","country":"SE","servers":[
        {"ip":"192.0.2.2","ptr":"vpn1.prd.stockholm.ovpn.com","online":true,"public_key":"r83LIc0Q2F8s3dY9x5y17Yz8wTADJc7giW1t5eSmoXc=","wireguard_ports":[9929]}]}
    ]}"#;

    fn ovpn() -> Ovpn {
        Ovpn::new(KEY, "172.32.1.2/32").unwrap()
    }

    #[test]
    fn online_servers() {
        let endpoints = ovpn().endpoints_from(serde_json::from_str(JSON).unwrap());
        assert_eq!(endpoints.len(), 2);
        let e = &endpoints[0];
        assert_eq!(e.name, "vpn44.prd.vienna.ovpn.com");
        assert_eq!(e.wireguard.server, "37.120.212.227:9929".parse().unwrap());
        assert_eq!(
            e.wireguard.peer_public_key,
            "r83LIc0Q2F8s3dY9x5y17Yz8wTADJc7giW1t5eSmoXc="
                .parse()
                .unwrap()
        );
    }

    #[test]
    fn country_filter() {
        let endpoints = ovpn()
            .country("se")
            .endpoints_from(serde_json::from_str(JSON).unwrap());
        assert_eq!(endpoints.len(), 1);
        assert_eq!(endpoints[0].country.as_deref(), Some("SE"));
    }

    #[tokio::test]
    #[ignore = "network"]
    async fn fetches_live_server_list() {
        let endpoints = ovpn()
            .endpoints(&Fetch::direct(None).unwrap())
            .await
            .unwrap();
        assert!(endpoints.len() > 30, "{}", endpoints.len());
    }
}
