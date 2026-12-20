use std::net::{IpAddr, SocketAddr};

use serde::Deserialize;

use super::{BoxFuture, Fetch, Provider, country_matches, iso_country, parse_addresses};
use crate::{Endpoint, Error, Key, Obfuscation, Quantum, Result, WireGuard};

/// Mullvad's public list of WireGuard relays (the one behind its servers page).
const SERVERS_URL: &str = "https://api.mullvad.net/www/relays/wireguard/";

/// The resolver every Mullvad WireGuard server answers on inside the tunnel
/// (`DNS = 10.64.0.1` in configs from `mullvad-wg.sh` and the config
/// generator; `ipv4_gateway` in `api.mullvad.net/app/v1/relays`).
const DNS: &str = "10.64.0.1";

/// Mullvad over WireGuard.
///
/// One key works on every Mullvad server. Make one with the WireGuard
/// configuration generator in your account
/// (<https://mullvad.net/en/account/wireguard-config>): generate a key, download
/// any config, and copy its `PrivateKey` and `Address` lines. The server list is
/// fetched from Mullvad's public API.
///
/// # Examples
///
/// ```
/// # fn run() -> cloak_reqwest::Result<()> {
/// use cloak_reqwest::provider::Mullvad;
///
/// let key = "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=";
/// let mullvad = Mullvad::new(key, "10.64.1.2")?.country("SE").owned_only();
/// # Ok(()) }
/// ```
#[derive(Clone, Debug)]
pub struct Mullvad {
    private_key: Key,
    addresses: Vec<IpAddr>,
    port: u16,
    countries: Vec<String>,
    owned_only: bool,
    multihop: bool,
    entry_countries: Vec<String>,
    tcp_port: Option<u16>,
}

impl Mullvad {
    /// `private_key` is base64; `address` is the config's `Address` (e.g.
    /// `10.64.12.34/32,fc00:bbbb:bbbb:bb01::1:c22/128`; only the IPs are used).
    pub fn new(private_key: &str, address: &str) -> Result<Self> {
        Ok(Mullvad {
            private_key: private_key.parse()?,
            addresses: parse_addresses("Mullvad", address)?,
            port: 51820,
            countries: Vec::new(),
            owned_only: false,
            multihop: false,
            entry_countries: Vec::new(),
            tcp_port: None,
        })
    }

    /// Only use servers in these countries (ISO codes, e.g. `"SE"`). With
    /// [`multihop`](Self::multihop) this filters the exit servers.
    pub fn country(mut self, code: &str) -> Self {
        self.countries.push(code.to_string());
        self
    }

    /// The server's UDP port (default 51820). Mullvad accepts WireGuard on 53,
    /// 123 and most ports from 4000 up; see `wireguard.port_ranges` in
    /// `https://api.mullvad.net/app/v1/relays`.
    pub fn port(mut self, port: u16) -> Self {
        self.port = port;
        self
    }

    /// Carry WireGuard over TCP to this port of each server, with Mullvad's
    /// udp-over-tcp, for networks that block UDP or WireGuard. Mullvad's app
    /// uses ports 80, 443 and 5001 for it. [`port`](Self::port) is not used,
    /// and [`multihop`](Self::multihop) can't be combined with it.
    pub fn udp_over_tcp(mut self, port: u16) -> Self {
        self.tcp_port = Some(port);
        self
    }

    /// Only use servers Mullvad owns, not rented ones.
    pub fn owned_only(mut self) -> Self {
        self.owned_only = true;
        self
    }

    /// Route each connection through two Mullvad servers in different
    /// countries. As documented in Mullvad's WireGuard guide
    /// (<https://mullvad.net/en/help/wireguard-and-mullvad-vpn>, "Multihop"),
    /// the tunnel goes to the entry server's IP on the exit server's
    /// `multihop_port`, keyed to the exit server. [`port`](Self::port) is not
    /// used.
    ///
    /// Needs at least one [`entry_country`](Self::entry_country): every pair
    /// of Mullvad's hundreds of servers would be far too many endpoints.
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

    pub(crate) fn endpoints_from(&self, list: Vec<Relay>) -> Result<Vec<Endpoint>> {
        let relays: Vec<(Relay, IpAddr, Key)> = list
            .into_iter()
            .filter(|r| r.active && r.kind == "wireguard" && (!self.owned_only || r.owned))
            .filter_map(|r| {
                let ip = r.ipv4_addr_in.parse().ok()?;
                let key = r.pubkey.parse().ok()?;
                Some((r, ip, key))
            })
            .collect();
        if self.multihop {
            if self.tcp_port.is_some() {
                // The TCP connection ends at the entry server, which hands
                // the datagrams to its own WireGuard, not to the exit's
                // multihop port.
                return Err(Error::Config(
                    "Mullvad's multihop can't run over TCP; enter through Mullvad with \
                     --entry mullvad instead"
                        .into(),
                ));
            }
            return self.multihop_endpoints(&relays);
        }
        Ok(relays
            .iter()
            .filter(|(r, ..)| country_matches(&self.countries, Some(&r.country())))
            .map(|(r, ip, key)| {
                self.endpoint(r, r.hostname.clone(), key, SocketAddr::new(*ip, self.port))
            })
            .collect())
    }

    fn multihop_endpoints(&self, relays: &[(Relay, IpAddr, Key)]) -> Result<Vec<Endpoint>> {
        if self.entry_countries.is_empty() {
            return Err(Error::Config(
                "Mullvad multihop needs an entry country (every pair of servers would be \
                 hundreds of thousands of endpoints)"
                    .into(),
            ));
        }
        let mut endpoints = Vec::new();
        for (entry, entry_ip, _) in relays {
            if !country_matches(&self.entry_countries, Some(&entry.country())) {
                continue;
            }
            for (exit, _, exit_key) in relays {
                let Some(port) = exit.multihop_port else {
                    continue;
                };
                if entry.country() == exit.country()
                    || !country_matches(&self.countries, Some(&exit.country()))
                {
                    continue;
                }
                let name = format!("{} -> {}", entry.hostname, exit.hostname);
                endpoints.push(self.endpoint(
                    exit,
                    name,
                    exit_key,
                    SocketAddr::new(*entry_ip, port),
                ));
            }
        }
        Ok(endpoints)
    }

    /// `relay` is where traffic leaves Mullvad's network.
    fn endpoint(&self, relay: &Relay, name: String, key: &Key, server: SocketAddr) -> Endpoint {
        Endpoint {
            provider: "mullvad".into(),
            name,
            country: Some(relay.country()),
            city: Some(relay.city_name.clone()),
            wireguard: WireGuard {
                private_key: self.private_key.clone(),
                peer_public_key: key.clone(),
                preshared_key: None,
                server,
                addresses: self.addresses.clone(),
                dns: vec![DNS.parse().unwrap()],
                mtu: 1420,
                keepalive: Some(25),
                obfuscation: match self.tcp_port {
                    Some(port) => Obfuscation::UdpOverTcp(SocketAddr::new(server.ip(), port)),
                    None => Obfuscation::None,
                },
                quantum: Quantum::EphemeralPeer(crate::quantum::MULLVAD_CONFIG_SERVICE),
            },
        }
    }
}

impl Provider for Mullvad {
    fn name(&self) -> Option<&str> {
        Some("mullvad")
    }

    fn endpoints<'a>(&'a self, fetch: &'a Fetch) -> BoxFuture<'a, Result<Vec<Endpoint>>> {
        Box::pin(async move { self.endpoints_from(fetch.json("mullvad", SERVERS_URL).await?) })
    }
}

#[derive(Deserialize)]
pub(crate) struct Relay {
    hostname: String,
    country_code: String,
    #[serde(default)]
    city_name: String,
    #[serde(default)]
    active: bool,
    #[serde(default)]
    owned: bool,
    #[serde(default)]
    ipv4_addr_in: String,
    #[serde(default)]
    pubkey: String,
    #[serde(default)]
    multihop_port: Option<u16>,
    #[serde(rename = "type", default)]
    kind: String,
}

impl Relay {
    fn country(&self) -> String {
        iso_country(&self.country_code)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str = "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=";
    const JSON: &str = r#"[
      {"hostname":"al-tia-wg-001","country_code":"al","country_name":"Albania","city_code":"tia","city_name":"Tirana","active":true,"owned":false,"ipv4_addr_in":"45.142.26.2","ipv6_addr_in":"2a04:27c0:0:e::f001","type":"wireguard","pubkey":"ofyfRvMPB0PPIGGItNL+5tNdvTKXuWye5CfjPgPNvQ8=","multihop_port":3494},
      {"hostname":"se-mma-wg-001","country_code":"se","city_name":"Malmo","active":true,"owned":true,"ipv4_addr_in":"193.138.218.220","type":"wireguard","pubkey":"UrQiI9ISdPPzd4ARw1NHOPKKvKvxUhjwRjaI0JpJFgM=","multihop_port":3001},
      {"hostname":"se-mma-wg-002","country_code":"se","city_name":"Malmo","active":false,"owned":true,"ipv4_addr_in":"193.138.218.221","type":"wireguard","pubkey":"UrQiI9ISdPPzd4ARw1NHOPKKvKvxUhjwRjaI0JpJFgM=","multihop_port":3002},
      {"hostname":"nl-ams-wg-001","country_code":"nl","city_name":"Amsterdam","active":true,"owned":true,"ipv4_addr_in":"192.0.2.3","type":"wireguard","pubkey":"UrQiI9ISdPPzd4ARw1NHOPKKvKvxUhjwRjaI0JpJFgM=","multihop_port":3004}
    ]"#;

    fn list() -> Vec<Relay> {
        serde_json::from_str(JSON).unwrap()
    }

    fn mullvad() -> Mullvad {
        Mullvad::new(KEY, "10.64.1.2/32,fc00:bbbb:bbbb:bb01::1:2/128").unwrap()
    }

    #[test]
    fn single_hop_skips_inactive() {
        let endpoints = mullvad().endpoints_from(list()).unwrap();
        assert_eq!(endpoints.len(), 3);
        let e = &endpoints[0];
        assert_eq!(e.country.as_deref(), Some("AL"));
        assert_eq!(e.wireguard.server, "45.142.26.2:51820".parse().unwrap());
        assert_eq!(e.wireguard.addresses.len(), 2);
        assert_eq!(e.wireguard.dns, ["10.64.0.1".parse::<IpAddr>().unwrap()]);
    }

    #[test]
    fn filters() {
        assert_eq!(
            mullvad()
                .country("SE")
                .endpoints_from(list())
                .unwrap()
                .len(),
            1
        );
        assert_eq!(
            mullvad().owned_only().endpoints_from(list()).unwrap().len(),
            2
        );
        let e = &mullvad().port(53).endpoints_from(list()).unwrap()[0];
        assert_eq!(e.wireguard.server.port(), 53);
    }

    #[test]
    fn multihop_dials_entry_on_exit_port_with_exit_key() {
        // The example from Mullvad's guide: exit nl-ams-wg-001 via se-mma-wg-001.
        let endpoints = mullvad()
            .multihop()
            .entry_country("se")
            .country("nl")
            .endpoints_from(list())
            .unwrap();
        assert_eq!(endpoints.len(), 1);
        let e = &endpoints[0];
        assert_eq!(e.name, "se-mma-wg-001 -> nl-ams-wg-001");
        assert_eq!(e.country.as_deref(), Some("NL"));
        assert_eq!(e.wireguard.server, "193.138.218.220:3004".parse().unwrap());
        assert_eq!(
            e.wireguard.peer_public_key,
            "UrQiI9ISdPPzd4ARw1NHOPKKvKvxUhjwRjaI0JpJFgM="
                .parse()
                .unwrap()
        );
    }

    #[test]
    fn udp_over_tcp_goes_to_the_same_server() {
        let e = &mullvad().udp_over_tcp(443).endpoints_from(list()).unwrap()[0];
        assert_eq!(
            e.wireguard.obfuscation,
            Obfuscation::UdpOverTcp("45.142.26.2:443".parse().unwrap())
        );
        assert_eq!(e.wireguard.remote_label(), "45.142.26.2:443/tcp");
        let multihop = mullvad().multihop().entry_country("se").udp_over_tcp(443);
        assert!(multihop.endpoints_from(list()).is_err());
    }

    #[test]
    fn multihop_needs_entry_country() {
        assert!(mullvad().multihop().endpoints_from(list()).is_err());
    }

    #[tokio::test]
    #[ignore = "network"]
    async fn fetches_live_server_list() {
        let http = Fetch::direct(None).unwrap();
        let endpoints = mullvad().endpoints(&http).await.unwrap();
        assert!(endpoints.len() > 300, "{}", endpoints.len());
        let multi = mullvad().multihop().entry_country("SE").country("CH");
        let endpoints = multi.endpoints(&http).await.unwrap();
        assert!(!endpoints.is_empty());
        assert!(endpoints.iter().all(|e| e.country.as_deref() == Some("CH")));
    }
}
