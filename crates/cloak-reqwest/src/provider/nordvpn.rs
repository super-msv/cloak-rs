use std::fmt;
use std::net::{IpAddr, SocketAddr};

use serde::Deserialize;

use super::{BoxFuture, Fetch, Provider, country_matches, iso_country, parse_addresses};
use crate::{Endpoint, Error, Key, Result, WireGuard};

/// NordVPN's public server API, limited to WireGuard ("NordLynx") servers and
/// the fields we read. The same query as the open-source NordVPN-WireGuard-
/// Config-Generator (`nordgen-go/internal/constants`).
const SERVERS_URL: &str = "https://api.nordvpn.com/v1/servers?limit=16384\
    &filters[servers_technologies][identifier]=wireguard_udp\
    &fields[station]=1&fields[hostname]=1&fields[status]=1\
    &fields[technologies.identifier]=1&fields[technologies.metadata]=1\
    &fields[locations.country.code]=1&fields[locations.country.city.name]=1\
    &fields[groups.identifier]=1";

/// Returns the account's `nordlynx_private_key` given an access token (HTTP
/// basic auth, user `token`).
const CREDENTIALS_URL: &str = "https://api.nordvpn.com/v1/users/services/credentials";

/// NordVPN's resolver, as written into generated configs.
const DNS: &str = "103.86.96.100";

/// NordVPN over WireGuard (NordLynx).
///
/// Every NordLynx user has one private key, valid on every server, and the
/// same in-tunnel address, `10.5.0.2`. Either:
///
/// - [`with_token`](Self::with_token): create an access token in Nord Account
///   (<https://my.nordaccount.com/dashboard/nordvpn/access-tokens/>); the
///   private key is fetched with it from
///   `api.nordvpn.com/v1/users/services/credentials` each time the provider
///   loads, or
/// - [`new`](Self::new): give the private key itself, e.g. the `PrivateKey`
///   line of a WireGuard config downloaded from Nord Account's manual
///   configuration page, or the `nordlynx_private_key` returned by the
///   credentials API.
///
/// The server list comes from NordVPN's public API.
///
/// # Examples
///
/// ```
/// # fn run() -> cloak_reqwest::Result<()> {
/// use cloak_reqwest::provider::NordVpn;
///
/// // With an access token: the key is fetched from NordVPN at build time.
/// let nord = NordVpn::with_token("<access token>").country("CH");
/// // Or with the key itself.
/// let nord = NordVpn::new("yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=")?.p2p();
/// # Ok(()) }
/// ```
#[derive(Clone, Debug)]
pub struct NordVpn {
    secret: Secret,
    addresses: Vec<IpAddr>,
    countries: Vec<String>,
    group: String,
}

#[derive(Clone)]
enum Secret {
    Key(Key),
    Token(String),
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Secret::Key(_) => f.write_str("Key(..)"),
            Secret::Token(_) => f.write_str("Token(..)"),
        }
    }
}

impl NordVpn {
    /// Use this NordLynx private key (base64).
    pub fn new(private_key: &str) -> Result<Self> {
        Ok(Self::with_secret(Secret::Key(private_key.parse()?)))
    }

    /// Fetch the private key with a Nord Account access token when the
    /// provider loads.
    pub fn with_token(token: &str) -> Self {
        Self::with_secret(Secret::Token(token.trim().to_string()))
    }

    fn with_secret(secret: Secret) -> Self {
        NordVpn {
            secret,
            addresses: vec!["10.5.0.2".parse().unwrap()],
            countries: Vec::new(),
            group: "legacy_standard".into(),
        }
    }

    /// Our address inside the tunnel. NordVPN gives everyone `10.5.0.2`, the
    /// default.
    pub fn address(mut self, address: &str) -> Result<Self> {
        self.addresses = parse_addresses("NordVPN", address)?;
        Ok(self)
    }

    /// Only use servers in these countries (ISO codes, e.g. `"NL"`).
    pub fn country(mut self, code: &str) -> Self {
        self.countries.push(code.to_string());
        self
    }

    /// Only use P2P servers. By default only NordVPN's "standard" servers are
    /// used (dedicated-IP servers need a separate subscription).
    pub fn p2p(mut self) -> Self {
        self.group = "legacy_p2p".into();
        self
    }

    pub(crate) fn endpoints_from(&self, private_key: &Key, list: Vec<Server>) -> Vec<Endpoint> {
        let mut endpoints = Vec::new();
        for server in list {
            if server.status != "online"
                || !server.groups.iter().any(|g| g.identifier == self.group)
            {
                continue;
            }
            let Some(peer_public_key) = server
                .technologies
                .iter()
                .filter(|t| t.identifier == "wireguard_udp")
                .flat_map(|t| &t.metadata)
                .find(|m| m.name == "public_key")
                .and_then(|m| m.value.parse::<Key>().ok())
            else {
                continue;
            };
            let Ok(ip) = server.station.parse::<IpAddr>() else {
                continue;
            };
            let location = server.locations.first();
            let country = location.map(|l| iso_country(&l.country.code));
            if !country_matches(&self.countries, country.as_deref()) {
                continue;
            }
            endpoints.push(Endpoint {
                provider: "nordvpn".into(),
                name: server.hostname,
                country,
                city: location.map(|l| l.country.city.name.clone()),
                wireguard: WireGuard {
                    private_key: private_key.clone(),
                    peer_public_key,
                    preshared_key: None,
                    server: SocketAddr::new(ip, 51820),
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

impl Provider for NordVpn {
    fn name(&self) -> Option<&str> {
        Some("nordvpn")
    }

    fn endpoints<'a>(&'a self, fetch: &'a Fetch) -> BoxFuture<'a, Result<Vec<Endpoint>>> {
        Box::pin(async move {
            let private_key = match &self.secret {
                Secret::Key(key) => key.clone(),
                Secret::Token(token) => {
                    let creds: Credentials = fetch
                        .http()
                        .get(CREDENTIALS_URL)
                        .basic_auth("token", Some(token))
                        .send()
                        .await?
                        .error_for_status()
                        .map_err(|e| Error::Config(format!("NordVPN access token: {e}")))?
                        .json()
                        .await?;
                    creds.nordlynx_private_key.parse()?
                }
            };
            Ok(self.endpoints_from(&private_key, fetch.json("nordvpn", SERVERS_URL).await?))
        })
    }
}

#[derive(Deserialize)]
struct Credentials {
    nordlynx_private_key: String,
}

#[derive(Deserialize)]
pub(crate) struct Server {
    hostname: String,
    #[serde(default)]
    station: String,
    #[serde(default)]
    status: String,
    #[serde(default)]
    locations: Vec<Location>,
    #[serde(default)]
    technologies: Vec<Technology>,
    #[serde(default)]
    groups: Vec<Group>,
}

#[derive(Deserialize)]
struct Location {
    country: Country,
}

#[derive(Deserialize)]
struct Country {
    code: String,
    #[serde(default)]
    city: City,
}

#[derive(Deserialize, Default)]
struct City {
    #[serde(default)]
    name: String,
}

#[derive(Deserialize)]
struct Technology {
    identifier: String,
    #[serde(default)]
    metadata: Vec<Metadata>,
}

#[derive(Deserialize)]
struct Metadata {
    name: String,
    #[serde(default)]
    value: String,
}

#[derive(Deserialize)]
struct Group {
    identifier: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str = "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=";

    fn server(host: &str, country: &str, groups: &str, status: &str) -> String {
        format!(
            r#"{{"groups":[{groups}],"hostname":"{host}","load":8,"locations":[{{"country":{{"city":{{"name":"London"}},"code":"{country}"}}}}],"station":"89.35.28.131","status":"{status}","technologies":[{{"identifier":"openvpn_udp","metadata":[]}},{{"identifier":"wireguard_udp","metadata":[{{"name":"public_key","value":"WBEzmcit5IBYxszAL6nW5wddp2TKnL+nuK2/z2evCWs="}}]}}]}}"#
        )
    }

    fn list() -> Vec<Server> {
        let std = r#"{"identifier":"europe"},{"identifier":"legacy_standard"},{"identifier":"legacy_p2p"}"#;
        let json = format!(
            "[{},{},{},{}]",
            server("uk765.nordvpn.com", "GB", std, "online"),
            server("nl1.nordvpn.com", "NL", std, "offline"),
            server(
                "us1.nordvpn.com",
                "US",
                r#"{"identifier":"legacy_dedicated_ip"}"#,
                "online"
            ),
            server(
                "de1.nordvpn.com",
                "DE",
                r#"{"identifier":"legacy_p2p"}"#,
                "online"
            ),
        );
        serde_json::from_str(&json).unwrap()
    }

    fn key() -> Key {
        KEY.parse().unwrap()
    }

    #[test]
    fn standard_online_servers() {
        let endpoints = NordVpn::new(KEY).unwrap().endpoints_from(&key(), list());
        assert_eq!(endpoints.len(), 1);
        let e = &endpoints[0];
        assert_eq!(e.name, "uk765.nordvpn.com");
        assert_eq!(e.country.as_deref(), Some("GB"));
        assert_eq!(e.city.as_deref(), Some("London"));
        assert_eq!(e.wireguard.server, "89.35.28.131:51820".parse().unwrap());
        assert_eq!(
            e.wireguard.addresses,
            ["10.5.0.2".parse::<IpAddr>().unwrap()]
        );
        assert_eq!(
            e.wireguard.dns,
            ["103.86.96.100".parse::<IpAddr>().unwrap()]
        );
    }

    #[test]
    fn filters() {
        let nord = NordVpn::new(KEY).unwrap();
        assert_eq!(nord.clone().p2p().endpoints_from(&key(), list()).len(), 2);
        assert_eq!(
            nord.clone()
                .country("de")
                .p2p()
                .endpoints_from(&key(), list())
                .len(),
            1
        );
        assert!(nord.country("FR").endpoints_from(&key(), list()).is_empty());
    }

    #[test]
    fn debug_hides_token() {
        let nord = NordVpn::with_token("e9f2c0ffee");
        assert!(!format!("{nord:?}").contains("e9f2c0ffee"));
    }

    #[tokio::test]
    #[ignore = "network"]
    async fn fetches_live_server_list() {
        let list: Vec<Server> = Fetch::direct(None)
            .unwrap()
            .json("nordvpn", SERVERS_URL)
            .await
            .unwrap();
        let nord = NordVpn::new(KEY).unwrap();
        let endpoints = nord.endpoints_from(&key(), list);
        assert!(endpoints.len() > 1000, "{}", endpoints.len());
        assert!(endpoints.iter().all(|e| e.country.is_some()));
    }
}
