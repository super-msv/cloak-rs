use std::net::{IpAddr, SocketAddr};
use std::path::Path;

use serde::Deserialize;

use super::{BoxFuture, Fetch, Provider, WgQuick, country_matches};
use crate::{Endpoint, Error, Key, Result, WireGuard};

/// Proton VPN's server list as published by the gluetun project, which
/// refreshes it from Proton's (login-only) API.
pub const DEFAULT_SERVER_LIST: &str =
    "https://raw.githubusercontent.com/qdm12/gluetun-servers/HEAD/pkg/servers/protonvpn.json";

/// Proton VPN over WireGuard.
///
/// Two ways to supply servers, which can be combined:
///
/// - [`key`](Self::key): one WireGuard private key works on every Proton
///   server. Get it from any config generated at
///   <https://account.protonvpn.com/downloads> (its `PrivateKey` and
///   `Address` lines). The server list is fetched at build time.
/// - [`config_dir`](Self::config_dir) and friends: the downloaded `.conf`
///   files themselves, one server each.
///
/// Proton's own server API needs a logged-in session, so the list comes from
/// the [gluetun project](https://github.com/qdm12/gluetun-servers)'s
/// `protonvpn.json`, which it refreshes from that API. Each server's
/// public key comes from that list, and the tunnel only works with a server
/// holding the matching private key, so the list decides *which* machines you
/// connect to. Use [`server_list_url`](Self::server_list_url) or
/// [`server_list_json`](Self::server_list_json) to supply your own.
///
/// # Examples
///
/// ```no_run
/// # fn run() -> cloak_reqwest::Result<()> {
/// use cloak_reqwest::provider::Proton;
///
/// let key = "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=";
/// let proton = Proton::new().key(key, "10.2.0.2")?.secure_core().country("SE");
/// // Or only the configs you downloaded.
/// let proton = Proton::new().config_dir("/home/me/vpn/proton")?;
/// # Ok(()) }
/// ```
#[derive(Clone, Debug, Default)]
pub struct Proton {
    configs: WgQuick,
    key: Option<(Key, IpAddr)>,
    list: ListSource,
    countries: Vec<String>,
    secure_core: bool,
    free_only: bool,
}

#[derive(Clone, Debug, Default)]
enum ListSource {
    #[default]
    Default,
    Url(String),
    Json(String),
}

impl Proton {
    /// An empty provider: add a key (and choose servers), or config files.
    pub fn new() -> Self {
        Self::default()
    }

    /// Use every Proton server with this key. `private_key` is base64;
    /// `address` is the config's `Address` (usually `10.2.0.2`, a `/32`
    /// suffix is accepted).
    pub fn key(mut self, private_key: &str, address: &str) -> Result<Self> {
        let address = address.trim();
        let ip = address.split('/').next().unwrap_or(address);
        let ip = ip
            .parse()
            .map_err(|_| Error::Config(format!("invalid Proton address `{address}`")))?;
        self.key = Some((private_key.parse()?, ip));
        Ok(self)
    }

    /// Fetch the server list from this URL instead (same JSON format).
    pub fn server_list_url(mut self, url: &str) -> Self {
        self.list = ListSource::Url(url.to_string());
        self
    }

    /// Use this server list instead of fetching one (same JSON format).
    pub fn server_list_json(mut self, json: impl Into<String>) -> Self {
        self.list = ListSource::Json(json.into());
        self
    }

    /// Only use servers whose traffic exits in these countries (e.g. `"CH"`).
    pub fn country(mut self, code: &str) -> Self {
        self.countries.push(code.to_string());
        self
    }

    /// Use only Secure Core servers: traffic enters through a Proton server in
    /// Switzerland, Iceland or Sweden and exits in another country. Without
    /// this, only regular servers are used. Applies to [`key`](Self::key).
    pub fn secure_core(mut self) -> Self {
        self.secure_core = true;
        self
    }

    /// Use only servers available on Proton's free plan. Applies to
    /// [`key`](Self::key).
    pub fn free_only(mut self) -> Self {
        self.free_only = true;
        self
    }

    /// Adds every `*.conf` file in a directory.
    pub fn config_dir(mut self, path: impl AsRef<Path>) -> Result<Self> {
        self.configs = self.configs.dir("proton", path)?;
        self.label();
        Ok(self)
    }

    /// Adds one config file.
    pub fn config_file(mut self, path: impl AsRef<Path>) -> Result<Self> {
        self.configs = self.configs.file("proton", path)?;
        self.label();
        Ok(self)
    }

    /// Adds one config given as text; `name` labels the endpoint.
    pub fn config(mut self, name: &str, text: &str) -> Result<Self> {
        self.configs = self.configs.config("proton", name, text)?;
        self.label();
        Ok(self)
    }

    /// Config files are named like `CH-12`, `wg-CH-12` or `CH-NL-1`; take the
    /// first two-letter part as the country.
    fn label(&mut self) {
        for e in self
            .configs
            .endpoints_mut()
            .iter_mut()
            .filter(|e| e.country.is_none())
        {
            e.country = e
                .name
                .split(['-', '_', '#', ' '])
                .find(|part| part.len() == 2 && part.chars().all(|c| c.is_ascii_alphabetic()))
                .map(|c| c.to_ascii_uppercase());
        }
    }

    pub(crate) fn endpoints_from(&self, list: ServerList) -> Vec<Endpoint> {
        let Some((private_key, address)) = &self.key else {
            return Vec::new();
        };
        let mut endpoints = Vec::new();
        for server in list.servers {
            if server.vpn != "wireguard"
                || server.secure_core != self.secure_core
                || (self.free_only && !server.free)
            {
                continue;
            }
            let (Some(ip), Ok(peer_public_key)) = (server.ips.first(), server.wgpubkey.parse())
            else {
                continue;
            };
            let country = exit_country(&server.server_name, server.secure_core);
            if !country_matches(&self.countries, country.as_deref()) {
                continue;
            }
            endpoints.push(Endpoint {
                provider: "proton".into(),
                name: server.server_name,
                country,
                city: Some(server.city),
                wireguard: WireGuard {
                    private_key: private_key.clone(),
                    peer_public_key,
                    preshared_key: None,
                    server: SocketAddr::new(*ip, 51820),
                    addresses: vec![*address],
                    dns: vec!["10.2.0.1".parse().unwrap()],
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

/// `CH#12` exits in CH, `CA-FREE#25` in CA, `US-NY#3` in US; a Secure Core
/// server `CH-AR#2` enters in CH and exits in AR.
fn exit_country(server_name: &str, secure_core: bool) -> Option<String> {
    let prefix = server_name.split('#').next()?;
    let mut parts = prefix.split('-');
    let first = parts.next();
    let code = if secure_core { parts.next() } else { first }?;
    match code.to_ascii_uppercase().as_str() {
        // Proton says UK; the ISO code is GB.
        "UK" => Some("GB".into()),
        code if code.len() == 2 => Some(code.into()),
        _ => None,
    }
}

impl Provider for Proton {
    fn name(&self) -> Option<&str> {
        Some("proton")
    }

    fn endpoints<'a>(&'a self, fetch: &'a Fetch) -> BoxFuture<'a, Result<Vec<Endpoint>>> {
        Box::pin(async move {
            let mut endpoints: Vec<Endpoint> = self
                .configs
                .endpoints(fetch)
                .await?
                .into_iter()
                .filter(|e| country_matches(&self.countries, e.country.as_deref()))
                .collect();
            if self.key.is_some() {
                let list: ServerList = match &self.list {
                    ListSource::Json(json) => serde_json::from_str(json)
                        .map_err(|e| Error::Config(format!("Proton server list: {e}")))?,
                    source => {
                        let url = match source {
                            ListSource::Url(url) => url.as_str(),
                            _ => DEFAULT_SERVER_LIST,
                        };
                        let name = if url == DEFAULT_SERVER_LIST {
                            "proton".to_string()
                        } else {
                            super::fetch::named_after("proton", url)
                        };
                        fetch.json(&name, url).await?
                    }
                };
                endpoints.extend(self.endpoints_from(list));
            }
            Ok(endpoints)
        })
    }
}

#[derive(Deserialize)]
pub(crate) struct ServerList {
    servers: Vec<Server>,
}

#[derive(Deserialize)]
struct Server {
    vpn: String,
    server_name: String,
    #[serde(default)]
    city: String,
    #[serde(default)]
    wgpubkey: String,
    #[serde(default)]
    ips: Vec<IpAddr>,
    #[serde(default)]
    secure_core: bool,
    #[serde(default)]
    free: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str = "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=";
    const PEER: &str = "xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=";

    fn list() -> String {
        let server = |name: &str, extra: &str| {
            format!(
                r#"{{"vpn":"wireguard","country":"X","city":"Town","server_name":"{name}","hostname":"h","wgpubkey":"{PEER}","ips":["192.0.2.1","192.0.2.2"]{extra}}}"#
            )
        };
        format!(
            r#"{{"version":1,"timestamp":1,"servers":[{},{},{},{},{}]}}"#,
            server("CH#12", ""),
            server("US-NY#3", r#","stream":true"#),
            server("CA-FREE#25", r#","free":true"#),
            server("CH-AR#2", r#","secure_core":true"#),
            r#"{"vpn":"openvpn","server_name":"CH#12","ips":["192.0.2.9"]}"#,
        )
    }

    fn names(p: Proton) -> Vec<(String, Option<String>)> {
        p.endpoints_from(serde_json::from_str(&list()).unwrap())
            .into_iter()
            .map(|e| (e.name, e.country))
            .collect()
    }

    fn proton() -> Proton {
        Proton::new().key(KEY, "10.2.0.2/32").unwrap()
    }

    #[test]
    fn regular_servers_by_default() {
        let got = names(proton());
        let want = [("CH#12", "CH"), ("US-NY#3", "US"), ("CA-FREE#25", "CA")];
        assert_eq!(got.len(), want.len());
        for ((name, country), (wn, wc)) in got.iter().zip(want) {
            assert_eq!((name.as_str(), country.as_deref()), (wn, Some(wc)));
        }
    }

    #[test]
    fn secure_core_exits_in_second_country() {
        let got = names(proton().secure_core());
        assert_eq!(got, [("CH-AR#2".to_string(), Some("AR".to_string()))]);
    }

    #[test]
    fn filters() {
        assert_eq!(names(proton().free_only()).len(), 1);
        assert_eq!(names(proton().country("us")).len(), 1);
        assert_eq!(exit_country("UK#525", false).as_deref(), Some("GB"));
    }

    #[test]
    fn endpoint_settings() {
        let e = &proton().endpoints_from(serde_json::from_str(&list()).unwrap())[0];
        assert_eq!(e.wireguard.server, "192.0.2.1:51820".parse().unwrap());
        assert_eq!(
            e.wireguard.addresses,
            ["10.2.0.2".parse::<IpAddr>().unwrap()]
        );
        assert_eq!(e.wireguard.dns, ["10.2.0.1".parse::<IpAddr>().unwrap()]);
    }

    #[tokio::test]
    #[ignore = "network"]
    async fn fetches_live_server_list() {
        let endpoints = proton()
            .endpoints(&Fetch::direct(None).unwrap())
            .await
            .unwrap();
        assert!(endpoints.len() > 500, "{}", endpoints.len());
        let sc = proton()
            .secure_core()
            .endpoints(&Fetch::direct(None).unwrap())
            .await
            .unwrap();
        assert!(!sc.is_empty());
    }
}
