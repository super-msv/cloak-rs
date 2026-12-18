use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::path::Path;

use super::{BoxFuture, Provider, country_matches};
use crate::{Endpoint, Error, Key, Result, WireGuard};

/// Endpoints from standard WireGuard (`wg-quick`) config files, which most VPN
/// providers can generate.
#[derive(Clone, Debug, Default)]
pub struct WgQuick {
    endpoints: Vec<Endpoint>,
    countries: Vec<String>,
}

impl WgQuick {
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds one config. `name` labels the endpoint in logs and in strategies.
    pub fn config(mut self, provider: &str, name: &str, text: &str) -> Result<Self> {
        self.endpoints.push(parse(provider, name, text)?);
        Ok(self)
    }

    /// Adds a config file; the endpoint is named after the file.
    pub fn file(self, provider: &str, path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        let text = crate::vault::read_to_string(path)?;
        let name = path
            .file_stem()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_default();
        self.config(provider, &name, &text)
            .map_err(|e| Error::Config(format!("{}: {e}", path.display())))
    }

    /// Adds every `*.conf` file in a directory.
    pub fn dir(mut self, provider: &str, path: impl AsRef<Path>) -> Result<Self> {
        let mut files: Vec<_> = std::fs::read_dir(path)?
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| p.extension().is_some_and(|ext| ext == "conf"))
            .collect();
        files.sort();
        for file in files {
            self = self.file(provider, file)?;
        }
        Ok(self)
    }

    /// Only use servers in these countries (ISO codes, e.g. `"CH"`), when known.
    pub fn country(mut self, code: &str) -> Self {
        self.countries.push(code.to_string());
        self
    }

    pub(crate) fn endpoints_mut(&mut self) -> &mut Vec<Endpoint> {
        &mut self.endpoints
    }
}

impl Provider for WgQuick {
    fn endpoints<'a>(&'a self, _: &'a reqwest::Client) -> BoxFuture<'a, Result<Vec<Endpoint>>> {
        let endpoints = self
            .endpoints
            .iter()
            .filter(|e| country_matches(&self.countries, e.country.as_deref()))
            .cloned()
            .collect();
        Box::pin(async move { Ok(endpoints) })
    }
}

fn parse(provider: &str, name: &str, text: &str) -> Result<Endpoint> {
    let bad = |msg: &str| Error::Config(format!("{name}: {msg}"));
    let mut section = "";
    let mut private_key = None;
    let mut peer_public_key = None;
    let mut preshared_key = None;
    let mut server = None;
    let mut addresses = Vec::new();
    let mut dns = Vec::new();
    let mut mtu = 1420;
    let mut keepalive = None;
    let mut peers = 0;

    for (number, line) in text.lines().enumerate() {
        let line = line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') {
            section = line;
            if section.eq_ignore_ascii_case("[Peer]") {
                peers += 1;
            }
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            // The line number, not the line: it may not be a WireGuard
            // file at all, and errors end up in logs.
            return Err(bad(&format!("line {} isn't `key = value`", number + 1)));
        };
        let (key, value) = (key.trim().to_ascii_lowercase(), value.trim());
        let list = || value.split(',').map(str::trim).filter(|s| !s.is_empty());

        match (section.to_ascii_lowercase().as_str(), key.as_str()) {
            ("[interface]", "privatekey") => private_key = Some(value.parse()?),
            ("[interface]", "address") => {
                for addr in list() {
                    let ip = addr.split('/').next().unwrap_or(addr);
                    addresses.push(ip.parse().map_err(|_| bad("invalid Address"))?);
                }
            }
            ("[interface]", "dns") => {
                // Search domains may be mixed in; keep only addresses.
                dns.extend(list().filter_map(|d| d.parse::<IpAddr>().ok()));
            }
            ("[interface]", "mtu") => mtu = value.parse().map_err(|_| bad("invalid MTU"))?,
            ("[peer]", "publickey") => peer_public_key = Some(value.parse()?),
            ("[peer]", "presharedkey") => preshared_key = Some(value.parse::<Key>()?),
            ("[peer]", "endpoint") => {
                server = Some(
                    value
                        .to_socket_addrs()
                        .ok()
                        .and_then(|mut a| a.next())
                        .ok_or_else(|| bad("Endpoint does not resolve"))?,
                )
            }
            ("[peer]", "persistentkeepalive") => keepalive = value.parse().ok(),
            _ => {}
        }
    }

    if peers != 1 {
        return Err(bad("expected exactly one [Peer]"));
    }
    let server: SocketAddr = server.ok_or_else(|| bad("missing Endpoint"))?;
    if addresses.is_empty() {
        return Err(bad("missing Address"));
    }
    Ok(Endpoint {
        provider: provider.to_string(),
        name: name.to_string(),
        country: None,
        city: None,
        wireguard: WireGuard {
            private_key: private_key.ok_or_else(|| bad("missing PrivateKey"))?,
            peer_public_key: peer_public_key.ok_or_else(|| bad("missing PublicKey"))?,
            preshared_key,
            server,
            addresses,
            dns,
            mtu,
            keepalive,
            obfuscation: Default::default(),
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const CONF: &str = "
[Interface]
# Key for test
PrivateKey = yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=
Address = 10.2.0.2/32, fd00::2/128
DNS = 10.2.0.1

[Peer]
# CH#12
PublicKey = xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=
AllowedIPs = 0.0.0.0/0
Endpoint = 192.0.2.10:51820
PersistentKeepalive = 25
";

    #[test]
    fn parses_config() {
        let e = parse("proton", "CH-12", CONF).unwrap();
        assert_eq!(e.wireguard.server, "192.0.2.10:51820".parse().unwrap());
        assert_eq!(e.wireguard.addresses.len(), 2);
        assert_eq!(e.wireguard.dns, vec!["10.2.0.1".parse::<IpAddr>().unwrap()]);
        assert_eq!(e.wireguard.keepalive, Some(25));
        assert_eq!(e.wireguard.mtu, 1420);
    }

    #[test]
    fn rejects_bad_key() {
        let conf = CONF.replace("yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=", "nope");
        assert!(parse("x", "y", &conf).is_err());
    }
}
