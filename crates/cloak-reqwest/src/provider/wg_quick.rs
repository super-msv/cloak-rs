use std::net::{IpAddr, SocketAddr};
use std::path::Path;

use super::{BoxFuture, Fetch, Provider, country_matches};
use crate::{Endpoint, Error, Key, Result, WireGuard};

/// Endpoints from standard WireGuard (`wg-quick`) config files, which most VPN
/// providers can generate.
///
/// # Examples
///
/// ```no_run
/// # fn run() -> cloak_reqwest::Result<()> {
/// use cloak_reqwest::provider::WgQuick;
///
/// // Cloudflare WARP, from `wgcf generate`.
/// let warp = WgQuick::new().file("warp", "wgcf-profile.conf")?;
/// // A folder of another VPN's configs, all in one country.
/// let torguard = WgQuick::new().dir("torguard", "/home/me/vpn/torguard")?.country("US");
/// # Ok(()) }
/// ```
#[derive(Clone, Debug, Default)]
pub struct WgQuick {
    endpoints: Vec<Endpoint>,
    countries: Vec<String>,
    /// Endpoints whose `Endpoint` is a name: their index and the name
    /// (`host:port`), looked up when the endpoints are asked for, the way
    /// cloak's other lookups before a tunnel are made (DNS over HTTPS by
    /// default).
    names: Vec<(usize, String)>,
}

impl WgQuick {
    /// An empty set of configs.
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds one config. `name` labels the endpoint in logs and in strategies.
    pub fn config(mut self, provider: &str, name: &str, text: &str) -> Result<Self> {
        let named = std::cell::RefCell::new(None);
        let endpoint = parse_with(provider, name, text, |value| {
            let (_, port) = value.rsplit_once(':')?;
            let port: u16 = port.parse().ok()?;
            *named.borrow_mut() = Some(value.to_string());
            Some(SocketAddr::new(crate::doh::UNRESOLVED, port))
        })?;
        if let Some(value) = named.into_inner() {
            self.names.push((self.endpoints.len(), value));
        }
        self.endpoints.push(endpoint);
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
    fn endpoints<'a>(&'a self, fetch: &'a Fetch) -> BoxFuture<'a, Result<Vec<Endpoint>>> {
        Box::pin(async move {
            let mut endpoints = self.endpoints.clone();
            let wanted: Vec<usize> = (0..endpoints.len())
                .filter(|&i| country_matches(&self.countries, endpoints[i].country.as_deref()))
                .collect();
            let names: Vec<&(usize, String)> = self
                .names
                .iter()
                .filter(|(i, _)| wanted.contains(i))
                .collect();
            if !names.is_empty() {
                let hosts = names
                    .iter()
                    .filter_map(|(_, v)| v.rsplit_once(':').map(|(h, _)| h.to_string()));
                let found = fetch.resolve_hosts(hosts).await;
                for (i, value) in names {
                    let host = value.rsplit_once(':').map_or(value.as_str(), |(h, _)| h);
                    let Some(ip) = found.get(host) else {
                        return Err(Error::Config(format!(
                            "{}: {}",
                            endpoints[*i].name,
                            unresolved(value)
                        )));
                    };
                    endpoints[*i].wireguard.server.set_ip(*ip);
                }
            }
            Ok(wanted.into_iter().map(|i| endpoints[i].clone()).collect())
        })
    }
}

#[cfg(test)]
fn parse(provider: &str, name: &str, text: &str) -> Result<Endpoint> {
    parse_with(provider, name, text, |_| None)
}

/// [`parse`], looking `Endpoint` names up with `lookup`.
fn parse_with(
    provider: &str,
    name: &str,
    text: &str,
    lookup: impl Fn(&str) -> Option<SocketAddr>,
) -> Result<Endpoint> {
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
                server = Some(match value.parse::<SocketAddr>() {
                    Ok(addr) => addr,
                    Err(_) => lookup(value).ok_or_else(|| bad(&unresolved(value)))?,
                })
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
            quantum: Default::default(),
        },
    })
}

/// Why an `Endpoint` given as a name can't be used, and what to do. With
/// no tunnel up yet the name is looked up around the VPN (over DNS over
/// HTTPS unless asked otherwise), so the surest fix is an address in the
/// file.
fn unresolved(value: &str) -> String {
    format!(
        "Endpoint `{value}` is a name and it couldn't be looked up (no network, \
         the DNS-over-HTTPS resolvers blocked: --bootstrap-dns names others, or \
         a kill switch holding). Write the \
         server's IP address in Endpoint, or set the configs up again with \
         `cloak setup` while online: it stores the address. To use the \
         internet without the VPN meanwhile, lift the kill switch: `cloak help \
         kill-switch` says how"
    )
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
    fn unresolvable_name_says_what_to_do() {
        let conf = CONF.replace("192.0.2.10:51820", "vpn.example:51820");
        let found = parse_with("x", "y", &conf, |v| {
            (v == "vpn.example:51820").then(|| "192.0.2.7:51820".parse().unwrap())
        });
        assert_eq!(
            found.unwrap().wireguard.server,
            "192.0.2.7:51820".parse().unwrap()
        );
        let e = parse_with("x", "y", &conf, |_| None)
            .unwrap_err()
            .to_string();
        assert!(e.contains("vpn.example:51820"), "{e}");
        assert!(e.contains("IP address") && e.contains("cloak setup"), "{e}");
        assert!(e.contains("cloak help kill-switch"), "{e}");
        // IPv6 literals need no lookup.
        let v6 = CONF.replace("192.0.2.10:51820", "[2001:db8::1]:51820");
        assert_eq!(
            parse_with("x", "y", &v6, |_| None)
                .unwrap()
                .wireguard
                .server,
            "[2001:db8::1]:51820".parse().unwrap()
        );
    }

    #[test]
    fn rejects_bad_key() {
        let conf = CONF.replace("yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=", "nope");
        assert!(parse("x", "y", &conf).is_err());
    }
}
