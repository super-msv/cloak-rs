//! The configuration file, `/etc/cloak/vpn.toml` by default.

use std::collections::BTreeMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};

use cloak_policy::rules::{BLOCK, DIRECT, RuleConfig};
use serde::Deserialize;
/// The profile used when the file defines none: every provider with
/// credentials, default options.
pub const DEFAULT_PROFILE: &str = "vpn";

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Where connections no rule matches go: a profile, "direct" or "block".
    #[serde(default = "default_route")]
    pub default: String,

    /// Block everything that tries to leave any other way than through
    /// cloak. Stays in place if the daemon dies, until `cloak-vpn down`.
    /// The local network (printers, NAS, the router) stays reachable.
    #[serde(default = "yes")]
    pub kill_switch: bool,

    /// Refuse IPv6 connections (cloak only carries IPv4), so programs fall
    /// back to IPv4 right away instead of leaking around the VPN.
    #[serde(default = "yes")]
    pub block_ipv6: bool,

    /// UDP other than DNS (games, voice and video calls, QUIC): "block"
    /// (programs fall back to TCP where they can) or "direct" (it works,
    /// but goes out from your own address, around the VPN). cloak's tunnels
    /// carry TCP only.
    #[serde(default)]
    pub udp: Udp,

    /// A group whose members may use `cloak-vpn` without root (monitor,
    /// pause, set, …). By default only root may.
    pub control_group: Option<String>,

    #[serde(default)]
    pub block: Block,

    #[serde(default)]
    pub dns: Dns,

    /// Directory of `*.env` credential files, as for the other cloak tools.
    #[serde(default = "default_env_dir")]
    pub env_dir: PathBuf,

    #[serde(default)]
    pub network: Network,

    /// VPN profiles: each one a pool of endpoints with its own options, the
    /// same as the command line tools' (`country`, `strategy`, `sticky`,
    /// `provider`, `ivpn_multihop`, …).
    #[serde(default)]
    pub profiles: BTreeMap<String, toml::Table>,

    /// Rules, tried in order; the first match decides.
    #[serde(default, rename = "rule")]
    pub rules: Vec<RuleConfig>,
}

impl Config {
    /// Profiles that something routes to (the default or a rule), the only
    /// ones worth connecting.
    pub fn used_profiles(&self) -> Vec<String> {
        self.used_profiles_with(&[])
    }

    /// The same, with rules added at runtime.
    pub fn used_profiles_with(&self, extra: &[RuleConfig]) -> Vec<String> {
        let mut used: Vec<String> = std::iter::once(&self.default)
            .chain(self.rules.iter().map(|r| &r.route))
            .chain(extra.iter().map(|r| &r.route))
            .filter(|r| *r != DIRECT && *r != BLOCK)
            .cloned()
            .collect();
        used.sort();
        used.dedup();
        used
    }
}

/// What the system routes into cloak.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Routes {
    /// Everything (the usual).
    #[default]
    All,
    /// Only cloak's own addresses: names resolved through cloak go through
    /// it, everything else is left alone. macOS and Windows.
    Cloak,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Deserialize, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Udp {
    #[default]
    Block,
    Direct,
}

/// DNS blocking, like Pi-hole or NextDNS.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Block {
    /// Whether blocking is on (`cloak-vpn block on|off` changes it at runtime).
    #[serde(default = "yes")]
    pub enabled: bool,
    /// Blocklists: presets (`cloak-vpn blocklists` lists them), URLs or files.
    #[serde(default = "default_lists")]
    pub lists: Vec<String>,
    /// Never blocked, whatever the lists say.
    #[serde(default)]
    pub allow: Vec<String>,
    /// Always blocked.
    #[serde(default)]
    pub deny: Vec<String>,
    /// How often lists are downloaded again (through the VPN).
    #[serde(default = "default_refresh")]
    pub refresh_hours: u64,
    #[serde(default = "default_cache_dir")]
    pub cache_dir: PathBuf,
}

impl Default for Block {
    fn default() -> Self {
        toml::from_str("").expect("defaults")
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Dns {
    /// How the system is pointed at cloak's DNS: "auto" (systemd-resolved
    /// if it's running, else /etc/resolv.conf), "resolved", "resolv.conf",
    /// or "none" (leave it alone).
    #[serde(default)]
    pub mode: DnsMode,
    /// Servers that resolve names for "direct" connections. Default: the
    /// system's own servers from /etc/resolv.conf, else 9.9.9.9 and 1.1.1.1.
    #[serde(default)]
    pub direct_servers: Vec<String>,
}

impl Default for Dns {
    fn default() -> Self {
        Dns {
            mode: DnsMode::Auto,
            direct_servers: Vec::new(),
        }
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Deserialize)]
pub enum DnsMode {
    #[default]
    #[serde(rename = "auto")]
    Auto,
    #[serde(rename = "resolved")]
    Resolved,
    #[serde(rename = "resolv.conf")]
    ResolvConf,
    #[serde(rename = "none")]
    None,
}

/// Low-level settings; the defaults rarely need changing.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Network {
    #[serde(default = "default_interface")]
    pub interface: String,
    /// The TUN device's /24 subnet: cloak answers on .1, the system uses .2.
    #[serde(default = "default_subnet")]
    pub subnet: Ipv4Addr,
    #[serde(default = "default_mtu")]
    pub mtu: usize,
    /// "all" (default), or "cloak": only names resolved through cloak.
    #[serde(default)]
    pub routes: Routes,
    /// Firewall mark on cloak's own traffic, and the routing table number.
    #[serde(default = "default_mark")]
    pub mark: u32,
    /// Priority of cloak's two routing rules (it uses this and the next).
    #[serde(default = "default_rule_priority")]
    pub rule_priority: u32,
    /// Where the control socket and state live.
    #[serde(default = "default_runtime_dir")]
    pub runtime_dir: PathBuf,
    /// Where changes made with `set`, `block` and `allow` are kept across
    /// restarts.
    #[serde(default = "default_state_dir")]
    pub state_dir: PathBuf,
}

impl Default for Network {
    fn default() -> Self {
        toml::from_str("").expect("defaults")
    }
}

impl Network {
    /// cloak's address on the TUN device: gateway and DNS server.
    pub fn gateway(&self) -> Ipv4Addr {
        let [a, b, c, _] = self.subnet.octets();
        Ipv4Addr::new(a, b, c, 1)
    }

    /// The system's address on the TUN device.
    pub fn local(&self) -> Ipv4Addr {
        let [a, b, c, _] = self.subnet.octets();
        Ipv4Addr::new(a, b, c, 2)
    }
}

/// The configuration file's usual place: /etc/cloak/vpn.toml, or
/// %ProgramData%\cloak\vpn.toml on Windows.
pub fn default_path() -> PathBuf {
    default_env_dir().join("vpn.toml")
}

/// Windows: %ProgramData%\cloak, where everything system-wide lives.
#[cfg(windows)]
pub(crate) fn program_data() -> PathBuf {
    std::env::var_os("ProgramData")
        .map(PathBuf::from)
        .unwrap_or_else(|| r"C:\ProgramData".into())
        .join("cloak")
}

impl Config {
    /// Reads the file; a missing default file means an empty configuration
    /// (everything through the VPN).
    pub fn load(path: &Path) -> Result<Config, String> {
        let text = match std::fs::read_to_string(path) {
            Ok(text) => text,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound && path == default_path() => {
                String::new()
            }
            Err(e) => return Err(format!("{}: {e}", path.display())),
        };
        Config::parse(&text).map_err(|e| format!("{}: {e}", path.display()))
    }

    pub fn parse(text: &str) -> Result<Config, String> {
        let config: Config = toml::from_str(text).map_err(|e| e.to_string())?;
        config.validate()?;
        Ok(config)
    }

    /// Profile names, with the implicit default profile when none is defined.
    pub fn profile_names(&self) -> Vec<String> {
        if self.profiles.is_empty() {
            vec![DEFAULT_PROFILE.to_string()]
        } else {
            self.profiles.keys().cloned().collect()
        }
    }

    pub fn validate(&self) -> Result<(), String> {
        let names = self.profile_names();
        for name in self.profiles.keys() {
            if name == DIRECT || name == BLOCK {
                return Err(format!("`{name}` is reserved and can't name a profile"));
            }
        }
        let check = |route: &str, what: &str| {
            if route == DIRECT || route == BLOCK || names.iter().any(|n| n == route) {
                Ok(())
            } else {
                Err(format!(
                    "{what} routes to `{route}`, which is not a profile ({}), \"direct\" or \"block\"",
                    names.join(", ")
                ))
            }
        };
        check(&self.default, "`default`")?;
        for (i, rule) in self.rules.iter().enumerate() {
            let what = match &rule.name {
                Some(name) => format!("rule `{name}`"),
                None => format!("rule {}", i + 1),
            };
            check(&rule.route, &what)?;
        }
        if self.network.routes == Routes::Cloak && self.kill_switch {
            return Err(
                "network.routes = \"cloak\" leaves other traffic alone, so it needs \
                 kill_switch = false"
                    .into(),
            );
        }
        if self.network.mark == 0 {
            return Err("network.mark must not be 0".into());
        }
        Ok(())
    }
}

/// The direct DNS servers as socket addresses (port 53 unless given).
pub fn parse_servers(servers: &[String]) -> Result<Vec<SocketAddr>, String> {
    servers
        .iter()
        .map(|s| {
            s.parse::<SocketAddr>()
                .or_else(|_| {
                    s.parse::<std::net::IpAddr>()
                        .map(|ip| SocketAddr::new(ip, 53))
                })
                .map_err(|_| format!("dns.direct_servers: `{s}` is not an IP address"))
        })
        .collect()
}

fn default_route() -> String {
    DEFAULT_PROFILE.into()
}
/// Ads, trackers and malware, out of the box.
pub fn default_lists() -> Vec<String> {
    vec!["ads".into(), "threats".into()]
}
fn default_refresh() -> u64 {
    24
}
fn default_cache_dir() -> PathBuf {
    #[cfg(target_os = "linux")]
    return "/var/cache/cloak".into();
    // Not /Library/Caches: anyone may write there.
    #[cfg(target_os = "macos")]
    return "/Library/Application Support/cloak-vpn/cache".into();
    #[cfg(windows)]
    return program_data().join("cache");
}
fn yes() -> bool {
    true
}
fn default_env_dir() -> PathBuf {
    #[cfg(unix)]
    return "/etc/cloak".into();
    #[cfg(windows)]
    return program_data();
}
fn default_interface() -> String {
    // macOS names utun interfaces itself.
    if cfg!(target_os = "macos") {
        "utun".into()
    } else if cfg!(windows) {
        "cloak".into()
    } else {
        "cloak0".into()
    }
}
fn default_subnet() -> Ipv4Addr {
    Ipv4Addr::new(10, 89, 0, 0)
}
fn default_mtu() -> usize {
    1500
}
fn default_mark() -> u32 {
    0xc10a
}
fn default_rule_priority() -> u32 {
    31000
}
fn default_state_dir() -> PathBuf {
    #[cfg(target_os = "linux")]
    return "/var/lib/cloak-vpn".into();
    #[cfg(target_os = "macos")]
    return "/Library/Application Support/cloak-vpn".into();
    #[cfg(windows)]
    return program_data().join("state");
}
pub fn default_runtime_dir() -> PathBuf {
    #[cfg(target_os = "linux")]
    return "/run/cloak-vpn".into();
    #[cfg(target_os = "macos")]
    return "/var/run/cloak-vpn".into();
    #[cfg(windows)]
    return program_data().join("run");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_file_sends_everything_through_the_vpn() {
        let c = Config::parse("").unwrap();
        assert_eq!(c.default, "vpn");
        assert_eq!(c.profile_names(), ["vpn"]);
        assert!(c.kill_switch);
        assert_eq!(c.used_profiles(), ["vpn"]);
        assert!(c.block.enabled);
        assert_eq!(c.block.lists, ["ads", "threats"]);
        assert_eq!(c.network.interface, default_interface());
        assert_eq!(c.network.gateway(), Ipv4Addr::new(10, 89, 0, 1));
    }

    #[test]
    fn full_example() {
        let c = Config::parse(
            r#"
            default = "block"
            [block]
            lists = ["ads", "gafam"]
            deny = ["tiktok.com"]
            [dns]
            mode = "resolv.conf"
            direct_servers = ["192.168.1.1", "9.9.9.9:5353"]
            [profiles.swiss]
            country = ["ch"]
            sticky = 600
            [profiles.rotate]
            [[rule]]
            hosts = ["*.example.com"]
            route = "swiss"
            [[rule]]
            name = "games"
            users = ["steam", 1001]
            ports = [27015, "27000-27100"]
            route = "direct"
            "#,
        )
        .unwrap();
        assert_eq!(c.profile_names(), ["rotate", "swiss"]);
        assert_eq!(c.used_profiles(), ["swiss"], "rotate isn't routed to");
        assert_eq!(c.block.lists, ["ads", "gafam"]);
        assert_eq!(c.rules.len(), 2);
        assert_eq!(c.dns.mode, DnsMode::ResolvConf);
        assert_eq!(
            parse_servers(&c.dns.direct_servers).unwrap()[1].port(),
            5353
        );
    }

    #[test]
    fn unknown_routes_and_keys_are_errors() {
        let e = Config::parse("default = \"nowhere\"").unwrap_err();
        assert!(e.contains("not a profile"), "{e}");
        let e = Config::parse("[[rule]]\nhost = [\"x\"]\nroute = \"direct\"").unwrap_err();
        assert!(e.contains("unknown field `host`"), "{e}");
        let e = Config::parse("[profiles.direct]").unwrap_err();
        assert!(e.contains("reserved"), "{e}");
    }
}

#[test]
fn passthrough_needs_no_profiles() {
    let c = Config::parse("default = \"direct\"\n[block]\nlists = [\"ads\"]").unwrap();
    assert!(c.used_profiles().is_empty());
}
