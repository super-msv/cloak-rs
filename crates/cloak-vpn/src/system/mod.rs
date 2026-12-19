//! Putting the system's traffic through cloak, and back: the TUN device's
//! address and routes, DNS, and the kill switch (Linux, macOS, Windows).
//!
//! Everything done is recorded in a state file first, so `down` can undo it
//! even after a crash.

use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::config::Config;

#[cfg(target_os = "linux")]
mod linux;
#[cfg(all(feature = "sim", target_os = "linux"))]
#[doc(hidden)]
pub mod sim;
#[cfg(target_os = "linux")]
pub use linux::*;

#[cfg(target_os = "macos")]
mod macos;
#[cfg(target_os = "macos")]
pub use macos::*;

#[cfg(any(target_os = "macos", test))]
mod pf;

#[cfg(windows)]
mod wfp;
#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub use windows::*;

/// The kill switch's nftables table (Linux).
pub const NFT_TABLE: &str = "cloak_vpn";

/// The kill switch's pf anchor (macOS).
pub const PF_ANCHOR: &str = "com.apple/cloak-vpn";

/// The key of the kill switch's WFP sublayer (Windows), where its filters
/// are.
pub const WFP_SUBLAYER: u128 = 0x6c0a_7e1d_2b5f_4c3a_9e8d_c10a_c10a_0001;

/// The placeholder addresses cloak's DNS hands out (cloak-netstack's
/// fake DNS).
#[cfg_attr(target_os = "linux", allow(dead_code))]
const FAKE_RANGE: &str = "198.18.0.0/15";

/// Where cloak itself connects around the VPN: a VPN server, a direct DNS
/// server or a direct connection. Where the kill switch can't tell cloak's
/// own packets apart (macOS), it lets exactly these through.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Allowed {
    pub tcp: bool,
    pub addr: std::net::SocketAddr,
}

impl Allowed {
    pub fn udp(addr: std::net::SocketAddr) -> Allowed {
        Allowed { tcp: false, addr }
    }

    pub fn tcp(addr: std::net::SocketAddr) -> Allowed {
        Allowed { tcp: true, addr }
    }
}

pub fn state_path(runtime_dir: &Path) -> PathBuf {
    runtime_dir.join("state.json")
}

/// The state left by a previous `up`, if any.
pub fn leftover(runtime_dir: &Path) -> Option<State> {
    let text = std::fs::read(state_path(runtime_dir)).ok()?;
    serde_json::from_slice(&text).ok()
}

/// Records what `up` is about to change.
fn save(runtime_dir: &Path, state: &State) -> io::Result<()> {
    std::fs::create_dir_all(runtime_dir)?;
    // Anyone may look for the record (not read it): every command checks
    // whether the kill switch is held.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(runtime_dir)?.permissions().mode();
        if mode & 0o011 != 0o011 {
            std::fs::set_permissions(runtime_dir, std::fs::Permissions::from_mode(mode | 0o011))?;
        }
    }
    let bytes = serde_json::to_vec_pretty(state).expect("serializable");
    #[cfg(unix)]
    return crate::folders::write_private(&state_path(runtime_dir), &bytes, None)
        .map_err(io::Error::other);
    #[cfg(not(unix))]
    std::fs::write(state_path(runtime_dir), bytes)
}

/// Whether the kill switch's and IPv6 block's firewall rules are in place
/// as `config` wants them, for `cloak doctor --leaks`: `{"checked": true,
/// "missing": [...]}`, or `{"checked": false, "why": ...}`.
pub fn firewall_check(config: &Config) -> serde_json::Value {
    let wanted = config.kill_switch || config.block_ipv6;
    #[cfg(target_os = "linux")]
    let found = output("nft", &["list", "table", "inet", NFT_TABLE])
        .map(Some)
        .or_else(|e| {
            if e.to_string().contains("No such file") {
                Ok(None)
            } else {
                Err(e)
            }
        })
        .map(|t| missing_nft(t.as_deref(), config));
    #[cfg(target_os = "macos")]
    let found = output("pfctl", &["-a", PF_ANCHOR, "-sr"]).map(|t| {
        missing_pf(
            Some(&t)
                .filter(|t| !t.trim().is_empty())
                .map(|t| t.as_str()),
            config,
        )
    });
    #[cfg(windows)]
    let found = wfp::filters_in_place().map(|n| {
        if wanted && n == 0 {
            vec!["cloak's firewall filters (none are in place)".to_string()]
        } else {
            Vec::new()
        }
    });
    match found {
        Ok(missing) => serde_json::json!({"checked": true, "wanted": wanted, "missing": missing}),
        Err(e) => serde_json::json!({"checked": false, "wanted": wanted, "why": e.to_string()}),
    }
}

/// What's missing from cloak's nftables table as `nft list table` prints
/// it (`None`: there's no table).
pub fn missing_nft(listing: Option<&str>, config: &Config) -> Vec<String> {
    let mut missing = Vec::new();
    let Some(t) = listing else {
        if config.kill_switch || config.block_ipv6 || config.udp == crate::config::Udp::Direct {
            missing.push(format!("cloak's nftables table ({NFT_TABLE}) isn't loaded"));
        }
        return missing;
    };
    let lines: Vec<String> = t
        .lines()
        .map(|l| l.split_whitespace().collect::<Vec<_>>().join(" "))
        .collect();
    let chain = |name: &str| -> Vec<&str> {
        let head = format!("chain {name} {{");
        lines
            .iter()
            .skip_while(|l| **l != head)
            .skip(1)
            .take_while(|l| *l != "}")
            .map(String::as_str)
            .collect()
    };
    let output = chain("output");
    let forward = chain("forward");
    let has = |rules: &[&str], words: &[&str]| {
        rules
            .iter()
            .any(|r| words.iter().all(|w| r.split(' ').any(|x| x == *w)))
    };
    let last_rejects = |rules: &[&str]| rules.last().is_some_and(|r| r.starts_with("reject"));
    if config.kill_switch {
        if !has(&output, &["udp", "dport", "53", "reject"])
            || !has(&output, &["tcp", "dport", "53", "reject"])
        {
            missing.push("the rule that stops DNS around cloak".into());
        }
        if !last_rejects(&output) {
            missing.push("the kill switch's last rule (everything else refused)".into());
        }
        if !last_rejects(&forward) {
            missing.push("the kill switch for containers and VMs (forward chain)".into());
        }
        if !has(
            &output,
            &[
                "oifname",
                &format!("\"{}\"", config.network.interface),
                "accept",
            ],
        ) {
            missing.push(format!(
                "the rule letting traffic into {}",
                config.network.interface
            ));
        }
    }
    if config.block_ipv6 && !has(&output, &["nfproto", "ipv6", "reject"]) {
        missing.push("the IPv6 block".into());
    }
    if config.udp == crate::config::Udp::Direct
        && !config.direct_stun
        && !has(&output, &["udp", "dport", "reject"])
    {
        missing.push("the rule that keeps STUN (WebRTC) from going out directly".into());
    }
    missing
}

/// The same for the macOS pf anchor (`pfctl -a ANCHOR -sr`).
pub fn missing_pf(listing: Option<&str>, config: &Config) -> Vec<String> {
    let mut missing = Vec::new();
    let Some(t) = listing else {
        if config.kill_switch || config.block_ipv6 {
            missing.push(format!("cloak's pf anchor ({PF_ANCHOR}) has no rules"));
        }
        return missing;
    };
    let has = |needle: &str| t.lines().any(|l| l.contains(needle));
    if config.kill_switch {
        if !has("port = 53") && !has("port 53") {
            missing.push("the rule that stops DNS around cloak".into());
        }
        if !has("block return out quick inet all") {
            missing.push("the kill switch's IPv4 block".into());
        }
    }
    if (config.kill_switch || config.block_ipv6) && !has("block return out quick inet6 all") {
        missing.push("the IPv6 block".into());
    }
    missing
}

/// The servers direct connections' names are resolved with: the
/// configured ones, else the system's own, else public ones.
pub fn direct_dns_servers(config: &Config) -> Vec<String> {
    if !config.dns.direct_servers.is_empty() {
        return config.dns.direct_servers.clone();
    }
    let ours = config.network.gateway().to_string();
    let found: Vec<String> = system_dns_servers(config)
        .into_iter()
        .filter(|s| *s != ours)
        .collect();
    if !found.is_empty() {
        return found;
    }
    vec!["9.9.9.9".into(), "1.1.1.1".into()]
}

/// An IPv4 route's destination: `10.0.0.0/8`, `192.168.1.5`, or macOS's
/// short forms (`128.0/1`, `10.8/16`, `192.168.1` for a /24).
pub fn parse_prefix(text: &str) -> Option<(std::net::Ipv4Addr, u8)> {
    let (addr, len) = match text.split_once('/') {
        Some((a, l)) => (a, Some(l.parse::<u8>().ok().filter(|l| *l <= 32)?)),
        None => (text, None),
    };
    let parts: Vec<u8> = addr
        .split('.')
        .map(|p| p.parse().ok())
        .collect::<Option<_>>()?;
    if parts.is_empty() || parts.len() > 4 {
        return None;
    }
    let mut octets = [0u8; 4];
    octets[..parts.len()].copy_from_slice(&parts);
    Some((octets.into(), len.unwrap_or(parts.len() as u8 * 8)))
}

/// Addresses that aren't on the internet: the local network, link-local,
/// loopback, multicast, broadcast, carrier-grade NAT.
pub fn private_v4(ip: std::net::Ipv4Addr) -> bool {
    let [a, b, ..] = ip.octets();
    ip.is_private()
        || ip.is_link_local()
        || ip.is_loopback()
        || ip.is_multicast()
        || ip.is_broadcast()
        || (a == 100 && (64..128).contains(&b))
}

/// A warning about a route that takes `dest` around cloak; `ignored`:
/// cloak's routing doesn't use it.
pub fn route_leak_text(dest: &str, line: &str, ignored: bool) -> String {
    let line = line.split_whitespace().collect::<Vec<_>>().join(" ");
    if ignored {
        format!(
            "the network routes {dest} around the VPN (\"{line}\"); cloak ignores routes \
             this wide, but whoever runs this network may be trying to see your traffic \
             (TunnelVision)"
        )
    } else {
        format!(
            "the network routes {dest} around the VPN (\"{line}\"): connections there are \
             blocked by the kill switch, or leak without it; whoever runs this network may \
             be trying to see your traffic (TunnelVision)"
        )
    }
}

/// Nameservers from a resolv.conf, minus loopback ones (local stubs).
pub fn nameservers(text: &str) -> Vec<String> {
    text.lines()
        .filter_map(|l| l.trim().strip_prefix("nameserver"))
        .map(|s| s.trim().to_string())
        .filter(|s| {
            s.parse::<std::net::IpAddr>()
                .is_ok_and(|ip| !ip.is_loopback() && ip.is_ipv4())
        })
        .collect()
}

/// A system program, run as root with a clean environment: nothing the
/// daemon inherited or loaded (credentials, or `LD_PRELOAD` and the like
/// from a user's files) reaches it, and it's found on the system's own
/// path.
#[allow(dead_code)]
pub(crate) fn command(program: &str) -> Command {
    let mut cmd = Command::new(program);
    cmd.env_clear();
    #[cfg(unix)]
    cmd.env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .env("LC_ALL", "C");
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
        let root = std::env::var_os("SystemRoot").unwrap_or_else(|| r"C:\Windows".into());
        let mut path = std::path::PathBuf::from(&root)
            .join("System32")
            .into_os_string();
        path.push(";");
        path.push(std::path::PathBuf::from(&root).join(r"System32\WindowsPowerShell\v1.0"));
        cmd.env("SystemRoot", &root)
            .env("windir", &root)
            .env("PATH", path)
            .env("PATHEXT", ".COM;.EXE;.BAT;.CMD");
    }
    cmd
}

/// Runs a program; its error output becomes the error.
#[allow(dead_code)]
fn run(program: &str, args: &[&str]) -> io::Result<()> {
    output(program, args).map(|_| ())
}

/// Runs a program and returns what it printed.
#[allow(dead_code)]
fn output(program: &str, args: &[&str]) -> io::Result<String> {
    #[cfg(all(feature = "sim", target_os = "linux"))]
    if let Some(system) = sim::current() {
        return system.run(program, args, None);
    }
    let out = command(program)
        .args(args)
        .output()
        .map_err(|e| io::Error::new(e.kind(), format!("running {program}: {e}")))?;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    } else {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let stdout = String::from_utf8_lossy(&out.stdout);
        Err(io::Error::other(format!(
            "{program} {}: {}",
            args.join(" "),
            if stderr.trim().is_empty() {
                stdout.trim()
            } else {
                stderr.trim()
            }
        )))
    }
}

/// Runs a program with `input` on its standard input.
#[allow(dead_code)]
fn run_stdin(program: &str, args: &[&str], input: &str) -> io::Result<String> {
    use std::io::Write;
    #[cfg(all(feature = "sim", target_os = "linux"))]
    if let Some(system) = sim::current() {
        return system.run(program, args, Some(input));
    }
    let mut child = command(program)
        .args(args)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .map_err(|e| io::Error::new(e.kind(), format!("running {program}: {e}")))?;
    child
        .stdin
        .take()
        .expect("piped")
        .write_all(input.as_bytes())?;
    let out = child.wait_with_output()?;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).into_owned()
            + &String::from_utf8_lossy(&out.stderr))
    } else {
        Err(io::Error::other(format!(
            "{program}: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )))
    }
}

/// A system file's text (`/proc`, `/etc`).
#[allow(dead_code)]
fn read_system(path: &str) -> Option<String> {
    #[cfg(all(feature = "sim", target_os = "linux"))]
    if let Some(system) = sim::current() {
        return system.read(path);
    }
    std::fs::read_to_string(path).ok()
}

/// Writes a system file (`/proc`).
#[allow(dead_code)]
fn write_system(path: &str, text: &str) -> io::Result<()> {
    #[cfg(all(feature = "sim", target_os = "linux"))]
    if let Some(system) = sim::current() {
        return system.write(path, text);
    }
    std::fs::write(path, text)
}

/// Whether a system path exists.
#[allow(dead_code)]
fn system_has(path: &str) -> bool {
    #[cfg(all(feature = "sim", target_os = "linux"))]
    if let Some(system) = sim::current() {
        return system.exists(path);
    }
    Path::new(path).exists()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(target_os = "linux")]
    #[test]
    fn firewall_rules_found_or_missing() {
        let c = Config::parse("").unwrap();
        // What `nft list table` prints for the script cloak loads.
        let listing = nft_script(&c).replace("    ", "\t\t");
        assert_eq!(missing_nft(Some(&listing), &c), Vec::<String>::new());
        assert_eq!(missing_nft(None, &c).len(), 1);
        let gutted: String = listing
            .lines()
            .filter(|l| !l.contains("reject with icmpx admin-prohibited") || l.contains("nfproto"))
            .map(|l| format!("{l}\n"))
            .collect();
        let missing = missing_nft(Some(&gutted), &c);
        assert!(
            missing.iter().any(|m| m.contains("last rule")),
            "{missing:?}"
        );
        assert!(missing.iter().any(|m| m.contains("forward")), "{missing:?}");
        let open = Config::parse("kill_switch = false\nblock_ipv6 = false").unwrap();
        assert!(missing_nft(None, &open).is_empty());
    }

    #[test]
    fn pf_rules_found_or_missing() {
        let c = Config::parse("").unwrap();
        let listing = pf::pf_rules(&c, "utun4");
        assert!(missing_pf(Some(&listing), &c).is_empty(), "{listing}");
        assert!(!missing_pf(None, &c).is_empty());
        let no_v6: String = listing
            .lines()
            .filter(|l| !l.contains("inet6 all"))
            .map(|l| format!("{l}\n"))
            .collect();
        assert_eq!(missing_pf(Some(&no_v6), &c), ["the IPv6 block"]);
    }

    #[test]
    fn nameservers_skip_loopback() {
        let t = "# x\nnameserver 127.0.0.53\nnameserver 192.168.1.1\nnameserver ::1\nnameserver 9.9.9.9\nsearch lan\n";
        assert_eq!(nameservers(t), ["192.168.1.1", "9.9.9.9"]);
    }
}
