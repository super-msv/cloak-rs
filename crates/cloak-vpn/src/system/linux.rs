//! Linux: the TUN device's address, policy routing (like wg-quick), an
//! nftables kill switch, and DNS through systemd-resolved or resolv.conf.

use std::io;
use std::path::Path;

use serde::{Deserialize, Serialize};

use super::{run, run_stdin, state_path};
use crate::config::{Config, DnsMode};

pub const NFT_TABLE: &str = "cloak_vpn";

/// What `up` changed, for `down`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct State {
    pub interface: String,
    pub mark: u32,
    pub rule_priority: u32,
    pub nft: bool,
    /// How DNS was redirected: "resolved", "resolv.conf" or "none".
    pub dns: String,
    /// The original value of net.ipv4.conf.all.src_valid_mark.
    pub src_valid_mark: Option<String>,
    /// Where cloak's resolv.conf is mounted: /etc/resolv.conf, or the file
    /// it links to (a bind mount lands on a symlink's target).
    #[serde(default)]
    pub resolv_target: Option<String>,
}

/// Whether systemd-resolved is running (so DNS goes through `resolvectl`).
fn resolved_running() -> bool {
    Path::new("/run/systemd/resolve/io.systemd.Resolve").exists()
        && super::command("resolvectl")
            .arg("status")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
}

/// The servers direct connections' names are resolved with: the
/// configured ones, else the system's real upstream servers, else public ones.
pub fn system_dns_servers(config: &Config) -> Vec<String> {
    for file in ["/run/systemd/resolve/resolv.conf", "/etc/resolv.conf"] {
        let found = std::fs::read_to_string(file)
            .map(|t| super::nameservers(&t))
            .unwrap_or_default();
        // Our own server from a previous run must not count.
        let ours = config.network.gateway().to_string();
        let found: Vec<String> = found.into_iter().filter(|s| *s != ours).collect();
        if !found.is_empty() {
            return found;
        }
    }
    Vec::new()
}

/// cloak's own sockets carry the mark that policy routing skips.
pub fn bypass(config: &Config) -> io::Result<cloak_reqwest::Bypass> {
    Ok(cloak_reqwest::Bypass::Mark(config.network.mark))
}

/// Nothing to follow: the mark works whatever the network.
pub async fn watch(_bypass: cloak_reqwest::Bypass, _tun: String) {}

/// The kill switch lets marked packets through whatever their address.
pub fn allow(_addrs: &[std::net::IpAddr]) {}

pub fn check(config: &Config) -> Result<(), String> {
    if config.network.routes == crate::config::Routes::Cloak {
        return Err("network.routes = \"cloak\" is only supported on macOS and Windows".into());
    }
    Ok(())
}

/// The kill switch and IPv6 block, as an nftables script.
pub fn nft_script(config: &Config) -> String {
    let net = &config.network;
    let mut rules = vec![
        "oif \"lo\" accept".to_string(),
        format!("meta mark {:#x} accept", net.mark),
        format!("oifname \"{}\" accept", net.interface),
    ];
    if config.block_ipv6 {
        rules.push("ip6 daddr fe80::/10 accept".into());
        rules.push("ip6 daddr ff00::/8 accept".into());
        rules.push("meta nfproto ipv6 reject with icmpx admin-prohibited".into());
    }
    if config.kill_switch {
        // DNS must go through cloak, even to a server on the local network.
        rules.push("udp dport 53 reject with icmpx admin-prohibited".into());
        rules.push("tcp dport 53 reject with tcp reset".into());
        rules.push(
            "ip daddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16, \
             224.0.0.0/4, 255.255.255.255 } accept"
                .into(),
        );
        // DHCP from the client's own port (which only root can use), so
        // no program can send to "port 67" anywhere around the VPN.
        rules.push("udp sport 68 udp dport 67 accept".into());
        // IPv6 too, when it isn't blocked outright: only the local network.
        rules.push("ip6 daddr { fe80::/10, ff00::/8, fc00::/7 } accept".into());
        rules.push("reject with icmpx admin-prohibited".into());
    }
    // With udp = "direct", non-DNS UDP gets cloak's mark, so routing sends
    // it around the TUN device (which only carries TCP).
    let route = if config.udp == crate::config::Udp::Direct {
        format!(
            "  chain route {{\n    type route hook output priority mangle; policy accept;\n    \
             meta nfproto ipv4 meta l4proto udp udp dport != 53 ip daddr != {}/24 meta mark set {:#x}\n  }}\n",
            net.subnet, net.mark
        )
    } else {
        String::new()
    };
    format!(
        "table inet {NFT_TABLE} {{\n{route}  chain output {{\n    type filter hook output priority 0; policy accept;\n{}\n  }}\n}}\n",
        rules
            .iter()
            .map(|r| format!("    {r}"))
            .collect::<Vec<_>>()
            .join("\n")
    )
}

/// Routes the system's traffic into the TUN device. On failure, whatever
/// was done is undone.
pub fn up(config: &Config, _tun: &cloak_netstack::Tun) -> io::Result<State> {
    let net = &config.network;
    let dns = match config.dns.mode {
        DnsMode::Auto if resolved_running() => "resolved",
        DnsMode::Auto | DnsMode::ResolvConf => "resolv.conf",
        DnsMode::Resolved => "resolved",
        DnsMode::None => "none",
    };
    let state = State {
        interface: net.interface.clone(),
        mark: net.mark,
        rule_priority: net.rule_priority,
        nft: config.kill_switch || config.block_ipv6 || config.udp == crate::config::Udp::Direct,
        dns: dns.into(),
        src_valid_mark: std::fs::read_to_string("/proc/sys/net/ipv4/conf/all/src_valid_mark")
            .ok()
            .map(|s| s.trim().to_string()),
        resolv_target: if dns == "resolv.conf" {
            let target = std::fs::canonicalize("/etc/resolv.conf").map_err(|e| {
                io::Error::new(
                    e.kind(),
                    format!(
                        "/etc/resolv.conf: {e} (if it links to a resolver that isn't running, \
                         set dns.mode = \"none\" and point DNS at {} yourself)",
                        net.gateway()
                    ),
                )
            })?;
            Some(target.to_string_lossy().into_owned())
        } else {
            None
        },
    };
    super::save(&net.runtime_dir, &state)?;
    if let Err(e) = apply(config, &state) {
        down(&state, &net.runtime_dir);
        return Err(e);
    }
    Ok(state)
}

fn apply(config: &Config, state: &State) -> io::Result<()> {
    let net = &config.network;
    let iface = net.interface.as_str();
    let table = net.mark.to_string();
    let mark = format!("{:#x}", net.mark);
    let local = format!("{}/24", net.local());

    run("ip", &["addr", "replace", &local, "dev", iface])?;
    run(
        "ip",
        &["link", "set", iface, "mtu", &net.mtu.to_string(), "up"],
    )?;
    run(
        "ip",
        &["route", "replace", "default", "dev", iface, "table", &table],
    )?;
    // Local routes (the LAN, the TUN subnet) still come from the main table;
    // its default route doesn't.
    run(
        "ip",
        &[
            "rule",
            "add",
            "table",
            "main",
            "suppress_prefixlength",
            "0",
            "priority",
            &net.rule_priority.to_string(),
        ],
    )?;
    // Everything without cloak's mark goes to cloak's table.
    run(
        "ip",
        &[
            "rule",
            "add",
            "not",
            "fwmark",
            &mark,
            "table",
            &table,
            "priority",
            &(net.rule_priority + 1).to_string(),
        ],
    )?;
    // Lets replies to marked packets pass reverse-path filtering.
    let _ = std::fs::write("/proc/sys/net/ipv4/conf/all/src_valid_mark", "1");

    if state.nft {
        let _ = run("nft", &["delete", "table", "inet", NFT_TABLE]);
        run_stdin("nft", &["-f", "-"], &nft_script(config))?;
    }

    let gateway = net.gateway().to_string();
    match state.dns.as_str() {
        "resolved" => {
            run("resolvectl", &["dns", iface, &gateway])?;
            run("resolvectl", &["domain", iface, "~."])?;
            run("resolvectl", &["default-route", iface, "yes"])?;
        }
        "resolv.conf" => {
            let ours = net.runtime_dir.join("resolv.conf");
            std::fs::write(
                &ours,
                format!(
                    "# cloak-vpn is up; `cloak-vpn down` restores the original\nnameserver {gateway}\noptions edns0\n"
                ),
            )?;
            let target = state.resolv_target.as_deref().unwrap_or("/etc/resolv.conf");
            run("mount", &["--bind", &ours.to_string_lossy(), target])?;
        }
        _ => {}
    }
    Ok(())
}

/// Undoes `up`. Every step is attempted, whatever fails; problems are
/// returned as warnings.
pub fn down(state: &State, runtime_dir: &Path) -> Vec<String> {
    let mut warnings = Vec::new();
    let mut attempt = |r: io::Result<()>| {
        if let Err(e) = r {
            warnings.push(e.to_string());
        }
    };
    match state.dns.as_str() {
        "resolved" => attempt(run("resolvectl", &["revert", &state.interface])),
        "resolv.conf" => {
            // Several mounts may have stacked up after crashes.
            let target = state.resolv_target.as_deref().unwrap_or("/etc/resolv.conf");
            while is_mounted(target) {
                if let Err(e) = run("umount", &[target]) {
                    attempt(Err(e));
                    break;
                }
            }
        }
        _ => {}
    }
    if state.nft {
        attempt(run("nft", &["delete", "table", "inet", NFT_TABLE]));
    }
    for priority in [state.rule_priority, state.rule_priority + 1] {
        let _ = run("ip", &["rule", "del", "priority", &priority.to_string()]);
    }
    let _ = run("ip", &["route", "flush", "table", &state.mark.to_string()]);
    if let Some(v) = &state.src_valid_mark {
        let _ = std::fs::write("/proc/sys/net/ipv4/conf/all/src_valid_mark", v);
    }
    let _ = std::fs::remove_file(state_path(runtime_dir));
    let _ = std::fs::remove_file(runtime_dir.join("resolv.conf"));
    warnings
}

/// Whether something is mounted on `path`.
fn is_mounted(path: &str) -> bool {
    std::fs::read_to_string("/proc/self/mountinfo")
        .map(|t| t.lines().any(|l| l.split_whitespace().nth(4) == Some(path)))
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kill_switch_script() {
        let c = Config::parse("").unwrap();
        let s = nft_script(&c);
        assert!(s.contains("meta mark 0xc10a accept"), "{s}");
        assert!(s.contains("oifname \"cloak0\" accept"));
        assert!(s.contains("\n    reject with icmpx"));
        assert!(s.contains("meta nfproto ipv6 reject"));
        assert!(s.contains("udp sport 68 udp dport 67 accept"));
        assert!(!s.contains("chain route"));
        let c = Config::parse("udp = \"direct\"").unwrap();
        assert!(
            nft_script(&c)
                .contains("udp dport != 53 ip daddr != 10.89.0.0/24 meta mark set 0xc10a")
        );
        let c = Config::parse("kill_switch = false").unwrap();
        let s = nft_script(&c);
        assert!(!s.contains("\n    reject with icmpx"));
        assert!(s.contains("ipv6 reject"));
        // Without the IPv6 block, the kill switch still covers IPv6.
        let c = Config::parse("block_ipv6 = false").unwrap();
        let s = nft_script(&c);
        assert!(!s.contains("ipv6 reject"));
        assert!(
            s.contains("fc00::/7 } accept\n    reject with icmpx"),
            "{s}"
        );
    }
}
