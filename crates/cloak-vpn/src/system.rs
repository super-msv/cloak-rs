//! Putting the system's traffic through cloak, and back: the TUN device's
//! address, policy routing (like wg-quick), an nftables kill switch and DNS.
//!
//! Everything done is recorded in a state file first, so `down` can undo it
//! even after a crash.

use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde::{Deserialize, Serialize};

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

pub fn state_path(runtime_dir: &Path) -> PathBuf {
    runtime_dir.join("state.json")
}

fn run(program: &str, args: &[&str]) -> io::Result<()> {
    let out = Command::new(program)
        .args(args)
        .output()
        .map_err(|e| io::Error::new(e.kind(), format!("running {program}: {e}")))?;
    if out.status.success() {
        Ok(())
    } else {
        Err(io::Error::other(format!(
            "{program} {}: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        )))
    }
}

fn run_stdin(program: &str, args: &[&str], input: &str) -> io::Result<()> {
    use std::io::Write;
    let mut child = Command::new(program)
        .args(args)
        .stdin(std::process::Stdio::piped())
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
        Ok(())
    } else {
        Err(io::Error::other(format!(
            "{program}: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )))
    }
}

/// Whether systemd-resolved is running (so DNS goes through `resolvectl`).
fn resolved_running() -> bool {
    Path::new("/run/systemd/resolve/io.systemd.Resolve").exists()
        && Command::new("resolvectl")
            .arg("status")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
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

/// The servers direct connections' names are resolved with: the
/// configured ones, else the system's real upstream servers, else public ones.
pub fn direct_dns_servers(config: &Config) -> Vec<String> {
    if !config.dns.direct_servers.is_empty() {
        return config.dns.direct_servers.clone();
    }
    for file in ["/run/systemd/resolve/resolv.conf", "/etc/resolv.conf"] {
        let found = std::fs::read_to_string(file)
            .map(|t| nameservers(&t))
            .unwrap_or_default();
        // Our own server from a previous run must not count.
        let ours = config.network.gateway().to_string();
        let found: Vec<String> = found.into_iter().filter(|s| *s != ours).collect();
        if !found.is_empty() {
            return found;
        }
    }
    vec!["9.9.9.9".into(), "1.1.1.1".into()]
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
        rules.push("udp dport { 67, 68 } accept".into());
        rules.push("meta nfproto ipv4 reject with icmpx admin-prohibited".into());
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
pub fn up(config: &Config) -> io::Result<State> {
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
    std::fs::create_dir_all(&net.runtime_dir)?;
    std::fs::write(
        state_path(&net.runtime_dir),
        serde_json::to_vec_pretty(&state).expect("serializable"),
    )?;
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

/// The state left by a previous `up`, if any.
pub fn leftover(runtime_dir: &Path) -> Option<State> {
    let text = std::fs::read(state_path(runtime_dir)).ok()?;
    serde_json::from_slice(&text).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nameservers_skip_loopback() {
        let t = "# x\nnameserver 127.0.0.53\nnameserver 192.168.1.1\nnameserver ::1\nnameserver 9.9.9.9\nsearch lan\n";
        assert_eq!(nameservers(t), ["192.168.1.1", "9.9.9.9"]);
    }

    #[test]
    fn kill_switch_script() {
        let c = Config::parse("").unwrap();
        let s = nft_script(&c);
        assert!(s.contains("meta mark 0xc10a accept"), "{s}");
        assert!(s.contains("oifname \"cloak0\" accept"));
        assert!(s.contains("meta nfproto ipv4 reject"));
        assert!(s.contains("meta nfproto ipv6 reject"));
        assert!(!s.contains("chain route"));
        let c = Config::parse("udp = \"direct\"").unwrap();
        assert!(
            nft_script(&c)
                .contains("udp dport != 53 ip daddr != 10.89.0.0/24 meta mark set 0xc10a")
        );
        let c = Config::parse("kill_switch = false").unwrap();
        let s = nft_script(&c);
        assert!(!s.contains("ipv4 reject"));
        assert!(s.contains("ipv6 reject"));
    }
}
