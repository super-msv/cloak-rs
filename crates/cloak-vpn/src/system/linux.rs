//! Linux: the TUN device's address, policy routing (like wg-quick), an
//! nftables kill switch, and DNS through systemd-resolved or resolv.conf.

use std::io;
use std::path::Path;

use serde::{Deserialize, Serialize};

use super::{NFT_TABLE, output, read_system, run, run_stdin, state_path, system_has, write_system};
use crate::config::{Config, DnsMode};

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
    /// IPv6 is routed into cloak's device too.
    #[serde(default)]
    pub ipv6_rules: bool,
    /// The table blocks everything around cloak (the kill switch), not
    /// only IPv6 or STUN. `None` in records older than this: `nft`.
    #[serde(default)]
    pub kill_switch: Option<bool>,
}

impl State {
    /// Whether this record's table blocks the internet around cloak.
    pub fn holds_kill_switch(&self) -> bool {
        self.nft && self.kill_switch.unwrap_or(true)
    }
}

/// Whether systemd-resolved is running (so DNS goes through `resolvectl`).
fn resolved_running() -> bool {
    system_has("/run/systemd/resolve/io.systemd.Resolve")
        && output("resolvectl", &["status"]).is_ok()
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

/// The mark works whatever the network; only routes the network pushes
/// around cloak (TunnelVision) are watched for, and warned about.
pub async fn watch(_bypass: cloak_reqwest::Bypass, tun: String) {
    let mut seen = std::collections::HashSet::new();
    loop {
        tokio::time::sleep(std::time::Duration::from_secs(30)).await;
        let table =
            tokio::task::spawn_blocking(|| output("ip", &["-4", "route", "show", "table", "main"]))
                .await;
        if let Ok(Ok(table)) = table {
            for warning in route_leaks(&table, &tun) {
                if seen.insert(warning.clone()) {
                    tracing::warn!("{warning}");
                }
            }
        }
    }
}

/// The kill switch lets marked packets through whatever their address.
pub fn allow(_entries: &[super::Allowed]) {}

pub fn allow_exactly(_entries: &[super::Allowed]) {}

pub fn check(config: &Config) -> Result<(), String> {
    if config.network.routes == crate::config::Routes::Cloak {
        return Err("network.routes = \"cloak\" is only supported on macOS and Windows".into());
    }
    Ok(())
}

/// STUN and TURN's UDP ports (and Google's STUN servers'): how WebRTC
/// finds an address to show the other side.
pub const STUN_PORTS: &str = "{ 3478, 5349, 19302-19309 }";

/// The local network, which stays reachable with the kill switch.
const LAN_V4: &str = "{ 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16, \
                      224.0.0.0/4, 255.255.255.255 }";
const LAN_V6: &str = "{ fe80::/10, ff00::/8, fc00::/7 }";

/// What both the system's own traffic and traffic it forwards (containers,
/// VMs) may do once past what's always allowed: the IPv6 block and the
/// kill switch.
fn policy_rules(config: &Config, rules: &mut Vec<String>, dhcp: bool) {
    if config.block_ipv6 {
        rules.push("ip6 daddr fe80::/10 accept".into());
        rules.push("ip6 daddr ff00::/8 accept".into());
        rules.push("meta nfproto ipv6 reject with icmpx admin-prohibited".into());
    }
    if config.kill_switch {
        // DNS must go through cloak, even to a server on the local network.
        rules.push("udp dport 53 reject with icmpx admin-prohibited".into());
        rules.push("tcp dport 53 reject with tcp reset".into());
        rules.push(format!("ip daddr {LAN_V4} accept"));
        if dhcp {
            // DHCP from the client's own port (which only root can use), so
            // no program can send to "port 67" anywhere around the VPN.
            rules.push("udp sport 68 udp dport 67 accept".into());
        }
        // IPv6 too, when it isn't blocked outright: only the local network.
        rules.push(format!("ip6 daddr {LAN_V6} accept"));
        rules.push("reject with icmpx admin-prohibited".into());
    }
}

/// The kill switch and IPv6 block, as an nftables script: for the
/// system's own traffic (output) and for what it forwards (containers and
/// VMs, which policy routing sends into cloak too, but which would go out
/// directly once cloak's device is gone).
pub fn nft_script(config: &Config) -> String {
    let net = &config.network;
    let direct_udp = config.udp == crate::config::Udp::Direct;
    let mut output = vec![
        "oif \"lo\" accept".to_string(),
        format!("meta mark {:#x} accept", net.mark),
    ];
    if direct_udp && !config.direct_stun {
        // Refused at once, rather than lost in cloak's device.
        output.push(format!(
            "udp dport {STUN_PORTS} reject with icmpx admin-prohibited"
        ));
    }
    output.push(format!("oifname \"{}\" accept", net.interface));
    policy_rules(config, &mut output, true);

    let mut forward = vec![
        format!("oifname \"{}\" accept", net.interface),
        format!("iifname \"{}\" accept", net.interface),
    ];
    policy_rules(config, &mut forward, false);

    // With udp = "direct", non-DNS UDP gets cloak's mark, so routing sends
    // it around the TUN device (which only carries TCP). Not STUN, unless
    // asked: it would show websites your real address.
    let route = if direct_udp {
        let stun = if config.direct_stun {
            String::new()
        } else {
            format!("    udp dport {STUN_PORTS} return\n")
        };
        format!(
            "  chain route {{\n    type route hook output priority mangle; policy accept;\n{stun}    \
             meta nfproto ipv4 meta l4proto udp udp dport != 53 ip daddr != {}/24 meta mark set {:#x}\n  }}\n",
            net.subnet, net.mark
        )
    } else {
        String::new()
    };
    let chain = |name: &str, hook: &str, rules: &[String]| {
        format!(
            "  chain {name} {{\n    type filter hook {hook} priority 0; policy accept;\n{}\n  }}\n",
            rules
                .iter()
                .map(|r| format!("    {r}"))
                .collect::<Vec<_>>()
                .join("\n")
        )
    };
    format!(
        "table inet {NFT_TABLE} {{\n{route}{}{}}}\n",
        chain("output", "output", &output),
        chain("forward", "forward", &forward),
    )
}

/// [`nft_script`], as one transaction that replaces whatever cloak's table
/// held before (a previous run's, or the boot-time block): the old rules
/// stay in force until the new ones are.
pub fn nft_replace_script(config: &Config) -> String {
    format!(
        "table inet {NFT_TABLE}\ndelete table inet {NFT_TABLE}\n{}",
        nft_script(config)
    )
}

/// The `ip` commands (their arguments) that send everything without
/// cloak's mark into its device: IPv4, and IPv6 too with `ipv6` (when it
/// isn't blocked outright, so it can't go out around cloak either).
pub fn route_commands(config: &Config, ipv6: bool) -> Vec<Vec<String>> {
    let net = &config.network;
    let table = net.mark.to_string();
    let mark = format!("{:#x}", net.mark);
    let families: &[&str] = if ipv6 { &["-4", "-6"] } else { &["-4"] };
    let mut out = Vec::new();
    for family in families {
        let cmd = |args: &[&str]| -> Vec<String> {
            std::iter::once(*family)
                .chain(args.iter().copied())
                .map(str::to_string)
                .collect()
        };
        out.push(cmd(&[
            "route",
            "replace",
            "default",
            "dev",
            &net.interface,
            "table",
            &table,
        ]));
        // Local routes (the LAN, the TUN subnet) still come from the main
        // table; its default route doesn't, nor routes for half of all
        // addresses or more (0.0.0.0/1 and 128.0.0.0/1): a network that
        // pushes those (DHCP option 121, "TunnelVision") would otherwise
        // take everything around cloak.
        out.push(cmd(&[
            "rule",
            "add",
            "table",
            "main",
            "suppress_prefixlength",
            "1",
            "priority",
            &net.rule_priority.to_string(),
        ]));
        // Everything without cloak's mark goes to cloak's table.
        out.push(cmd(&[
            "rule",
            "add",
            "not",
            "fwmark",
            &mark,
            "table",
            &table,
            "priority",
            &(net.rule_priority + 1).to_string(),
        ]));
    }
    out
}

/// Routes in the main table (`ip -4 route show table main`) that take
/// addresses on the internet around cloak's device `iface`: ones the
/// network pushed (DHCP option 121, the "TunnelVision" attack) or that
/// cover a big part of the internet. The kill switch blocks what they'd
/// carry; without it, it leaks. Each as a warning.
pub fn route_leaks(table: &str, iface: &str) -> Vec<String> {
    table
        .lines()
        .filter_map(|line| {
            let mut words = line.split_whitespace();
            let dest = words.next()?;
            let words: Vec<&str> = words.collect();
            if dest == "default" || words.windows(2).any(|w| w == ["dev", iface]) {
                return None;
            }
            let (addr, len) = super::parse_prefix(dest)?;
            let pushed = words.windows(2).any(|w| w == ["proto", "dhcp"]) && words.contains(&"via");
            if super::private_v4(addr) || !(len < 8 || pushed) {
                return None;
            }
            // Policy routing skips routes this wide (see `route_commands`).
            Some(super::route_leak_text(dest, line, len <= 1))
        })
        .collect()
}

/// Routes the system's traffic into the TUN device. On failure, whatever
/// was done is undone, but with `hold` the kill switch stays.
pub fn up(config: &Config, _tun: &cloak_netstack::Tun, hold: bool) -> io::Result<State> {
    up_routes(config, hold)
}

/// [`up`], for simulation tests (which have no TUN device).
#[cfg(feature = "sim")]
#[doc(hidden)]
pub fn up_without_device(config: &Config, hold: bool) -> io::Result<State> {
    up_routes(config, hold)
}

fn up_routes(config: &Config, hold: bool) -> io::Result<State> {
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
        src_valid_mark: read_system("/proc/sys/net/ipv4/conf/all/src_valid_mark")
            .map(|s| s.trim().to_string()),
        resolv_target: if dns == "resolv.conf" {
            let target = canonical_resolv_conf().map_err(|e| {
                io::Error::new(
                    e.kind(),
                    format!(
                        "/etc/resolv.conf: {e} (if it links to a resolver that isn't running, \
                         set dns.mode = \"none\" and point DNS at {} yourself)",
                        net.gateway()
                    ),
                )
            })?;
            Some(target)
        } else {
            None
        },
        // Unless the kernel has no IPv6 at all.
        ipv6_rules: !config.block_ipv6 && system_has("/proc/sys/net/ipv6"),
        kill_switch: Some(config.kill_switch),
    };
    super::save(&net.runtime_dir, &state)?;
    if let Err(e) = apply(config, &state) {
        undo(&state, &net.runtime_dir, hold && state.nft);
        return Err(e);
    }
    Ok(state)
}

fn apply(config: &Config, state: &State) -> io::Result<()> {
    let net = &config.network;
    let iface = net.interface.as_str();
    let local = format!("{}/24", net.local());

    run("ip", &["addr", "replace", &local, "dev", iface])?;
    run(
        "ip",
        &["link", "set", iface, "mtu", &net.mtu.to_string(), "up"],
    )?;
    if state.ipv6_rules {
        // A device can have IPv6 turned off; routes into it need it on.
        let _ = write_system(
            &format!("/proc/sys/net/ipv6/conf/{iface}/disable_ipv6"),
            "0",
        );
    }
    for args in route_commands(config, state.ipv6_rules) {
        run("ip", &args.iter().map(String::as_str).collect::<Vec<_>>())?;
    }
    for warning in route_leaks(
        &output("ip", &["-4", "route", "show", "table", "main"])?,
        iface,
    ) {
        tracing::warn!("{warning}");
    }
    // Lets replies to marked packets pass reverse-path filtering.
    let _ = write_system("/proc/sys/net/ipv4/conf/all/src_valid_mark", "1");

    if state.nft {
        run_stdin("nft", &["-f", "-"], &nft_replace_script(config))?;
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

/// Puts the kill switch up on its own (no routes into cloak, which isn't
/// running: only the local network and cloak's own marked sockets get
/// out), recorded so `down` lifts it: at boot, while cloak starts after a
/// run that had it on, and when it can't.
pub fn hold_kill_switch(config: &Config) -> io::Result<()> {
    let net = &config.network;
    // DNS pointing at cloak that couldn't be undone just before (a
    // resolv.conf mount still there) stays recorded, or nothing would
    // ever take it away.
    let (dns, resolv_target) = match super::leftover(&net.runtime_dir) {
        Some(s)
            if s.dns == "resolv.conf"
                && is_mounted(s.resolv_target.as_deref().unwrap_or("/etc/resolv.conf")) =>
        {
            (s.dns, s.resolv_target)
        }
        _ => ("none".into(), None),
    };
    let state = State {
        interface: net.interface.clone(),
        mark: net.mark,
        rule_priority: net.rule_priority,
        nft: true,
        dns,
        src_valid_mark: None,
        resolv_target,
        ipv6_rules: false,
        kill_switch: Some(true),
    };
    super::save(&net.runtime_dir, &state)?;
    run_stdin("nft", &["-f", "-"], &nft_replace_script(config)).map(drop)
}

/// Undoes `up`. Every step is attempted, whatever fails; problems are
/// returned as warnings.
pub fn down(state: &State, runtime_dir: &Path) -> Vec<String> {
    undo(state, runtime_dir, false)
}

/// Undoes `up` but for the kill switch, which stays (and its record, so
/// `down` still lifts it).
pub fn down_keeping_kill_switch(state: &State, runtime_dir: &Path) -> Vec<String> {
    undo(state, runtime_dir, state.nft)
}

fn undo(state: &State, runtime_dir: &Path, keep_kill_switch: bool) -> Vec<String> {
    let mut warnings = Vec::new();
    let mut attempt = |r: io::Result<()>| match r {
        Ok(()) => true,
        Err(e) => {
            warnings.push(e.to_string());
            false
        }
    };
    // What couldn't be undone, recorded so `down` can try again: the
    // kill switch, or DNS pointing at cloak.
    let mut left = state.clone();
    match state.dns.as_str() {
        "resolved" => {
            attempt(run("resolvectl", &["revert", &state.interface]));
            left.dns = "none".into();
        }
        "resolv.conf" => {
            // Several mounts may have stacked up after crashes.
            let target = state.resolv_target.as_deref().unwrap_or("/etc/resolv.conf");
            let mut unmounted = true;
            while is_mounted(target) {
                if let Err(e) = run("umount", &[target]) {
                    unmounted = attempt(Err(e));
                    break;
                }
            }
            if unmounted {
                left.dns = "none".into();
            }
        }
        _ => {}
    }
    if state.nft && !keep_kill_switch {
        let deleted = run("nft", &["delete", "table", "inet", NFT_TABLE]);
        // Gone either way, if it can't be listed (it never got set up).
        let gone = deleted.is_ok() || output("nft", &["list", "table", "inet", NFT_TABLE]).is_err();
        if gone {
            left.nft = false;
        } else {
            attempt(deleted);
        }
    }
    let families: &[&str] = if state.ipv6_rules {
        &["-4", "-6"]
    } else {
        &["-4"]
    };
    for family in families {
        for priority in [state.rule_priority, state.rule_priority + 1] {
            let _ = run(
                "ip",
                &[family, "rule", "del", "priority", &priority.to_string()],
            );
        }
        let _ = run(
            "ip",
            &[family, "route", "flush", "table", &state.mark.to_string()],
        );
    }
    if let Some(v) = &state.src_valid_mark {
        let _ = write_system("/proc/sys/net/ipv4/conf/all/src_valid_mark", v);
    }
    if !keep_kill_switch {
        if left.nft || left.dns == "resolv.conf" {
            // Not gone: without the record, nothing could lift it.
            let _ = super::save(runtime_dir, &left);
            warnings.push(
                "not everything could be undone: the record of what's left stays, so                  `cloak down` can try again"
                    .into(),
            );
        } else {
            let _ = std::fs::remove_file(state_path(runtime_dir));
        }
    }
    if left.dns != "resolv.conf" {
        let _ = std::fs::remove_file(runtime_dir.join("resolv.conf"));
    }
    warnings
}

/// Whether something is mounted on `path`.
fn is_mounted(path: &str) -> bool {
    read_system("/proc/self/mountinfo")
        .is_some_and(|t| t.lines().any(|l| l.split_whitespace().nth(4) == Some(path)))
}

/// Where /etc/resolv.conf leads.
fn canonical_resolv_conf() -> io::Result<String> {
    #[cfg(feature = "sim")]
    if super::sim::current().is_some() {
        return Ok("/etc/resolv.conf".into());
    }
    std::fs::canonicalize("/etc/resolv.conf").map(|p| p.to_string_lossy().into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A table that only blocks IPv6 (or STUN) isn't the kill switch: the
    /// notice mustn't say the internet is blocked.
    #[test]
    fn records_say_whether_the_kill_switch_holds() {
        let state = |nft, kill_switch| State {
            interface: "cloak0".into(),
            mark: 1,
            rule_priority: 1,
            nft,
            dns: "none".into(),
            src_valid_mark: None,
            resolv_target: None,
            ipv6_rules: false,
            kill_switch,
        };
        assert!(state(true, Some(true)).holds_kill_switch());
        assert!(!state(true, Some(false)).holds_kill_switch());
        assert!(!state(false, None).holds_kill_switch());
        // An older record: the table is taken to be the kill switch.
        assert!(state(true, None).holds_kill_switch());
        let old: State = serde_json::from_str(
            r#"{"interface":"cloak0","mark":1,"rule_priority":1,"nft":true,"dns":"none","src_valid_mark":null}"#,
        )
        .unwrap();
        assert!(old.holds_kill_switch());
    }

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

    /// The table is replaced in one transaction, never deleted first: the
    /// old rules (a crashed run's, or the boot-time block) hold until the
    /// new ones do.
    #[test]
    fn rules_are_replaced_at_once() {
        let c = Config::parse("").unwrap();
        let s = nft_replace_script(&c);
        assert!(
            s.starts_with(
                "table inet cloak_vpn\ndelete table inet cloak_vpn\ntable inet cloak_vpn {"
            ),
            "{s}"
        );
        assert!(s.ends_with(&nft_script(&c)));
    }

    /// What's held at boot and while cloak starts after a crash: loopback,
    /// cloak's own marked sockets, DHCP and the local network, nothing
    /// else, and no DNS around cloak.
    #[test]
    fn held_kill_switch_lets_only_cloak_and_the_lan_out() {
        let c = Config::parse("").unwrap();
        let s = nft_replace_script(&c);
        let out = chain(&s, "output");
        assert_eq!(out[0], "oif \"lo\" accept");
        assert_eq!(out[1], "meta mark 0xc10a accept");
        let at = |r: &str| out.iter().position(|l| l.starts_with(r)).unwrap();
        assert!(at("udp dport 53 reject") < at("ip daddr { 10.0.0.0/8"));
        assert!(at("udp sport 68 udp dport 67 accept") < at("reject with icmpx"));
        assert_eq!(out.last(), Some(&"reject with icmpx admin-prohibited"));
        assert_eq!(
            chain(&s, "forward").last(),
            Some(&"reject with icmpx admin-prohibited")
        );
    }

    /// The rules of one chain, in order.
    fn chain<'a>(script: &'a str, name: &str) -> Vec<&'a str> {
        let start = script
            .find(&format!("chain {name} {{"))
            .unwrap_or_else(|| panic!("no chain {name} in {script}"));
        script[start..]
            .lines()
            .skip(2)
            .take_while(|l| l.trim() != "}")
            .map(str::trim)
            .collect()
    }

    #[test]
    fn forwarded_traffic_follows_the_same_policy() {
        let c = Config::parse("").unwrap();
        let s = nft_script(&c);
        assert!(s.contains("type filter hook forward priority 0"), "{s}");
        let fwd = chain(&s, "forward");
        assert_eq!(fwd[0], "oifname \"cloak0\" accept");
        assert_eq!(fwd[1], "iifname \"cloak0\" accept");
        // IPv6 refused, DNS only through cloak, the LAN, then nothing.
        let at = |r: &str| fwd.iter().position(|l| l.starts_with(r)).unwrap();
        assert!(at("meta nfproto ipv6 reject") < at("udp dport 53 reject"));
        assert!(at("udp dport 53 reject") < at("ip daddr { 10.0.0.0/8"));
        assert_eq!(fwd.last(), Some(&"reject with icmpx admin-prohibited"));
        // DHCP is the host's own business.
        assert!(!fwd.iter().any(|l| l.contains("dport 67")));
        // Without the kill switch, forwarded IPv6 is still refused.
        let s = nft_script(&Config::parse("kill_switch = false").unwrap());
        let fwd = chain(&s, "forward");
        assert_eq!(
            fwd.last(),
            Some(&"meta nfproto ipv6 reject with icmpx admin-prohibited")
        );
        // Without the IPv6 block, the kill switch keeps IPv6 to the LAN.
        let s = nft_script(&Config::parse("block_ipv6 = false").unwrap());
        let fwd = chain(&s, "forward");
        assert!(!fwd.iter().any(|l| l.contains("nfproto ipv6")));
        assert!(fwd.contains(&"ip6 daddr { fe80::/10, ff00::/8, fc00::/7 } accept"));
    }

    #[test]
    fn stun_stays_blocked_with_direct_udp() {
        let s = nft_script(&Config::parse("udp = \"direct\"").unwrap());
        let route = chain(&s, "route");
        assert_eq!(route[0], format!("udp dport {STUN_PORTS} return"));
        assert!(route[1].contains("meta mark set"));
        let out = chain(&s, "output");
        let stun = out.iter().position(|l| l.contains("3478")).unwrap();
        let tun = out.iter().position(|l| l.starts_with("oifname")).unwrap();
        assert!(stun < tun, "{s}");
        // Unless asked for.
        let s = nft_script(&Config::parse("udp = \"direct\"\ndirect_stun = true").unwrap());
        assert!(!s.contains("3478"), "{s}");
        // Blocked UDP never leaves directly anyway.
        assert!(!nft_script(&Config::parse("").unwrap()).contains("3478"));
    }

    #[test]
    fn routes_both_families_and_ignores_wide_routes() {
        let c = Config::parse("").unwrap();
        let v4 = route_commands(&c, false);
        assert_eq!(v4.len(), 3);
        assert_eq!(
            v4[0].join(" "),
            "-4 route replace default dev cloak0 table 49418"
        );
        assert_eq!(
            v4[1].join(" "),
            "-4 rule add table main suppress_prefixlength 1 priority 31000"
        );
        assert_eq!(
            v4[2].join(" "),
            "-4 rule add not fwmark 0xc10a table 49418 priority 31001"
        );
        let both = route_commands(&c, true);
        assert_eq!(both.len(), 6);
        assert!(both[3..].iter().all(|c| c[0] == "-6"));
    }

    #[test]
    fn finds_routes_around_the_vpn() {
        let table = "default via 192.168.1.1 dev wlan0 proto dhcp src 192.168.1.20 metric 600\n\
                     0.0.0.0/1 via 192.168.1.66 dev wlan0 proto dhcp metric 600\n\
                     128.0.0.0/1 via 192.168.1.66 dev wlan0 proto dhcp metric 600\n\
                     8.8.8.0/24 via 192.168.1.66 dev wlan0 proto dhcp metric 600\n\
                     10.89.0.0/24 dev cloak0 proto kernel scope link src 10.89.0.2\n\
                     192.168.1.0/24 dev wlan0 proto kernel scope link src 192.168.1.20\n\
                     10.0.0.0/8 via 192.168.1.1 dev wlan0 proto dhcp\n\
                     203.0.113.0/24 dev eth0 proto kernel scope link src 203.0.113.5\n\
                     16.0.0.0/4 via 192.168.1.1 dev eth0 proto static\n";
        let found = route_leaks(table, "cloak0");
        assert_eq!(found.len(), 4, "{found:?}");
        assert!(found[0].starts_with("the network routes 0.0.0.0/1"));
        assert!(found[0].contains("cloak ignores"));
        assert!(found[2].contains("8.8.8.0/24") && found[2].contains("kill switch"));
        assert!(found[3].contains("16.0.0.0/4"));
        assert!(route_leaks("default via 10.0.0.1 dev eth0\n", "cloak0").is_empty());
    }
}
