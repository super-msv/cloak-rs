//! `cloak doctor --leaks` (Linux): random systems with leaks planted in
//! them, judged by cloak-vpn's `leaks::judge`.
//!
//! The kill switch part runs the probe's packets ([`leaks::PROBES`])
//! against the nftables table cloak really writes for a random
//! configuration (`system::nft_script`), sometimes with a rule taken out,
//! using the `killswitch` scenario's packet evaluator, with the tunnel up
//! and with it gone; the rest (exits, resolvers and their routes, sockets
//! to DNS servers, IPv6, STUN, firewall rules, a paused VPN) is planted
//! at random as facts.
//!
//! - `doctor_reports_real_leaks`: every planted leak (anything that would
//!   really go out around the VPN) makes its check fail;
//! - `doctor_no_false_alarms`: a check fails only when there is such a
//!   leak.

use std::collections::{BTreeSet, HashMap};
use std::net::{IpAddr, SocketAddr};

use cloak_vpn::leaks::{
    self, Exit, ExitSeen, Facts, Iface, Probe, ProbeConfig, ProbeReport, ProbeResult, Socket,
    SystemVpn, Verdict, Vpn,
};
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};

use crate::killswitch::{Fate, Packet, Sys, fate};

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

/// The probe's results for `pc`, from the table cloak writes for it with
/// `remove` (a rule's text) taken out.
fn probe(pc: &ProbeConfig, remove: Option<&str>) -> ProbeReport {
    let config = pc.to_config();
    let mut table = cloak_vpn::system::nft_script(&config);
    if let Some(r) = remove {
        table = table
            .lines()
            .filter(|l| l.trim() != r)
            .map(|l| format!("{l}\n"))
            .collect();
    }
    let prio = config.network.rule_priority;
    let mut rules = vec![("-4".to_string(), prio), ("-4".to_string(), prio + 1)];
    let mut fams = vec!["-4".to_string()];
    if !pc.block_ipv6 {
        rules.push(("-6".into(), prio));
        rules.push(("-6".into(), prio + 1));
        fams.push("-6".into());
    }
    let run = |routes: BTreeSet<String>| -> Vec<ProbeResult> {
        let sys = Sys {
            table: Some(table.clone()),
            rules: rules.clone(),
            routes,
            ..Sys::default()
        };
        leaks::PROBES
            .iter()
            .map(|p| {
                let addr: SocketAddr = p.addr.parse().unwrap();
                let packet = Packet {
                    daddr: addr.ip(),
                    udp: p.udp,
                    sport: 40000,
                    dport: addr.port(),
                    mark: 0,
                };
                ProbeResult {
                    name: p.name.into(),
                    out: fate(&sys, pc.mark, packet) == Fate::Out("eth0"),
                    allowed: pc.allows(p),
                }
            })
            .collect()
    };
    ProbeReport {
        config: Some(pc.clone()),
        up: run(fams.into_iter().collect()),
        dropped: run(BTreeSet::new()),
        error: None,
    }
}

fn fail<T>(name: &str, seed: u64, what: impl std::fmt::Display) -> Result<T, String> {
    Err(format!("{name}: seed {seed}: {what}"))
}

pub fn run(seed: u64) -> Result<String, String> {
    let mut rng = StdRng::seed_from_u64(seed ^ 0x1ea4_5000);
    let mut b = |p: f64| rng.random_bool(p);
    let pc = ProbeConfig {
        kill_switch: b(0.7),
        block_ipv6: b(0.6),
        udp_direct: b(0.3),
        direct_stun: b(0.2),
        interface: "cloak0".into(),
        mark: 0xc10a,
    };
    let pc = ProbeConfig {
        direct_stun: pc.direct_stun && pc.udp_direct,
        ..pc
    };
    let up = b(0.8);
    let paused = up && b(0.15);
    // A rule cloak writes, taken out (as by another firewall tool).
    let script = cloak_vpn::system::nft_script(&pc.to_config());
    let removable: Vec<&str> = script
        .lines()
        .map(str::trim)
        .filter(|l| l.ends_with("accept") || l.contains("reject") || l.contains("mark set"))
        .collect();
    let removed = if b(0.3) && !removable.is_empty() {
        Some(removable[rng.random_range(0..removable.len())].to_string())
    } else {
        None
    };
    let report = probe(&pc, removed.as_deref());

    let mut b = |p: f64| rng.random_bool(p);
    let own_public_v4 = b(0.3);
    let own_v6 = b(0.5);
    let exit_is_own = b(0.15);
    let extra_resolver = b(0.3);
    let resolver_via_tun = extra_resolver && b(0.3);
    let dns_socket = b(0.3);
    let dns_socket_is_cloaks = dns_socket && b(0.3);
    let v6_via_tun = b(0.3);
    let firewall_missing = up && b(0.2);
    let firewall_unknown = up && b(0.1);

    let mut wlan = vec![ip("192.168.1.20"), ip("fe80::1")];
    if own_public_v4 {
        wlan.push(ip("203.0.113.5"));
    }
    if own_v6 {
        wlan.push(ip("2a02:1210::5"));
    }
    let exit = if exit_is_own {
        if own_public_v4 {
            ip("203.0.113.5")
        } else {
            ip("192.168.1.20")
        }
    } else {
        ip("185.65.134.77")
    };
    let mut routes = HashMap::new();
    routes.insert(
        IpAddr::V6(leaks::V6_TARGET),
        Some(if v6_via_tun { "cloak0" } else { "wlan0" }.to_string()),
    );
    let mut resolvers = vec![ip("10.89.0.1")];
    if extra_resolver {
        resolvers.push(ip("192.168.1.1"));
        routes.insert(
            ip("192.168.1.1"),
            Some(if resolver_via_tun { "cloak0" } else { "wlan0" }.to_string()),
        );
    }
    let mut sockets = Vec::new();
    if dns_socket {
        sockets.push(Socket {
            tcp: false,
            remote: "9.9.9.9:53".parse().unwrap(),
            uid: Some(if dns_socket_is_cloaks { 0 } else { 1000 }),
            pid: Some(if dns_socket_is_cloaks { 4242 } else { 77 }),
            program: Some(if dns_socket_is_cloaks { "cloak" } else { "app" }.into()),
        });
        routes.insert(ip("9.9.9.9"), Some("wlan0".into()));
    }
    let config = pc.to_config();
    let wanted_rules = pc.kill_switch || pc.block_ipv6 || pc.udp_direct;
    let vpn = if up {
        Vpn::Up(Box::new(SystemVpn {
            kill_switch: pc.kill_switch,
            block_ipv6: pc.block_ipv6,
            udp_direct: pc.udp_direct,
            direct_stun: pc.direct_stun,
            interface: "cloak0".into(),
            dns_server: Some(ip("10.89.0.1")),
            paused,
            default_direct: false,
            firewall: if firewall_unknown {
                Err("not root".into())
            } else if firewall_missing && wanted_rules {
                Ok(cloak_vpn::system::missing_nft(None, &config))
            } else {
                Ok(Vec::new())
            },
            direct_dns: vec![ip("9.9.9.9")],
            pid: Some(4242),
        }))
    } else {
        Vpn::Off
    };
    let facts = Facts {
        ifaces: vec![
            Iface {
                name: "lo".into(),
                addrs: vec![ip("127.0.0.1")],
            },
            Iface {
                name: "wlan0".into(),
                addrs: wlan,
            },
            Iface {
                name: "cloak0".into(),
                addrs: vec![ip("10.89.0.2")],
            },
        ],
        vpn,
        resolvers: Some(resolvers),
        routes,
        sockets,
        exits: vec![Exit {
            id: "exit-tools",
            label: "tools".into(),
            seen: ExitSeen::Seen(exit),
        }],
        probe: Probe::Ran(report.clone()),
        offline: false,
    };
    let findings = leaks::judge(&facts);
    let verdict = |id: &str| findings.iter().find(|f| f.id == id).map(|f| f.verdict);

    // What really leaks, worked out from the facts, not from `judge`.
    let probe_leak = report
        .up
        .iter()
        .chain(&report.dropped)
        .any(|r| r.out && !r.allowed);
    let mut leaking: Vec<&str> = Vec::new();
    if exit_is_own {
        leaking.push("exit-tools");
    }
    if up && extra_resolver && !resolver_via_tun && !pc.kill_switch {
        leaking.push("dns");
    }
    if up && dns_socket && !dns_socket_is_cloaks && !pc.kill_switch {
        leaking.push("dns-sockets");
    }
    if up && own_v6 && !pc.block_ipv6 && !pc.kill_switch && !v6_via_tun {
        leaking.push("ipv6");
    }
    if up && pc.udp_direct && pc.direct_stun {
        leaking.push("webrtc");
    }
    if probe_leak {
        leaking.push("kill-switch");
    }
    if up && firewall_missing && !firewall_unknown && wanted_rules {
        leaking.push("firewall");
    }
    if paused {
        leaking.push("system-vpn");
    }
    let trace = format!(
        "{pc:?} up {up} paused {paused} removed {removed:?}\n{}",
        leaks::to_text(&findings, cloak_reqwest::style::Colors::None)
    );
    for id in &leaking {
        if verdict(id) != Some(Verdict::Fail) {
            return fail(
                "doctor_reports_real_leaks",
                seed,
                format!("`{id}` leaks but was {:?}\n{trace}", verdict(id)),
            );
        }
    }
    for f in &findings {
        if f.verdict == Verdict::Fail && !leaking.contains(&f.id) {
            return fail(
                "doctor_no_false_alarms",
                seed,
                format!("`{}` failed with nothing leaking\n{trace}", f.id),
            );
        }
    }
    // Whatever it found, the way out is there, offline.
    if !leaks::to_text(&findings, cloak_reqwest::style::Colors::None)
        .contains("cloak help kill-switch")
    {
        return fail(
            "doctor_reports_real_leaks",
            seed,
            "no way out in the report",
        );
    }
    Ok(trace)
}
