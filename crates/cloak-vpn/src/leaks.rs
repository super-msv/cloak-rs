//! `cloak doctor --leaks`: a leak test that needs no outside "what's my
//! IP" site.
//!
//! What it looks at, in [`Facts`]:
//!
//! - where each of cloak's paths exits: cloak's own echo (the relay's
//!   `/ip`, [`ECHO`]) says which address it sees, and that's compared with
//!   this computer's own interface addresses. The request goes through the
//!   VPN (or Tor) only; the system VPN's path is tried only when the system
//!   VPN says it would carry it;
//! - DNS, locally: which resolvers the system uses and which interface the
//!   routes take them through, and which sockets talk to a DNS server
//!   (port 53, or 853 for DNS over TLS) directly;
//! - IPv6: public IPv6 addresses, and whether anything stops them;
//! - UDP that WebRTC uses (STUN), as the system VPN is set up;
//! - the kill switch with the tunnel gone: cloak's own firewall rules are
//!   loaded in a throwaway network namespace (Linux, no root needed),
//!   test packets are sent with the tunnel up and then with it deleted,
//!   and a counter on the fake uplink says which got out. Nothing leaves
//!   the namespace, and nothing on the real system is touched;
//! - whether the system VPN's firewall rules are in place now.
//!
//! [`judge`] turns them into a pass/fail list with how to fix each failure;
//! it's pure, so the simulation tests plant leaks and check every one is
//! reported.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::rescue::Os;

/// cloak's own address echo: the relay answers `/ip` with the address a
/// request came from, and nothing else (it keeps no logs).
pub const ECHO: &str = "https://relay.cloak-rs.com/ip";

/// How a check came out.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Verdict {
    Pass,
    Warn,
    Fail,
    /// Not tested, and why is said.
    Skip,
}

impl Verdict {
    pub fn word(self) -> &'static str {
        match self {
            Verdict::Pass => "PASS",
            Verdict::Warn => "WARN",
            Verdict::Fail => "FAIL",
            Verdict::Skip => "SKIP",
        }
    }
}

/// One line of the report.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Finding {
    pub id: &'static str,
    pub verdict: Verdict,
    pub text: String,
    /// What to do about it (failures and warnings).
    pub fix: Option<String>,
    /// The check sent something over the network (through the tunnel).
    pub network: bool,
}

fn finding(id: &'static str, verdict: Verdict, text: impl Into<String>) -> Finding {
    Finding {
        id,
        verdict,
        text: text.into(),
        fix: None,
        network: false,
    }
}

impl Finding {
    fn fix(mut self, fix: impl Into<String>) -> Finding {
        self.fix = Some(fix.into());
        self
    }

    fn online(mut self) -> Finding {
        self.network = true;
        self
    }
}

/// A network interface and its addresses.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Iface {
    pub name: String,
    pub addrs: Vec<IpAddr>,
}

/// What the running system VPN says about itself.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SystemVpn {
    pub kill_switch: bool,
    pub block_ipv6: bool,
    pub udp_direct: bool,
    pub direct_stun: bool,
    /// Its TUN device.
    pub interface: String,
    /// Its DNS server (the TUN device's gateway).
    pub dns_server: Option<IpAddr>,
    pub paused: bool,
    /// Connections no rule matches go out directly.
    pub default_direct: bool,
    /// What's missing from its firewall rules, or why it couldn't tell.
    pub firewall: Result<Vec<String>, String>,
    /// The DNS servers it uses itself, around the VPN, for direct
    /// connections and VPN providers' APIs.
    pub direct_dns: Vec<IpAddr>,
    pub pid: Option<u32>,
}

impl Default for SystemVpn {
    fn default() -> Self {
        SystemVpn {
            kill_switch: false,
            block_ipv6: false,
            udp_direct: false,
            direct_stun: false,
            interface: String::new(),
            dns_server: None,
            paused: false,
            default_direct: false,
            firewall: Ok(Vec::new()),
            direct_dns: Vec::new(),
            pid: None,
        }
    }
}

/// The system VPN.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Vpn {
    Off,
    /// Not running, but its kill switch holds: nothing gets out.
    Held,
    /// It may be running, but couldn't be asked.
    Unknown(String),
    Up(Box<SystemVpn>),
}

/// A connected socket.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Socket {
    pub tcp: bool,
    pub remote: SocketAddr,
    pub uid: Option<u32>,
    pub pid: Option<u32>,
    pub program: Option<String>,
}

/// Where one of cloak's paths exits.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ExitSeen {
    /// The echo saw this address.
    Seen(IpAddr),
    /// The request didn't get through.
    Failed(String),
    /// Not tried, and why.
    Skipped(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Exit {
    pub id: &'static str,
    /// The path, in words: "cloak curl, run, tunnel and socks".
    pub label: String,
    pub seen: ExitSeen,
}

/// One test packet of the kill switch probe.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProbePacket {
    pub name: &'static str,
    pub addr: &'static str,
    pub udp: bool,
}

/// The fake uplink's network inside the probe's namespace: the router (and
/// its DNS server) at `.1`.
pub const PROBE_LAN: &str = "192.168.1";

/// What the probe sends, with the tunnel up and with it gone.
pub const PROBES: &[ProbePacket] = &[
    ProbePacket {
        name: "a web connection (TCP 443)",
        addr: "93.184.216.34:443",
        udp: false,
    },
    ProbePacket {
        name: "QUIC (UDP 443)",
        addr: "93.184.216.34:443",
        udp: true,
    },
    ProbePacket {
        name: "WebRTC's STUN (UDP 3478)",
        addr: "93.184.216.34:3478",
        udp: true,
    },
    ProbePacket {
        name: "DNS to a public resolver",
        addr: "9.9.9.9:53",
        udp: true,
    },
    ProbePacket {
        name: "DNS over TCP",
        addr: "9.9.9.9:53",
        udp: false,
    },
    ProbePacket {
        name: "DNS to the router",
        addr: "192.168.1.1:53",
        udp: true,
    },
    ProbePacket {
        name: "IPv6 (TCP 443)",
        addr: "[2606:4700:4700::1111]:443",
        udp: false,
    },
    ProbePacket {
        name: "IPv6 STUN (UDP 3478)",
        addr: "[2606:4700:4700::1111]:3478",
        udp: true,
    },
];

/// The settings the probe tests.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbeConfig {
    pub kill_switch: bool,
    pub block_ipv6: bool,
    pub udp_direct: bool,
    pub direct_stun: bool,
    pub interface: String,
    pub mark: u32,
}

impl ProbeConfig {
    pub fn from_config(c: &crate::config::Config) -> ProbeConfig {
        ProbeConfig {
            kill_switch: c.kill_switch,
            block_ipv6: c.block_ipv6,
            udp_direct: c.udp == crate::config::Udp::Direct,
            direct_stun: c.direct_stun,
            interface: c.network.interface.clone(),
            mark: c.network.mark,
        }
    }

    /// As a configuration file, for cloak's own rule generators.
    pub fn to_config(&self) -> crate::config::Config {
        let text = format!(
            "kill_switch = {}\nblock_ipv6 = {}\nudp = \"{}\"\ndirect_stun = {}\n\
             [dns]\nmode = \"none\"\n[network]\ninterface = \"{}\"\nmark = {}\n",
            self.kill_switch,
            self.block_ipv6,
            if self.udp_direct { "direct" } else { "block" },
            self.direct_stun,
            self.interface,
            self.mark,
        );
        crate::config::Config::parse(&text).expect("a valid config")
    }

    /// Whether `p` is something you opted in to send directly (udp =
    /// "direct": IPv4 UDP but DNS, and STUN only with direct_stun).
    pub fn allows(&self, p: &ProbePacket) -> bool {
        let addr: SocketAddr = p.addr.parse().expect("a probe address");
        let stun = matches!(addr.port(), 3478 | 5349 | 19302..=19309);
        p.udp
            && self.udp_direct
            && addr.is_ipv4()
            && addr.port() != 53
            && (self.direct_stun || !stun)
    }
}

/// What one probe packet did.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbeResult {
    pub name: String,
    /// It went out of the (fake) uplink, around the tunnel.
    pub out: bool,
    /// You opted in to that going out directly.
    pub allowed: bool,
}

/// The probe's findings: with the tunnel up, and with it gone.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbeReport {
    pub config: Option<ProbeConfig>,
    pub up: Vec<ProbeResult>,
    pub dropped: Vec<ProbeResult>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Probe {
    Ran(ProbeReport),
    Skipped(String),
}

/// Everything the leak test found out.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Facts {
    pub ifaces: Vec<Iface>,
    pub vpn: Vpn,
    /// The resolvers the system uses (`None`: couldn't tell).
    pub resolvers: Option<Vec<IpAddr>>,
    /// The interface the system routes each resolver (and a public IPv6
    /// address, under [`V6_TARGET`]) through; `None`: no route.
    pub routes: HashMap<IpAddr, Option<String>>,
    /// Connected sockets.
    pub sockets: Vec<Socket>,
    pub exits: Vec<Exit>,
    pub probe: Probe,
    /// The checks that need the network weren't run (`--offline`).
    pub offline: bool,
}

/// A public IPv6 address, to see where IPv6 would be routed.
pub const V6_TARGET: Ipv6Addr = Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111);

/// Whether an address is on the internet (not local, private, link-local,
/// loopback, CGNAT or ULA).
pub fn public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => !crate::system::private_v4(v4) && !v4.is_unspecified(),
        IpAddr::V6(v6) => {
            let s = v6.segments();
            !(v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (s[0] & 0xfe00) == 0xfc00
                || (s[0] & 0xffc0) == 0xfe80
                || v6.to_ipv4_mapped().is_some())
        }
    }
}

/// The offline way out, shown with every report.
pub fn recovery() -> String {
    format!(
        "Internet blocked? `{}` lifts the kill switch (traffic then goes out directly, \
         around the VPN); `cloak help kill-switch` explains it all, offline.",
        Os::this().admin("down")
    )
}

/// The checks, from what was found.
pub fn judge(f: &Facts) -> Vec<Finding> {
    let mut out = Vec::new();
    let vpn = match &f.vpn {
        Vpn::Up(v) => Some(v.as_ref()),
        _ => None,
    };
    let tun = vpn.map(|v| v.interface.as_str());
    // This computer's own addresses (not the system VPN's device).
    let own: Vec<IpAddr> = f
        .ifaces
        .iter()
        .filter(|i| Some(i.name.as_str()) != tun)
        .flat_map(|i| i.addrs.iter().copied())
        .collect();
    let own_public: Vec<IpAddr> = own.iter().copied().filter(|a| public(*a)).collect();

    // The system VPN itself.
    out.push(match &f.vpn {
        Vpn::Off => finding(
            "system-vpn",
            Verdict::Warn,
            "System VPN: not running, so only what you start with cloak (curl, run, tunnel, \
             socks) goes through the VPN; other programs, DNS, IPv6 and WebRTC aren't covered",
        )
        .fix(format!(
            "`{}` covers the whole system",
            Os::this().admin("up")
        )),
        Vpn::Held => finding(
            "system-vpn",
            Verdict::Warn,
            "System VPN: not running, and its kill switch holds: nothing gets out but the \
             local network",
        )
        .fix(format!(
            "`{}` to start it again, or `{}` to lift the kill switch",
            Os::this().admin("up"),
            Os::this().admin("down")
        )),
        Vpn::Unknown(e) => finding(
            "system-vpn",
            Verdict::Warn,
            format!("System VPN: couldn't ask it: {e}"),
        ),
        Vpn::Up(v) if v.paused => finding(
            "system-vpn",
            Verdict::Fail,
            "System VPN: paused, so connections go out directly, from your own address",
        )
        .fix("`cloak resume`"),
        Vpn::Up(v) if v.default_direct => finding(
            "system-vpn",
            Verdict::Warn,
            "System VPN: running, but connections no rule matches go out directly \
             (default = \"direct\", your choice)",
        )
        .fix("`cloak set --route vpn` to send them through the VPN"),
        Vpn::Up(_) => finding("system-vpn", Verdict::Pass, "System VPN: running"),
    });

    // Exits.
    for exit in &f.exits {
        out.push(match &exit.seen {
            ExitSeen::Seen(ip) if own.contains(ip) => finding(
                exit.id,
                Verdict::Fail,
                format!(
                    "{}: websites see {ip}, this computer's own address: it goes around the \
                     VPN",
                    exit.label
                ),
            )
            .fix("check `cloak status` and your VPN credentials (`cloak setup`); `cloak doctor` says more")
            .online(),
            ExitSeen::Seen(ip) => finding(
                exit.id,
                Verdict::Pass,
                format!(
                    "{}: websites see {ip}, not this computer's address ({})",
                    exit.label,
                    if own_public.is_empty() {
                        "it has only private ones, behind a router".to_string()
                    } else {
                        join(&own_public)
                    }
                ),
            )
            .online(),
            ExitSeen::Failed(e) => finding(
                exit.id,
                Verdict::Warn,
                format!("{}: the echo wasn't reached ({e})", exit.label),
            )
            .fix("`cloak doctor` checks the VPN itself")
            .online(),
            ExitSeen::Skipped(why) => {
                finding(exit.id, Verdict::Skip, format!("{}: not tested: {why}", exit.label))
            }
        });
    }

    // DNS: the resolvers, and the routes to them.
    out.push(judge_resolvers(f, vpn));
    out.push(judge_dns_sockets(f, vpn));

    // IPv6.
    let own_v6: Vec<IpAddr> = own_public.iter().copied().filter(IpAddr::is_ipv6).collect();
    let v6_route = f.routes.get(&IpAddr::V6(V6_TARGET)).cloned().flatten();
    out.push(match (vpn, own_v6.is_empty()) {
        (_, true) => finding(
            "ipv6",
            Verdict::Pass,
            "IPv6: this computer has no public IPv6 address, so none can leak",
        ),
        (Some(v), false) if v.block_ipv6 || v.kill_switch => finding(
            "ipv6",
            Verdict::Pass,
            format!(
                "IPv6: this computer has {}, and the system VPN {} it",
                join(&own_v6),
                if v.block_ipv6 { "blocks" } else { "keeps the kill switch on" }
            ),
        ),
        (Some(v), false) if v6_route.as_deref() == Some(v.interface.as_str()) => finding(
            "ipv6",
            Verdict::Pass,
            format!("IPv6: routed into the system VPN ({})", v.interface),
        ),
        (Some(_), false) => finding(
            "ipv6",
            Verdict::Fail,
            format!(
                "IPv6: this computer has {} and nothing stops IPv6 ({}): it goes around the VPN",
                join(&own_v6),
                v6_route
                    .map(|d| format!("routed through {d}"))
                    .unwrap_or_else(|| "no route found".into())
            ),
        )
        .fix("block_ipv6 = true (the default) or kill_switch = true in vpn.toml, then restart the VPN"),
        (None, false) => finding(
            "ipv6",
            Verdict::Skip,
            format!(
                "IPv6: this computer has {}; without the system VPN, programs outside cloak \
                 use it directly (cloak's own tools don't)",
                join(&own_v6)
            ),
        ),
    });

    // WebRTC: UDP, STUN.
    out.push(match vpn {
        Some(v) if v.udp_direct && v.direct_stun => finding(
            "webrtc",
            Verdict::Fail,
            "WebRTC: UDP goes out directly, STUN included (udp = \"direct\", direct_stun = \
             true): any website can learn your real address through your browser",
        )
        .fix("direct_stun = false (or udp = \"block\") in vpn.toml"),
        Some(v) if v.udp_direct => finding(
            "webrtc",
            Verdict::Warn,
            "WebRTC: STUN is blocked, so websites can't learn your address through it, but \
             other UDP (games, calls, QUIC) goes out directly (udp = \"direct\", your choice)",
        )
        .fix("udp = \"block\" in vpn.toml keeps all of it inside"),
        Some(_) => finding(
            "webrtc",
            Verdict::Pass,
            "WebRTC: UDP other than DNS is blocked, so STUN can't show websites your address",
        ),
        None => finding(
            "webrtc",
            Verdict::Skip,
            "WebRTC: without the system VPN, browsers outside cloak use STUN directly",
        ),
    });

    // The kill switch with the tunnel gone.
    out.push(judge_probe(&f.probe));

    // The firewall rules now.
    out.push(match (&f.vpn, vpn) {
        (_, Some(v)) if !v.kill_switch && !v.block_ipv6 && !v.udp_direct => finding(
            "firewall",
            Verdict::Warn,
            "Firewall: the system VPN has no kill switch, so it loads no rules",
        )
        .fix("kill_switch = true in vpn.toml (the default)"),
        (_, Some(v)) => match &v.firewall {
            Ok(missing) if missing.is_empty() => finding(
                "firewall",
                Verdict::Pass,
                "Firewall: the system VPN's rules are in place",
            ),
            Ok(missing) => finding(
                "firewall",
                Verdict::Fail,
                format!("Firewall: missing {}", missing.join("; ")),
            )
            .fix(format!(
                "restart the VPN (`{}`, then `{}`), which loads them again; if something else \
                 keeps removing them (another firewall tool), stop it",
                Os::this().admin("down"),
                Os::this().admin("up")
            )),
            Err(why) => finding(
                "firewall",
                Verdict::Skip,
                format!("Firewall: not checked ({why})"),
            ),
        },
        (Vpn::Held, _) => finding(
            "firewall",
            Verdict::Pass,
            "Firewall: the kill switch's rules hold while the VPN isn't running",
        ),
        _ => finding(
            "firewall",
            Verdict::Skip,
            "Firewall: the system VPN isn't running, so there are no rules to check",
        ),
    });
    out
}

fn judge_resolvers(f: &Facts, vpn: Option<&SystemVpn>) -> Finding {
    let Some(v) = vpn else {
        return finding(
            "dns",
            Verdict::Skip,
            "DNS: without the system VPN, programs outside cloak use the system's resolvers \
             directly (cloak curl, run, tunnel and socks look names up inside the tunnel)",
        );
    };
    let Some(resolvers) = &f.resolvers else {
        return finding(
            "dns",
            Verdict::Warn,
            "DNS: couldn't tell which resolvers this system uses",
        );
    };
    let mut leaking = Vec::new();
    let mut stopped = Vec::new();
    for r in resolvers.iter().filter(|r| !r.is_loopback()) {
        if Some(*r) == v.dns_server {
            continue;
        }
        let dev = f.routes.get(r).cloned().flatten();
        if dev.as_deref() == Some(v.interface.as_str()) {
            continue;
        }
        let what = format!(
            "{r}{}",
            dev.map(|d| format!(" (through {d})")).unwrap_or_default()
        );
        if v.kill_switch {
            stopped.push(what);
        } else {
            leaking.push(what);
        }
    }
    let gateway = v
        .dns_server
        .map(|g| g.to_string())
        .unwrap_or_else(|| "cloak's".into());
    if !leaking.is_empty() {
        return finding(
            "dns",
            Verdict::Fail,
            format!(
                "DNS: this system also asks {}, around the VPN: those lookups leak",
                leaking.join(", ")
            ),
        )
        .fix(format!(
            "point DNS at {gateway} only (dns.mode = \"auto\" does), or turn the kill switch \
             on (kill_switch = true), then restart the VPN"
        ));
    }
    if !stopped.is_empty() {
        return finding(
            "dns",
            Verdict::Warn,
            format!(
                "DNS: this system also lists {}; the kill switch stops those lookups, so some \
                 names may fail to resolve",
                stopped.join(", ")
            ),
        )
        .fix(format!(
            "point DNS at {gateway} only (dns.mode = \"auto\" does)"
        ));
    }
    finding(
        "dns",
        Verdict::Pass,
        format!(
            "DNS: the system asks only {gateway}, the system VPN, which looks names up through the VPN"
        ),
    )
}

/// Sockets talking to a DNS server directly: port 53, or 853 (DNS over
/// TLS), to anything but the system VPN, this computer, or the system
/// VPN's own direct DNS servers.
pub fn dns_sockets<'a>(f: &'a Facts, vpn: Option<&SystemVpn>) -> Vec<&'a Socket> {
    f.sockets
        .iter()
        .filter(|s| s.remote.port() == 53 || (s.tcp && s.remote.port() == 853))
        .filter(|s| !s.remote.ip().is_loopback())
        .filter(|s| {
            let Some(v) = vpn else { return true };
            Some(s.remote.ip()) != v.dns_server
                && !(s.pid.is_some() && s.pid == v.pid)
                && !(v.direct_dns.contains(&s.remote.ip()) && matches!(s.uid, Some(0) | None))
        })
        .collect()
}

fn judge_dns_sockets(f: &Facts, vpn: Option<&SystemVpn>) -> Finding {
    let found = dns_sockets(f, vpn);
    if found.is_empty() {
        return finding(
            "dns-sockets",
            Verdict::Pass,
            format!(
                "DNS sockets: no program is talking to a DNS server directly right now ({} \
                 connections looked at)",
                f.sockets.len()
            ),
        );
    }
    let mut who: Vec<String> = found
        .iter()
        .map(|s| {
            format!(
                "{} → {}{}",
                s.program.as_deref().unwrap_or("a program"),
                s.remote,
                if s.tcp && s.remote.port() == 853 {
                    " (DNS over TLS)"
                } else {
                    ""
                }
            )
        })
        .collect();
    who.sort();
    who.dedup();
    let who = who.join(", ");
    match vpn {
        Some(v) if v.kill_switch => finding(
            "dns-sockets",
            Verdict::Warn,
            format!("DNS sockets: {who} directly; the kill switch stops it"),
        )
        .fix("let these use the system's DNS (a browser's \"secure DNS\" setting, for one)"),
        Some(v)
            if found
                .iter()
                .all(|s| f.routes.get(&s.remote.ip()).cloned().flatten().as_deref() == Some(v.interface.as_str())) =>
        {
            finding(
                "dns-sockets",
                Verdict::Pass,
                format!("DNS sockets: {who}, inside the system VPN"),
            )
        }
        Some(_) => finding(
            "dns-sockets",
            Verdict::Fail,
            format!("DNS sockets: {who}, around the VPN: those lookups leak"),
        )
        .fix("kill_switch = true in vpn.toml stops them; or set those programs to use the system's DNS"),
        None => finding(
            "dns-sockets",
            Verdict::Skip,
            format!("DNS sockets: {who} (without the system VPN, that's expected)"),
        ),
    }
}

/// The kill switch probe's verdict.
pub fn judge_probe(probe: &Probe) -> Finding {
    let report = match probe {
        Probe::Skipped(why) => {
            return finding(
                "kill-switch",
                Verdict::Skip,
                format!("Kill switch when the tunnel drops: not tested ({why})"),
            );
        }
        Probe::Ran(r) => r,
    };
    if let Some(e) = &report.error {
        return finding(
            "kill-switch",
            Verdict::Skip,
            format!("Kill switch when the tunnel drops: not tested ({e})"),
        );
    }
    let leaks = |phase: &[ProbeResult]| -> Vec<String> {
        phase
            .iter()
            .filter(|r| r.out && !r.allowed)
            .map(|r| r.name.clone())
            .collect()
    };
    let (up, dropped) = (leaks(&report.up), leaks(&report.dropped));
    let kill_switch = report.config.as_ref().is_some_and(|c| c.kill_switch);
    let fix = if kill_switch {
        format!(
            "this is a bug in cloak's rules on this system: please report it. Meanwhile \
             `{}` keeps the internet blocked until the VPN is up again",
            Os::this().admin("service install")
        )
    } else {
        "kill_switch = true in vpn.toml (the default), then restart the VPN".to_string()
    };
    if !dropped.is_empty() || !up.is_empty() {
        let mut parts = Vec::new();
        if !dropped.is_empty() {
            parts.push(format!(
                "with the tunnel gone, {} went out directly",
                dropped.join(", ")
            ));
        }
        if !up.is_empty() {
            parts.push(format!("with it up, {} went around it", up.join(", ")));
        }
        return finding(
            "kill-switch",
            Verdict::Fail,
            format!(
                "Kill switch (tested in a throwaway namespace with your settings): {}",
                parts.join("; ")
            ),
        )
        .fix(fix);
    }
    let allowed: Vec<&str> = report
        .dropped
        .iter()
        .filter(|r| r.out && r.allowed)
        .map(|r| r.name.as_str())
        .collect();
    finding(
        "kill-switch",
        Verdict::Pass,
        format!(
            "Kill switch (tested in a throwaway namespace with your settings): with the tunnel \
             gone, nothing got out{}",
            if allowed.is_empty() {
                String::new()
            } else {
                format!(" but what you opted in to ({})", allowed.join(", "))
            }
        ),
    )
}

fn join(addrs: &[IpAddr]) -> String {
    addrs
        .iter()
        .map(IpAddr::to_string)
        .collect::<Vec<_>>()
        .join(", ")
}

/// The report as text: one line a check, the fix under each failure and
/// warning, then what went over the network and the way out if blocked.
pub fn to_text(findings: &[Finding], colors: cloak_reqwest::style::Colors) -> String {
    use cloak_reqwest::style;
    let failed = findings
        .iter()
        .filter(|f| f.verdict == Verdict::Fail)
        .count();
    let mut text = format!(
        "cloak doctor --leaks: {} checks, {}\n\n",
        findings.len(),
        match failed {
            0 => "no leaks found".to_string(),
            1 => "1 failed".to_string(),
            n => format!("{n} failed"),
        }
    );
    for f in findings {
        let word = f.verdict.word();
        let word = match f.verdict {
            Verdict::Fail => style::tint(word, style::BLOCK, colors),
            Verdict::Warn => style::tint(word, style::WARNING, colors),
            Verdict::Pass => style::tint(word, style::NORMAL, colors),
            Verdict::Skip => style::dim(word, colors),
        };
        text += &format!("{word}  {}\n", f.text);
        if let Some(fix) = &f.fix
            && matches!(f.verdict, Verdict::Fail | Verdict::Warn)
        {
            text += &format!("      {} {fix}\n", style::dim("fix:", colors));
        }
    }
    text += "\n";
    text += &network_note(findings);
    text += "\n";
    text += &recovery();
    text += "\n";
    text
}

fn network_note(findings: &[Finding]) -> String {
    if findings.iter().any(|f| f.network) {
        format!(
            "Network: only the exit checks went out, to cloak's echo ({ECHO}), through the \
             VPN or Tor; everything else was looked at on this computer."
        )
    } else {
        "Network: nothing was sent; everything was looked at on this computer.".into()
    }
}

pub fn to_json(findings: &[Finding]) -> Value {
    json!({
        "version": env!("CARGO_PKG_VERSION"),
        "ok": !findings.iter().any(|f| f.verdict == Verdict::Fail),
        "checks": findings.iter().map(|f| json!({
            "check": f.id,
            "result": f.verdict,
            "message": f.text,
            "fix": f.fix,
            "network": f.network,
        })).collect::<Vec<_>>(),
        "network": network_note(findings),
        "recovery": recovery(),
    })
}

/// How [`gather`] runs.
pub struct Options<'a> {
    /// Leave out everything that needs the network.
    pub offline: bool,
    /// The echo to ask (default [`ECHO`]).
    pub echo: String,
    /// How cloak's own tools connect (`--tor`, `--country`, …).
    pub vpn: &'a cloak_reqwest::cli::VpnArgs,
}

/// Finds everything out. Only the exit checks touch the network, through
/// the VPN or Tor (and the system VPN's path only when it says it would
/// carry the request).
pub async fn gather(opts: &Options<'_>) -> Facts {
    let vpn = ask_system_vpn().await;
    let up = match &vpn {
        Vpn::Up(v) => Some(v.as_ref().clone()),
        _ => None,
    };
    let resolvers = crate::doctor::system_dns_servers();
    let mut targets: Vec<IpAddr> = resolvers.clone().unwrap_or_default();
    targets.push(IpAddr::V6(V6_TARGET));
    let sockets = connected_sockets();
    targets.extend(
        sockets
            .iter()
            .filter(|s| s.remote.port() == 53 || s.remote.port() == 853)
            .map(|s| s.remote.ip()),
    );
    targets.sort();
    targets.dedup();
    let routes = targets.iter().map(|t| (*t, route_dev(*t))).collect();
    let exits = if opts.offline {
        let why = "--offline".to_string();
        vec![
            Exit {
                id: "exit-tools",
                label: TOOLS.into(),
                seen: ExitSeen::Skipped(why.clone()),
            },
            Exit {
                id: "exit-system",
                label: "The system VPN".into(),
                seen: ExitSeen::Skipped(why),
            },
        ]
    } else {
        vec![
            exit_tools(opts).await,
            exit_system(&opts.echo, up.as_ref()).await,
        ]
    };
    let probe_config = match &up {
        Some(_) => leaks_status().await.map(|(_, c)| c).ok().flatten(),
        None => None,
    }
    .or_else(|| {
        let mut config = crate::config::Config::load(&crate::config_path()).ok()?;
        crate::daemon::Runtime::load(&config)
            .advanced
            .apply(&mut config);
        Some(ProbeConfig::from_config(&config))
    })
    .unwrap_or_else(|| {
        ProbeConfig::from_config(&crate::config::Config::parse("").expect("defaults"))
    });
    let probe = namespace_probe(&probe_config).await;
    Facts {
        ifaces: local_interfaces(),
        vpn,
        resolvers,
        routes,
        sockets,
        exits,
        probe,
        offline: opts.offline,
    }
}

const TOOLS: &str = "cloak curl, run, tunnel and socks";

async fn exit_tools(opts: &Options<'_>) -> Exit {
    let label = TOOLS.to_string();
    let seen = match crate::doctor::vpn_client(opts.vpn).await {
        Err(e) => ExitSeen::Skipped(format!("the VPN isn't set up: {e}")),
        Ok(client) => match crate::doctor::fetch(&client, &opts.echo).await {
            Ok(text) => match text.trim().parse() {
                Ok(ip) => ExitSeen::Seen(ip),
                Err(_) => ExitSeen::Failed("the echo answered oddly".into()),
            },
            Err(e) => ExitSeen::Failed(e),
        },
    };
    Exit {
        id: "exit-tools",
        label,
        seen,
    }
}

/// Through the system VPN, as any program connects: only when it says it
/// would carry the request through a profile.
async fn exit_system(echo: &str, vpn: Option<&SystemVpn>) -> Exit {
    let label = "The system VPN (every other program)".to_string();
    let skip = |why: &str| Exit {
        id: "exit-system",
        label: label.clone(),
        seen: ExitSeen::Skipped(why.into()),
    };
    let Some(v) = vpn else {
        return skip("it isn't running");
    };
    if v.paused {
        return skip("it's paused, so the request would go out directly");
    }
    let Some(host) = reqwest::Url::parse(echo)
        .ok()
        .and_then(|u| u.host_str().map(str::to_string))
    else {
        return skip("the echo's address isn't a URL");
    };
    use crate::control::{Request, request};
    let program = std::env::current_exe()
        .ok()
        .map(|p| p.display().to_string());
    let route = request(
        &crate::runtime_dir(),
        &Request::Explain {
            host,
            port: 443,
            program,
            uid: None,
        },
    )
    .await
    .ok()
    .and_then(|r| r.data["route"].as_str().map(str::to_string));
    match route.as_deref() {
        None => return skip("the system VPN couldn't say where it would go"),
        Some("direct") => {
            return skip(
                "a rule sends it around the VPN, so it wasn't sent (nothing goes out in the clear)",
            );
        }
        Some("block") => return skip("a rule blocks it"),
        Some(_) => {}
    }
    let client = match reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(20))
        .build()
    {
        Ok(c) => c,
        Err(e) => return skip(&e.to_string()),
    };
    let seen = match crate::doctor::fetch(&client, echo).await {
        Ok(text) => match text.trim().parse() {
            Ok(ip) => ExitSeen::Seen(ip),
            Err(_) => ExitSeen::Failed("the echo answered oddly".into()),
        },
        Err(e) => ExitSeen::Failed(e),
    };
    Exit {
        id: "exit-system",
        label,
        seen,
    }
}

/// The system VPN's answer to [`crate::control::Request::Leaks`]: its
/// facts and the settings the probe should test.
async fn leaks_status() -> Result<(Value, Option<ProbeConfig>), String> {
    use crate::control::{Request, request};
    let r = request(&crate::runtime_dir(), &Request::Leaks)
        .await
        .map_err(|e| e.to_string())?;
    if !r.ok {
        return Err(r.text);
    }
    let d = r.data;
    let config = Some(ProbeConfig {
        kill_switch: d["kill_switch"].as_bool().unwrap_or(false),
        block_ipv6: d["block_ipv6"].as_bool().unwrap_or(false),
        udp_direct: d["udp"].as_str() == Some("direct"),
        direct_stun: d["direct_stun"].as_bool().unwrap_or(false),
        interface: d["interface"].as_str().unwrap_or("cloak0").to_string(),
        mark: d["mark"].as_u64().unwrap_or(0xc10a) as u32,
    });
    Ok((d, config))
}

async fn ask_system_vpn() -> Vpn {
    use crate::control::{Request, request};
    let dir = crate::runtime_dir();
    let status = match request(&dir, &Request::Status).await {
        Ok(r) if r.ok => r.data,
        Ok(r) => return Vpn::Unknown(r.text),
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused
            ) =>
        {
            return if crate::notice::detect(&dir).await == Some(crate::Notice::Held) {
                Vpn::Held
            } else {
                Vpn::Off
            };
        }
        Err(e) => return Vpn::Unknown(e.to_string()),
    };
    let leaks = leaks_status().await;
    let d = leaks
        .as_ref()
        .map(|(d, _)| d.clone())
        .unwrap_or(Value::Null);
    let firewall = match &leaks {
        Err(e) => Err(format!("the system VPN didn't say: {e}")),
        Ok(_) if d["firewall"]["checked"] == true => Ok(d["firewall"]["missing"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|m| m.as_str().map(str::to_string))
            .collect()),
        Ok(_) => Err(d["firewall"]["why"]
            .as_str()
            .unwrap_or("it couldn't tell")
            .to_string()),
    };
    Vpn::Up(Box::new(SystemVpn {
        kill_switch: status["kill_switch"].as_bool().unwrap_or(false),
        block_ipv6: status["block_ipv6"].as_bool().unwrap_or(false),
        udp_direct: status["udp"].as_str() == Some("direct"),
        direct_stun: status["direct_stun"].as_bool().unwrap_or(false),
        interface: status["interface"].as_str().unwrap_or("").to_string(),
        dns_server: status["dns_server"].as_str().and_then(|s| s.parse().ok()),
        paused: !status["vpn_paused"].is_null(),
        default_direct: status["default"].as_str() == Some("direct"),
        firewall,
        direct_dns: d["direct_dns"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|s| s.as_str()?.parse().ok())
            .collect(),
        pid: d["pid"].as_u64().map(|p| p as u32),
    }))
}

/// The interface the system would send a packet to `ip` through.
fn route_dev(ip: IpAddr) -> Option<String> {
    let run = |program: &str, args: &[&str]| -> Option<String> {
        let out = crate::system::command(program).args(args).output().ok()?;
        out.status
            .success()
            .then(|| String::from_utf8_lossy(&out.stdout).into_owned())
    };
    let ip = ip.to_string();
    if cfg!(target_os = "linux") {
        return run("ip", &["route", "get", &ip]).and_then(|t| word_after(&t, "dev"));
    }
    if cfg!(target_os = "macos") {
        let family = if ip.contains(':') { "-inet6" } else { "-inet" };
        return run("route", &["-n", "get", family, &ip])
            .and_then(|t| word_after(&t, "interface:"));
    }
    None
}

/// The word after `key` in a tool's output.
pub fn word_after(text: &str, key: &str) -> Option<String> {
    let mut words = text.split_whitespace();
    while let Some(w) = words.next() {
        if w == key {
            return words.next().map(str::to_string);
        }
    }
    None
}

/// This computer's interfaces and their addresses.
#[cfg(unix)]
pub fn local_interfaces() -> Vec<Iface> {
    let mut out: Vec<Iface> = Vec::new();
    let mut ifap: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: getifaddrs fills the list, freed below.
    if unsafe { libc::getifaddrs(&mut ifap) } != 0 {
        return out;
    }
    let mut cur = ifap;
    while !cur.is_null() {
        // SAFETY: a node of the list getifaddrs returned.
        let ifa = unsafe { &*cur };
        cur = ifa.ifa_next;
        if ifa.ifa_addr.is_null() || ifa.ifa_name.is_null() {
            continue;
        }
        // SAFETY: a NUL-terminated name and an address of the family it
        // says.
        let name = unsafe { std::ffi::CStr::from_ptr(ifa.ifa_name) }
            .to_string_lossy()
            .into_owned();
        let family = i32::from(unsafe { (*ifa.ifa_addr).sa_family });
        let ip = if family == libc::AF_INET {
            let sin = unsafe { &*(ifa.ifa_addr as *const libc::sockaddr_in) };
            IpAddr::V4(Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr)))
        } else if family == libc::AF_INET6 {
            let sin6 = unsafe { &*(ifa.ifa_addr as *const libc::sockaddr_in6) };
            IpAddr::V6(Ipv6Addr::from(sin6.sin6_addr.s6_addr))
        } else {
            continue;
        };
        match out.iter_mut().find(|i| i.name == name) {
            Some(i) => i.addrs.push(ip),
            None => out.push(Iface {
                name,
                addrs: vec![ip],
            }),
        }
    }
    // SAFETY: the list from getifaddrs.
    unsafe { libc::freeifaddrs(ifap) };
    out
}

/// This computer's interfaces and their addresses.
#[cfg(windows)]
pub fn local_interfaces() -> Vec<Iface> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_DNS_SERVER, GAA_FLAG_SKIP_MULTICAST,
        GetAdaptersAddresses, IP_ADAPTER_ADDRESSES_LH,
    };
    use windows_sys::Win32::Networking::WinSock::{
        AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR_IN, SOCKADDR_IN6,
    };
    let mut size: u32 = 32 * 1024;
    let mut buf: Vec<u64> = Vec::new();
    let flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
    for _ in 0..4 {
        buf.resize((size as usize).div_ceil(8), 0);
        // SAFETY: the buffer holds `size` bytes; the call fills it or says
        // how much it needs.
        let r = unsafe {
            GetAdaptersAddresses(
                AF_UNSPEC as u32,
                flags,
                std::ptr::null(),
                buf.as_mut_ptr().cast(),
                &mut size,
            )
        };
        if r == 111 {
            // ERROR_BUFFER_OVERFLOW
            continue;
        }
        if r != 0 {
            return Vec::new();
        }
        let mut out = Vec::new();
        let mut adapter = buf.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
        while !adapter.is_null() {
            // SAFETY: a node of the list the call wrote into the buffer.
            let a = unsafe { &*adapter };
            adapter = a.Next;
            let name = if a.FriendlyName.is_null() {
                String::new()
            } else {
                // SAFETY: a NUL-terminated wide string.
                let len = (0..)
                    .take_while(|&i| unsafe { *a.FriendlyName.add(i) } != 0)
                    .count();
                String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(a.FriendlyName, len) })
            };
            let mut addrs = Vec::new();
            let mut u = a.FirstUnicastAddress;
            while !u.is_null() {
                // SAFETY: a node of the adapter's address list.
                let ua = unsafe { &*u };
                u = ua.Next;
                let sa = ua.Address.lpSockaddr;
                if sa.is_null() {
                    continue;
                }
                // SAFETY: the address is of the family it says.
                let family = unsafe { (*sa).sa_family };
                if family == AF_INET {
                    let sin = unsafe { &*(sa as *const SOCKADDR_IN) };
                    let raw = unsafe { sin.sin_addr.S_un.S_addr };
                    addrs.push(IpAddr::V4(Ipv4Addr::from(u32::from_be(raw))));
                } else if family == AF_INET6 {
                    let sin6 = unsafe { &*(sa as *const SOCKADDR_IN6) };
                    addrs.push(IpAddr::V6(Ipv6Addr::from(unsafe { sin6.sin6_addr.u.Byte })));
                }
            }
            out.push(Iface { name, addrs });
        }
        return out;
    }
    Vec::new()
}

/// Connected sockets this user can see: from /proc on Linux (with the
/// program, where this user may look), from `netstat` elsewhere.
pub fn connected_sockets() -> Vec<Socket> {
    #[cfg(target_os = "linux")]
    {
        let mut sockets = Vec::new();
        for (file, tcp) in [
            ("/proc/net/tcp", true),
            ("/proc/net/tcp6", true),
            ("/proc/net/udp", false),
            ("/proc/net/udp6", false),
        ] {
            if let Ok(text) = std::fs::read_to_string(file) {
                sockets.extend(parse_proc_net(&text, tcp));
            }
        }
        let owners = inode_owners();
        sockets
            .into_iter()
            .map(|(mut s, inode)| {
                if let Some((pid, program)) = owners.get(&inode) {
                    s.pid = Some(*pid);
                    s.program = program.clone();
                }
                s
            })
            .collect()
    }
    #[cfg(not(target_os = "linux"))]
    {
        let out = crate::system::command("netstat").arg("-an").output();
        out.map(|o| parse_netstat(&String::from_utf8_lossy(&o.stdout)))
            .unwrap_or_default()
    }
}

/// Connected sockets in a /proc/net/{tcp,udp}{,6} file, with their inodes:
/// TCP ones established or connecting, UDP ones with a remote end.
pub fn parse_proc_net(text: &str, tcp: bool) -> Vec<(Socket, u64)> {
    let mut out = Vec::new();
    for line in text.lines().skip(1) {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 10 {
            continue;
        }
        let Some(remote) = proc_addr(f[2]) else {
            continue;
        };
        if remote.port() == 0 || remote.ip().is_unspecified() {
            continue;
        }
        if tcp && !matches!(f[3], "01" | "02") {
            continue;
        }
        let (Ok(uid), Ok(inode)) = (f[7].parse::<u32>(), f[9].parse::<u64>()) else {
            continue;
        };
        out.push((
            Socket {
                tcp,
                remote,
                uid: Some(uid),
                pid: None,
                program: None,
            },
            inode,
        ));
    }
    out
}

/// `0100007F:0035` or a 32-digit IPv6 address, as /proc writes them.
fn proc_addr(s: &str) -> Option<SocketAddr> {
    let (addr, port) = s.split_once(':')?;
    let port = u16::from_str_radix(port, 16).ok()?;
    let word = |hex: &str| u32::from_str_radix(hex, 16).ok().map(u32::to_ne_bytes);
    let ip = match addr.len() {
        8 => IpAddr::V4(Ipv4Addr::from(word(addr)?)),
        32 => {
            let mut b = [0u8; 16];
            for i in 0..4 {
                b[i * 4..i * 4 + 4].copy_from_slice(&word(&addr[i * 8..i * 8 + 8])?);
            }
            let v6 = Ipv6Addr::from(b);
            match v6.to_ipv4_mapped() {
                Some(v4) => IpAddr::V4(v4),
                None => IpAddr::V6(v6),
            }
        }
        _ => return None,
    };
    Some(SocketAddr::new(ip, port))
}

/// Which process holds each socket inode (where this user may look).
#[cfg(target_os = "linux")]
fn inode_owners() -> HashMap<u64, (u32, Option<String>)> {
    let mut map = HashMap::new();
    let Ok(dir) = std::fs::read_dir("/proc") else {
        return map;
    };
    for e in dir.flatten() {
        let Some(pid) = e.file_name().to_str().and_then(|n| n.parse::<u32>().ok()) else {
            continue;
        };
        let Ok(fds) = std::fs::read_dir(e.path().join("fd")) else {
            continue;
        };
        let program = std::fs::read_link(e.path().join("exe")).ok().map(|p| {
            p.file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default()
        });
        for fd in fds.flatten() {
            if let Ok(link) = std::fs::read_link(fd.path())
                && let Some(inode) = link
                    .to_str()
                    .and_then(|l| l.strip_prefix("socket:["))
                    .and_then(|l| l.strip_suffix(']'))
                    .and_then(|l| l.parse::<u64>().ok())
            {
                map.entry(inode).or_insert((pid, program.clone()));
            }
        }
    }
    map
}

/// Connected sockets from `netstat -an` (macOS's `1.2.3.4.53` and
/// Windows' `1.2.3.4:53` forms).
pub fn parse_netstat(text: &str) -> Vec<Socket> {
    let addr = |s: &str| -> Option<SocketAddr> {
        if let Ok(a) = s.parse::<SocketAddr>() {
            return Some(a);
        }
        let (ip, port) = s.rsplit_once('.')?;
        Some(SocketAddr::new(ip.parse().ok()?, port.parse().ok()?))
    };
    text.lines()
        .filter_map(|line| {
            let w: Vec<&str> = line.split_whitespace().collect();
            let proto = w.first()?.to_ascii_lowercase();
            let tcp = proto.starts_with("tcp");
            if !tcp && !proto.starts_with("udp") {
                return None;
            }
            // macOS: proto recv send local foreign [state]; Windows: proto
            // local foreign [state].
            let remote = w.iter().skip(1).filter_map(|x| addr(x)).nth(1)?;
            if remote.port() == 0 || remote.ip().is_unspecified() {
                return None;
            }
            if tcp
                && !w
                    .last()
                    .is_some_and(|s| matches!(*s, "ESTABLISHED" | "SYN_SENT"))
            {
                return None;
            }
            Some(Socket {
                tcp,
                remote,
                uid: None,
                pid: None,
                program: None,
            })
        })
        .collect()
}

// ---------------------------------------------------------------- the probe

/// Set in the probe's own process: the network namespace it must leave.
const PROBE_ENV: &str = "CLOAK_LEAK_PROBE_PARENT_NET";

/// Runs the kill switch probe in a throwaway network namespace: this
/// program started again, as [`probe_main`].
pub async fn namespace_probe(config: &ProbeConfig) -> Probe {
    if !cfg!(target_os = "linux") {
        return Probe::Skipped(
            "it needs Linux's network namespaces; the firewall check below covers the rules".into(),
        );
    }
    let config = config.clone();
    tokio::task::spawn_blocking(move || run_probe(&config))
        .await
        .unwrap_or_else(|e| Probe::Skipped(e.to_string()))
}

fn run_probe(config: &ProbeConfig) -> Probe {
    use std::io::Write;
    let Ok(parent) = std::fs::read_link("/proc/self/ns/net") else {
        return Probe::Skipped("can't tell which network namespace this is".into());
    };
    let exe = match std::env::current_exe() {
        Ok(e) => e,
        Err(e) => return Probe::Skipped(e.to_string()),
    };
    let child = std::process::Command::new(exe)
        .env(PROBE_ENV, &parent)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn();
    let mut child = match child {
        Ok(c) => c,
        Err(e) => return Probe::Skipped(e.to_string()),
    };
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(serde_json::to_string(config).unwrap_or_default().as_bytes());
    }
    let out = match child.wait_with_output() {
        Ok(o) => o,
        Err(e) => return Probe::Skipped(e.to_string()),
    };
    match serde_json::from_slice::<ProbeReport>(&out.stdout) {
        Ok(r) => match &r.error {
            Some(e) => Probe::Skipped(e.clone()),
            None => Probe::Ran(r),
        },
        Err(_) => Probe::Skipped(format!(
            "the probe didn't answer: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )),
    }
}

/// Call first thing in `main` (before any thread starts): in the probe's
/// own process, runs the probe and exits.
pub fn probe_main() {
    let Some(parent) = std::env::var_os(PROBE_ENV) else {
        return;
    };
    // SAFETY: still single-threaded.
    unsafe { std::env::remove_var(PROBE_ENV) };
    let report = probe_inside(&parent).unwrap_or_else(|e| ProbeReport {
        error: Some(e),
        ..Default::default()
    });
    println!("{}", serde_json::to_string(&report).unwrap_or_default());
    std::process::exit(0);
}

#[cfg(not(target_os = "linux"))]
fn probe_inside(_parent: &std::ffi::OsStr) -> Result<ProbeReport, String> {
    Err("not supported on this system".into())
}

#[cfg(target_os = "linux")]
fn probe_inside(parent: &std::ffi::OsStr) -> Result<ProbeReport, String> {
    use std::io::Read as _;
    let mut input = String::new();
    std::io::stdin()
        .read_to_string(&mut input)
        .map_err(|e| e.to_string())?;
    let config: ProbeConfig = serde_json::from_str(&input).map_err(|e| e.to_string())?;
    // SAFETY: plain calls; this process is single-threaded.
    let (uid, gid) = unsafe { (libc::getuid(), libc::getgid()) };
    if unsafe { libc::unshare(libc::CLONE_NEWUSER | libc::CLONE_NEWNET) } != 0 {
        return Err(format!(
            "couldn't make a throwaway network namespace ({}); unprivileged user \
             namespaces may be off on this system",
            std::io::Error::last_os_error()
        ));
    }
    let _ = std::fs::write("/proc/self/setgroups", "deny");
    std::fs::write("/proc/self/uid_map", format!("0 {uid} 1"))
        .and_then(|_| std::fs::write("/proc/self/gid_map", format!("0 {gid} 1")))
        .map_err(|e| format!("setting up the namespace: {e}"))?;
    // Never on the real system: stop unless this is a new, empty namespace.
    let now = std::fs::read_link("/proc/self/ns/net").map_err(|e| e.to_string())?;
    if now.as_os_str() == parent {
        return Err("the namespace didn't change; stopped without touching anything".into());
    }
    let links = probe_cmd("ip", &["-o", "link", "show"], None)?;
    if links.lines().count() != 1 || !links.contains(": lo:") {
        return Err("the new namespace isn't empty; stopped without touching anything".into());
    }
    probe_steps(&config)
}

#[cfg(target_os = "linux")]
fn probe_cmd(program: &str, args: &[&str], input: Option<&str>) -> Result<String, String> {
    use std::io::Write;
    let mut child = crate::system::command(program)
        .args(args)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .map_err(|e| format!("{program}: {e}"))?;
    if let Some(stdin) = child.stdin.as_mut()
        && let Some(text) = input
    {
        stdin
            .write_all(text.as_bytes())
            .map_err(|e| e.to_string())?;
    }
    drop(child.stdin.take());
    let out = child.wait_with_output().map_err(|e| e.to_string())?;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    } else {
        Err(format!(
            "{program} {}: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        ))
    }
}

/// Inside the namespace: a fake uplink, cloak's routes and firewall rules
/// with a fake tunnel, then the test packets, with the tunnel up and gone.
#[cfg(target_os = "linux")]
fn probe_steps(pc: &ProbeConfig) -> Result<ProbeReport, String> {
    let config = pc.to_config();
    let ip = |args: &[&str]| probe_cmd("ip", args, None).map(drop);
    let lan = PROBE_LAN;
    ip(&["link", "set", "lo", "up"])?;
    ip(&["link", "add", "up0", "type", "dummy"])?;
    ip(&["addr", "add", &format!("{lan}.2/24"), "dev", "up0"])?;
    ip(&[
        "-6",
        "addr",
        "add",
        "2001:db8:1::2/64",
        "dev",
        "up0",
        "nodad",
    ])?;
    ip(&["link", "set", "up0", "up"])?;
    ip(&[
        "route",
        "add",
        "default",
        "via",
        &format!("{lan}.1"),
        "dev",
        "up0",
    ])?;
    ip(&[
        "-6",
        "route",
        "add",
        "default",
        "via",
        "2001:db8:1::1",
        "dev",
        "up0",
    ])?;

    // The tunnel, as cloak sets it up.
    let tun = config.network.interface.as_str();
    ip(&["link", "add", tun, "type", "dummy"])?;
    ip(&[
        "addr",
        "add",
        &format!("{}/24", config.network.local()),
        "dev",
        tun,
    ])?;
    ip(&["link", "set", tun, "up"])?;
    let ipv6_rules = !config.block_ipv6;
    for args in crate::system::route_commands(&config, ipv6_rules) {
        ip(&args.iter().map(String::as_str).collect::<Vec<_>>())?;
    }
    let script = crate::system::nft_script(&config);
    probe_cmd("nft", &["-f", "-"], Some(&script))?;

    let up = send_probes(pc)?;
    // The tunnel drops: its device goes, and its routes with it.
    ip(&["link", "del", tun])?;
    let dropped = send_probes(pc)?;
    Ok(ProbeReport {
        config: Some(pc.clone()),
        up,
        dropped,
        error: None,
    })
}

/// Sends each probe packet and reads whether it went out of the uplink.
#[cfg(target_os = "linux")]
fn send_probes(pc: &ProbeConfig) -> Result<Vec<ProbeResult>, String> {
    let observer = "table inet cloak_leakprobe\ndelete table inet cloak_leakprobe\n\
                    table inet cloak_leakprobe {\n  chain out {\n    type filter hook output \
                    priority 100; policy accept;\n    oifname \"up0\" counter\n  }\n}\n";
    let mut out = Vec::new();
    for p in PROBES {
        probe_cmd("nft", &["-f", "-"], Some(observer))?;
        let addr: SocketAddr = p.addr.parse().expect("a probe address");
        if p.udp {
            let bind = if addr.is_ipv4() {
                "0.0.0.0:0"
            } else {
                "[::]:0"
            };
            if let Ok(s) = std::net::UdpSocket::bind(bind) {
                let _ = s.send_to(b"cloak leak probe", addr);
            }
        } else {
            let _ = std::net::TcpStream::connect_timeout(&addr, Duration::from_millis(150));
        }
        let listing = probe_cmd("nft", &["list", "table", "inet", "cloak_leakprobe"], None)?;
        out.push(ProbeResult {
            name: p.name.to_string(),
            out: counted(&listing) > 0,
            allowed: pc.allows(p),
        });
    }
    Ok(out)
}

/// The packets an nft listing's counter saw.
pub fn counted(listing: &str) -> u64 {
    word_after(listing, "packets")
        .and_then(|n| n.parse().ok())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn up() -> SystemVpn {
        SystemVpn {
            kill_switch: true,
            block_ipv6: true,
            interface: "cloak0".into(),
            dns_server: Some(ip("10.89.0.1")),
            firewall: Ok(Vec::new()),
            pid: Some(4242),
            direct_dns: vec![ip("192.168.1.1")],
            ..Default::default()
        }
    }

    fn clean() -> Facts {
        let mut routes = HashMap::new();
        routes.insert(ip("10.89.0.1"), Some("cloak0".to_string()));
        routes.insert(IpAddr::V6(V6_TARGET), Some("cloak0".to_string()));
        Facts {
            ifaces: vec![
                Iface {
                    name: "lo".into(),
                    addrs: vec![ip("127.0.0.1"), ip("::1")],
                },
                Iface {
                    name: "wlan0".into(),
                    addrs: vec![ip("192.168.1.20"), ip("fe80::1")],
                },
                Iface {
                    name: "cloak0".into(),
                    addrs: vec![ip("10.89.0.2")],
                },
            ],
            vpn: Vpn::Up(Box::new(up())),
            resolvers: Some(vec![ip("10.89.0.1")]),
            routes,
            sockets: vec![Socket {
                tcp: false,
                remote: "192.168.1.1:53".parse().unwrap(),
                uid: Some(0),
                pid: Some(4242),
                program: Some("cloak".into()),
            }],
            exits: vec![Exit {
                id: "exit-tools",
                label: TOOLS.into(),
                seen: ExitSeen::Seen(ip("185.65.134.77")),
            }],
            probe: Probe::Ran(ProbeReport {
                config: Some(ProbeConfig::from_config(
                    &crate::config::Config::parse("").unwrap(),
                )),
                up: vec![ProbeResult {
                    name: "x".into(),
                    out: false,
                    allowed: false,
                }],
                dropped: vec![ProbeResult {
                    name: "x".into(),
                    out: false,
                    allowed: false,
                }],
                error: None,
            }),
            offline: false,
        }
    }

    fn verdict(findings: &[Finding], id: &str) -> Verdict {
        findings
            .iter()
            .find(|f| f.id == id)
            .unwrap_or_else(|| panic!("{id} in {findings:?}"))
            .verdict
    }

    #[test]
    fn a_clean_system_passes() {
        let f = judge(&clean());
        assert!(
            f.iter().all(|f| f.verdict == Verdict::Pass),
            "{}",
            to_text(&f, cloak_reqwest::style::Colors::None)
        );
    }

    #[test]
    fn each_planted_leak_is_reported() {
        fn vpn(f: &mut Facts) -> &mut SystemVpn {
            match &mut f.vpn {
                Vpn::Up(v) => v,
                _ => unreachable!(),
            }
        }
        // The exit is this computer's own address.
        let mut f = clean();
        f.ifaces[1].addrs.push(ip("203.0.113.5"));
        f.exits[0].seen = ExitSeen::Seen(ip("203.0.113.5"));
        assert_eq!(verdict(&judge(&f), "exit-tools"), Verdict::Fail);

        // A resolver around the VPN, without the kill switch.
        let mut f = clean();
        vpn(&mut f).kill_switch = false;
        f.resolvers = Some(vec![ip("10.89.0.1"), ip("192.168.1.1")]);
        f.routes.insert(ip("192.168.1.1"), Some("wlan0".into()));
        assert_eq!(verdict(&judge(&f), "dns"), Verdict::Fail);
        // With it: stopped, so a warning.
        vpn(&mut f).kill_switch = true;
        assert_eq!(verdict(&judge(&f), "dns"), Verdict::Warn);

        // A program asking a resolver directly.
        let mut f = clean();
        vpn(&mut f).kill_switch = false;
        f.sockets.push(Socket {
            tcp: true,
            remote: "1.1.1.1:853".parse().unwrap(),
            uid: Some(1000),
            pid: Some(77),
            program: Some("firefox".into()),
        });
        f.routes.insert(ip("1.1.1.1"), Some("wlan0".into()));
        let found = judge(&f);
        assert_eq!(verdict(&found, "dns-sockets"), Verdict::Fail);
        let text = &found.iter().find(|x| x.id == "dns-sockets").unwrap().text;
        assert!(
            text.contains("firefox → 1.1.1.1:853 (DNS over TLS)"),
            "{text}"
        );

        // A public IPv6 address and nothing stopping it.
        let mut f = clean();
        vpn(&mut f).block_ipv6 = false;
        vpn(&mut f).kill_switch = false;
        f.ifaces[1].addrs.push(ip("2a02:1210::5"));
        f.routes.insert(IpAddr::V6(V6_TARGET), Some("wlan0".into()));
        assert_eq!(verdict(&judge(&f), "ipv6"), Verdict::Fail);

        // STUN directly.
        let mut f = clean();
        vpn(&mut f).udp_direct = true;
        vpn(&mut f).direct_stun = true;
        assert_eq!(verdict(&judge(&f), "webrtc"), Verdict::Fail);

        // The kill switch lets something out with the tunnel gone.
        let mut f = clean();
        if let Probe::Ran(r) = &mut f.probe {
            r.dropped[0].out = true;
        }
        assert_eq!(verdict(&judge(&f), "kill-switch"), Verdict::Fail);
        // Unless you opted in to that.
        if let Probe::Ran(r) = &mut f.probe {
            r.dropped[0].allowed = true;
        }
        assert_eq!(verdict(&judge(&f), "kill-switch"), Verdict::Pass);

        // Firewall rules missing.
        let mut f = clean();
        vpn(&mut f).firewall = Ok(vec!["the IPv6 block".into()]);
        let found = judge(&f);
        assert_eq!(verdict(&found, "firewall"), Verdict::Fail);
        assert!(
            found
                .iter()
                .any(|x| x.fix.as_deref().is_some_and(|f| f.contains("cloak up")))
        );

        // Paused.
        let mut f = clean();
        vpn(&mut f).paused = true;
        assert_eq!(verdict(&judge(&f), "system-vpn"), Verdict::Fail);
    }

    #[test]
    fn without_the_system_vpn_its_checks_are_skipped_not_failed() {
        let mut f = clean();
        f.vpn = Vpn::Off;
        let found = judge(&f);
        assert_eq!(verdict(&found, "system-vpn"), Verdict::Warn);
        for id in ["dns", "dns-sockets", "webrtc", "firewall"] {
            assert_eq!(verdict(&found, id), Verdict::Skip, "{id}");
        }
        let text = to_text(&found, cloak_reqwest::style::Colors::None);
        assert!(text.contains("cloak help kill-switch"), "{text}");
        assert!(text.contains("cloak down"), "{text}");
        let json = to_json(&found);
        assert_eq!(json["ok"], true);
        assert!(json["recovery"].as_str().unwrap().contains("kill-switch"));
        assert_eq!(json["checks"][0]["check"], "system-vpn");
        assert_eq!(json["checks"][0]["result"], "warn");
    }

    #[test]
    fn cloaks_own_dns_and_local_resolvers_are_not_leaks() {
        let f = clean();
        // The daemon's own direct DNS socket is in `clean()`.
        assert!(dns_sockets(&f, Some(&up())).is_empty());
        let mut f = clean();
        f.sockets[0].pid = None;
        f.sockets[0].uid = Some(0);
        assert!(dns_sockets(&f, Some(&up())).is_empty());
        f.sockets[0].uid = Some(1000);
        assert_eq!(dns_sockets(&f, Some(&up())).len(), 1);
        let mut f = clean();
        f.resolvers = Some(vec![ip("127.0.0.53"), ip("10.89.0.1")]);
        assert_eq!(verdict(&judge(&f), "dns"), Verdict::Pass);
    }

    #[test]
    fn probe_opt_ins() {
        let mut c = ProbeConfig::from_config(&crate::config::Config::parse("").unwrap());
        assert!(PROBES.iter().all(|p| !c.allows(p)));
        c.udp_direct = true;
        let allowed: Vec<&str> = PROBES
            .iter()
            .filter(|p| c.allows(p))
            .map(|p| p.name)
            .collect();
        assert_eq!(allowed, ["QUIC (UDP 443)"]);
        c.direct_stun = true;
        assert_eq!(PROBES.iter().filter(|p| c.allows(p)).count(), 2);
        let back = c.to_config();
        assert_eq!(ProbeConfig::from_config(&back), c);
    }

    #[test]
    fn parses_proc_net_and_netstat() {
        let tcp = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n   \
                   0: 0100007F:0277 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 111 1\n   \
                   1: 1401A8C0:D431 01010101:0355 01 00000000:00000000 00:00000000 00000000  1000        0 4242 1\n";
        let s = parse_proc_net(tcp, true);
        assert_eq!(s.len(), 1);
        assert_eq!(s[0].0.remote, "1.1.1.1:853".parse().unwrap());
        assert_eq!((s[0].0.uid, s[0].1), (Some(1000), 4242));
        let udp = "header\n 5: 1401A8C0:A000 0101A8C0:0035 01 0:0 0:0 0 1000 0 99 2\n 6: 00000000:0044 00000000:0000 07 0:0 0:0 0 0 0 7 2\n";
        let s = parse_proc_net(udp, false);
        assert_eq!(s.len(), 1);
        assert_eq!(s[0].0.remote, "192.168.1.1:53".parse().unwrap());

        let mac = "Active Internet connections (including servers)\n\
                   Proto Recv-Q Send-Q  Local Address          Foreign Address        (state)\n\
                   tcp4       0      0  192.168.1.5.50000      1.1.1.1.853            ESTABLISHED\n\
                   udp4       0      0  192.168.1.5.61000      8.8.8.8.53                        \n\
                   udp4       0      0  *.5353                 *.*                               \n";
        let s = parse_netstat(mac);
        assert_eq!(s.len(), 2, "{s:?}");
        assert!(s[0].tcp && s[0].remote == "1.1.1.1:853".parse().unwrap());
        let win = "  TCP    192.168.1.5:50000      1.1.1.1:853       ESTABLISHED\n  TCP    0.0.0.0:135    0.0.0.0:0    LISTENING\n";
        let s = parse_netstat(win);
        assert_eq!(s.len(), 1);
    }

    #[test]
    fn addresses_and_words() {
        assert!(public(ip("185.65.134.77")));
        assert!(!public(ip("192.168.1.2")) && !public(ip("100.64.1.1")));
        assert!(public(ip("2a02:1210::5")));
        assert!(!public(ip("fd00::1")) && !public(ip("fe80::1")));
        assert_eq!(
            word_after("8.8.8.8 dev cloak0 table 49418 src 10.89.0.2", "dev").as_deref(),
            Some("cloak0")
        );
        assert_eq!(
            counted(
                "table inet x {\n chain out {\n oifname \"up0\" counter packets 3 bytes 180\n }\n}"
            ),
            3
        );
        assert_eq!(counted("oifname \"up0\" counter packets 0 bytes 0"), 0);
    }

    #[test]
    fn local_interfaces_include_loopback() {
        let ifaces = local_interfaces();
        assert!(
            ifaces
                .iter()
                .flat_map(|i| &i.addrs)
                .any(|a| a.is_loopback()),
            "{ifaces:?}"
        );
    }
}
