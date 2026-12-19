//! The kill switch (Linux): cloak-vpn's system layer over a stand-in
//! system that keeps the routes, rules, nftables table and mounts as data
//! and evaluates packets against them. Random runs of start, stop (on
//! purpose or by an error), crash, reboot (with the boot-time hold),
//! `down` and uninstall, under random configurations, with commands that
//! fail at random.
//!
//! The lifecycle around the system layer (what `up`, `down`, `service
//! hold` and `service uninstall` call, in which order) is mirrored from
//! cloak-vpn's lib.rs, which needs a real daemon and TUN device.
//!
//! Checked after every step:
//!
//! - `never_in_the_clear`: while the kill switch should be on (cloak is
//!   running, or has left its record), nothing leaves around the tunnel
//!   but cloak's own marked packets, the local network and UDP the
//!   configuration lets out directly; DNS never goes around cloak;
//! - `never_blocked_without_record`: whenever the table (or cloak's
//!   resolv.conf) is there, so is the record `down` lifts it with;
//! - `nothing_left_after_down`: after `down` or uninstall, nothing of
//!   cloak's is left (unless a command failed, and then the record stays);
//! - `notice_agrees`: `notice::detect` says the kill switch holds exactly
//!   when the system really blocks the internet;
//! - `wipe_never_strands_network`: `cloak wipe` (or the duress passphrase)
//!   destroys the VPN's credentials, so cloak can't connect any more:
//!   whenever the kill switch then blocks the network, its record and the
//!   configuration `down` reads are still there, untouched by the wipe,
//!   and a final `down` always lifts it.

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use cloak_vpn::config::Config;
use cloak_vpn::notice::{self, Notice};
use cloak_vpn::system;
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};

/// The system, as data.
#[derive(Default, Debug)]
pub(crate) struct Sys {
    /// cloak's nftables table, as loaded (the script after the delete).
    pub(crate) table: Option<String>,
    /// `ip rule` entries: (family, priority).
    pub(crate) rules: Vec<(String, u32)>,
    /// Families with a default route in cloak's table (gone with the
    /// device).
    pub(crate) routes: BTreeSet<String>,
    /// Bind mounts, in order.
    pub(crate) mounts: Vec<String>,
    /// /proc files written.
    pub(crate) proc: BTreeMap<String, String>,
    /// The TUN device exists (cloak runs).
    pub(crate) device: bool,
    /// Commands run this step, and which one fails (its number), if any.
    pub(crate) count: usize,
    pub(crate) fail_at: Option<usize>,
    pub(crate) failed: bool,
    pub(crate) resolved: bool,
}

#[derive(Clone)]
struct Fake(Arc<Mutex<Sys>>);

impl system::sim::System for Fake {
    fn run(&self, program: &str, args: &[&str], input: Option<&str>) -> io::Result<String> {
        let mut s = self.0.lock().unwrap();
        s.count += 1;
        if s.fail_at == Some(s.count) {
            s.failed = true;
            return Err(io::Error::other(format!(
                "{program} {}: simulated failure",
                args.join(" ")
            )));
        }
        let err = |m: &str| {
            Err(io::Error::other(format!(
                "{program} {}: {m}",
                args.join(" ")
            )))
        };
        match (program, args) {
            ("nft", ["-f", "-"]) => {
                let text = input.unwrap_or("");
                let marker = "delete table inet cloak_vpn\n";
                let script = text.split_once(marker).map(|(_, b)| b).unwrap_or(text);
                s.table = Some(script.to_string());
                Ok(String::new())
            }
            ("nft", ["list", "table", "inet", "cloak_vpn"]) => match &s.table {
                Some(t) => Ok(t.clone()),
                None => err("No such file or directory"),
            },
            ("nft", ["delete", "table", "inet", "cloak_vpn"]) => match s.table.take() {
                Some(_) => Ok(String::new()),
                None => err("No such file or directory"),
            },
            ("ip", ["addr", ..]) | ("ip", ["link", ..]) => Ok(String::new()),
            ("ip", [fam, "route", "replace", "default", "dev", _, "table", _]) => {
                if !s.device {
                    return err("Cannot find device");
                }
                s.routes.insert(fam.to_string());
                Ok(String::new())
            }
            ("ip", [fam, "route", "flush", "table", _]) => {
                s.routes.remove(*fam);
                Ok(String::new())
            }
            ("ip", ["-4", "route", "show", "table", "main"]) => Ok(
                "default via 192.168.1.1 dev eth0 proto dhcp\n192.168.1.0/24 dev eth0 proto kernel\n"
                    .into(),
            ),
            ("ip", [fam, "rule", "add", .., "priority", p]) => {
                s.rules.push((fam.to_string(), p.parse().unwrap()));
                Ok(String::new())
            }
            ("ip", [fam, "rule", "del", "priority", p]) => {
                let p: u32 = p.parse().unwrap();
                match s.rules.iter().position(|r| r.0 == *fam && r.1 == p) {
                    Some(i) => {
                        s.rules.remove(i);
                        Ok(String::new())
                    }
                    None => err("No such file or directory"),
                }
            }
            ("resolvectl", ["status"]) if s.resolved => Ok(String::new()),
            ("resolvectl", ["status"]) => err("not running"),
            ("resolvectl", _) => Ok(String::new()),
            ("mount", ["--bind", _, target]) => {
                s.mounts.push(target.to_string());
                Ok(String::new())
            }
            ("umount", [target]) => match s.mounts.iter().rposition(|m| m == target) {
                Some(i) => {
                    s.mounts.remove(i);
                    Ok(String::new())
                }
                None => err("not mounted"),
            },
            _ => panic!("the stand-in system doesn't know `{program} {}`", args.join(" ")),
        }
    }

    fn read(&self, path: &str) -> Option<String> {
        let s = self.0.lock().unwrap();
        match path {
            "/proc/self/mountinfo" => Some(
                s.mounts
                    .iter()
                    .map(|m| format!("1 2 0:1 / {m} rw\n"))
                    .collect(),
            ),
            _ => s.proc.get(path).cloned().or_else(|| {
                (path == "/proc/sys/net/ipv4/conf/all/src_valid_mark").then(|| "0".into())
            }),
        }
    }

    fn write(&self, path: &str, text: &str) -> io::Result<()> {
        self.0.lock().unwrap().proc.insert(path.into(), text.into());
        Ok(())
    }

    fn exists(&self, path: &str) -> bool {
        match path {
            "/proc/sys/net/ipv6" => true,
            "/run/systemd/resolve/io.systemd.Resolve" => self.0.lock().unwrap().resolved,
            _ => false,
        }
    }
}

/// A packet leaving this machine.
#[derive(Clone, Debug)]
pub(crate) struct Packet {
    pub(crate) daddr: IpAddr,
    pub(crate) udp: bool,
    pub(crate) sport: u16,
    pub(crate) dport: u16,
    pub(crate) mark: u32,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Fate {
    /// Out through this device.
    Out(&'static str),
    Rejected,
}

/// `text` split into words, a `{ ... }` set being one.
fn words(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut depth = 0;
    for c in text.chars() {
        match c {
            '{' => {
                depth += 1;
                cur.push(c);
            }
            '}' => {
                depth -= 1;
                cur.push(c);
            }
            ' ' if depth == 0 => {
                if !cur.is_empty() {
                    out.push(std::mem::take(&mut cur));
                }
            }
            _ => cur.push(c),
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

fn in_value(value: &str, matches: &dyn Fn(&str) -> bool) -> bool {
    match value.strip_prefix('{').and_then(|v| v.strip_suffix('}')) {
        Some(set) => set.split(',').map(str::trim).any(matches),
        None => matches(value),
    }
}

fn port_in(value: &str, port: u16) -> bool {
    in_value(value, &|p| match p.split_once('-') {
        Some((a, b)) => (a.parse().unwrap()..=b.parse().unwrap()).contains(&port),
        None => p.parse::<u16>().unwrap() == port,
    })
}

fn addr_in(value: &str, ip: IpAddr) -> bool {
    in_value(value, &|p| {
        let (net, len) = match p.split_once('/') {
            Some((n, l)) => (n, l.parse::<u32>().unwrap()),
            None => (p, if p.contains(':') { 128 } else { 32 }),
        };
        match (net.parse::<IpAddr>().unwrap(), ip) {
            (IpAddr::V4(n), IpAddr::V4(i)) => {
                let m = if len == 0 { 0 } else { u32::MAX << (32 - len) };
                u32::from(n) & m == u32::from(i) & m
            }
            (IpAddr::V6(n), IpAddr::V6(i)) => {
                let m = if len == 0 {
                    0
                } else {
                    u128::MAX << (128 - len)
                };
                u128::from(n) & m == u128::from(i) & m
            }
            _ => false,
        }
    })
}

/// What a rule does with `p` going out of `oif`: `None` if it doesn't
/// match, else its verdict (`accept`, `reject`, `return`, `mark`).
fn rule(text: &str, p: &mut Packet, oif: &str) -> Option<&'static str> {
    let w = words(text);
    let mut i = 0;
    let neg = |w: &[String], i: &mut usize| {
        if w.get(*i).map(String::as_str) == Some("!=") {
            *i += 1;
            true
        } else {
            false
        }
    };
    while i < w.len() {
        let ok = match w[i].as_str() {
            "accept" => return Some("accept"),
            "reject" => return Some("reject"),
            "return" => return Some("return"),
            "oif" | "oifname" => {
                i += 2;
                w[i - 1].trim_matches('"') == oif
            }
            "iifname" => return None, // forward chain only
            "meta" => match w[i + 1].as_str() {
                "mark" if w[i + 2] == "set" => {
                    p.mark = u32::from_str_radix(w[i + 3].trim_start_matches("0x"), 16).unwrap();
                    return Some("mark");
                }
                "mark" => {
                    i += 3;
                    u32::from_str_radix(w[i - 1].trim_start_matches("0x"), 16).unwrap() == p.mark
                }
                "nfproto" => {
                    i += 3;
                    (w[i - 1] == "ipv6") == p.daddr.is_ipv6()
                }
                "l4proto" => {
                    i += 3;
                    (w[i - 1] == "udp") == p.udp
                }
                other => panic!("unknown meta {other} in `{text}`"),
            },
            proto @ ("udp" | "tcp") => {
                let port = if w[i + 1] == "dport" {
                    p.dport
                } else {
                    p.sport
                };
                i += 2;
                let n = neg(&w, &mut i);
                i += 1;
                (proto == "udp") == p.udp && (port_in(&w[i - 1], port) != n)
            }
            fam @ ("ip" | "ip6") => {
                assert_eq!(w[i + 1], "daddr", "{text}");
                i += 2;
                let n = neg(&w, &mut i);
                i += 1;
                (fam == "ip6") == p.daddr.is_ipv6() && (addr_in(&w[i - 1], p.daddr) != n)
            }
            other => panic!("the evaluator doesn't know `{other}` in `{text}`"),
        };
        if !ok {
            return None;
        }
    }
    None
}

/// The rules of `chain` in the table.
fn chain<'a>(table: &'a str, name: &str) -> Vec<&'a str> {
    let Some(start) = table.find(&format!("chain {name} {{")) else {
        return Vec::new();
    };
    table[start..]
        .lines()
        .skip(2)
        .take_while(|l| l.trim() != "}")
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect()
}

/// Where `p` goes, as the system is now.
pub(crate) fn fate(s: &Sys, cfg_mark: u32, mut p: Packet) -> Fate {
    if let Some(t) = &s.table {
        for r in chain(t, "route") {
            if rule(r, &mut p, "") == Some("return") {
                break;
            }
        }
    }
    let fam = if p.daddr.is_ipv6() { "-6" } else { "-4" };
    let local = addr_in("{ 192.168.1.0/24, fe80::/10 }", p.daddr);
    let into_cloak = p.mark != cfg_mark
        && !local
        && s.rules.iter().any(|r| r.0 == fam)
        && s.routes.contains(fam);
    let oif = if into_cloak { "cloak0" } else { "eth0" };
    if let Some(t) = &s.table {
        for r in chain(t, "output") {
            match rule(r, &mut p.clone(), oif) {
                Some("accept") => return Fate::Out(oif),
                Some("reject") => return Fate::Rejected,
                _ => {}
            }
        }
    }
    Fate::Out(oif)
}

#[derive(Clone, Copy, Debug)]
enum Op {
    Start,
    StopOnPurpose,
    StopByError,
    Crash,
    Reboot,
    Down,
    Uninstall,
    Wipe,
}

struct World {
    sys: Arc<Mutex<Sys>>,
    config: Config,
    dir: PathBuf,
    running: Option<system::State>,
    /// The user's settings folder: the VPN's credentials (in the vault)
    /// and its configuration (plain).
    settings: PathBuf,
}

impl World {
    fn leftover(&self) -> Option<system::State> {
        system::leftover(&self.dir)
    }

    fn step(&mut self, op: Op) {
        let dir = self.dir.clone();
        match op {
            Op::Start => {
                if self.running.is_some() {
                    return;
                }
                let held = self.config.kill_switch && self.leftover().is_some();
                if let Some(state) = self.leftover() {
                    if held {
                        let _ = system::down_keeping_kill_switch(&state, &dir);
                        if system::hold_kill_switch(&self.config).is_err() {
                            return;
                        }
                    } else {
                        let _ = system::down(&state, &dir);
                    }
                }
                // Without its credentials (wiped), the VPN can't start: as
                // `cloak_vpn::run` does on any error before the network is
                // set up, a kill switch held stays held (above), and none is
                // put up otherwise.
                if cloak_reqwest::vault::read(&self.settings.join("ivpn.env")).is_err() {
                    return;
                }
                self.sys.lock().unwrap().device = true;
                match system::up_without_device(&self.config, held) {
                    Ok(state) => self.running = Some(state),
                    Err(_) => self.lose_device(),
                }
            }
            Op::StopOnPurpose | Op::StopByError => {
                let Some(state) = self.running.take() else {
                    return;
                };
                let keep = self.config.kill_switch && matches!(op, Op::StopByError);
                if keep {
                    let _ = system::down_keeping_kill_switch(&state, &dir);
                    let _ = system::hold_kill_switch(&self.config);
                } else {
                    let _ = system::down(&state, &dir);
                }
                self.lose_device();
            }
            Op::Crash => {
                self.running = None;
                self.lose_device();
            }
            Op::Reboot => {
                self.running = None;
                {
                    let mut s = self.sys.lock().unwrap();
                    let resolved = s.resolved;
                    *s = Sys {
                        resolved,
                        ..Sys::default()
                    };
                }
                // /run is emptied.
                let _ = std::fs::remove_dir_all(&dir);
                // `service hold`.
                if self.config.kill_switch && self.leftover().is_none() {
                    let _ = system::hold_kill_switch(&self.config);
                }
            }
            Op::Down => match self.running.take() {
                Some(state) => {
                    let _ = system::down(&state, &dir);
                    self.lose_device();
                }
                None => {
                    if let Some(state) = self.leftover() {
                        let _ = system::down(&state, &dir);
                    }
                }
            },
            Op::Uninstall => {
                if self.running.is_none()
                    && let Some(state) = self.leftover()
                {
                    let _ = system::down(&state, &dir);
                }
            }
            // The VPN keeps running (its key is in memory) until it stops.
            Op::Wipe => {
                cloak_reqwest::vault::lock::wipe(&self.settings);
            }
        }
    }

    /// The device goes, and the kernel drops its routes.
    fn lose_device(&mut self) {
        let mut s = self.sys.lock().unwrap();
        s.device = false;
        s.routes.clear();
    }
}

fn fail<T>(name: &str, seed: u64, step: usize, what: impl std::fmt::Display) -> Result<T, String> {
    Err(format!("{name}: seed {seed}, step {step}: {what}"))
}

pub fn run(seed: u64) -> Result<String, String> {
    let mut rng = StdRng::seed_from_u64(seed ^ 0x6b11_5717);
    let dir = std::env::temp_dir().join(format!("cloak-sim-ks-{}-{seed}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let ks = rng.random_bool(0.75);
    let block_ipv6 = rng.random_bool(0.5);
    let direct_udp = rng.random_bool(0.3);
    let direct_stun = direct_udp && rng.random_bool(0.3);
    let dns = ["auto", "resolved", "resolv.conf", "none"][rng.random_range(0..4)];
    let text = format!(
        "kill_switch = {ks}\nblock_ipv6 = {block_ipv6}\nudp = \"{}\"\ndirect_stun = {direct_stun}\n\
         [dns]\nmode = \"{dns}\"\n[network]\nruntime_dir = \"{}\"\n",
        if direct_udp { "direct" } else { "block" },
        dir.display()
    );
    let config = Config::parse(&text)?;
    let mark = config.network.mark;
    let sys = Arc::new(Mutex::new(Sys {
        resolved: rng.random_bool(0.5),
        ..Sys::default()
    }));
    system::sim::install(Some(Arc::new(Fake(sys.clone()))));
    let settings = dir.with_extension("settings");
    let _ = std::fs::remove_dir_all(&settings);
    std::fs::create_dir_all(&settings).unwrap();
    std::fs::write(settings.join("vpn.toml"), &text).unwrap();
    cloak_reqwest::vault::write(&settings.join("ivpn.env"), b"IVPN_ACCOUNT=i-sim").unwrap();
    let mut world = World {
        sys: sys.clone(),
        config,
        dir: dir.clone(),
        running: None,
        settings: settings.clone(),
    };
    let mut wiped = false;
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let mut trace = vec![text.clone()];
    let result = (|| {
        for step in 0..rng.random_range(4..20) {
            let op = [
                Op::Start,
                Op::Start,
                Op::StopOnPurpose,
                Op::StopByError,
                Op::Crash,
                Op::Reboot,
                Op::Down,
                Op::Uninstall,
                Op::Wipe,
            ][rng.random_range(0..9)];
            wiped |= matches!(op, Op::Wipe);
            {
                let mut s = sys.lock().unwrap();
                s.count = 0;
                s.failed = false;
                s.fail_at = rng.random_bool(0.25).then(|| rng.random_range(1..12));
            }
            world.step(op);
            let s = sys.lock().unwrap();
            let record = system::state_path(&dir).exists();
            trace.push(format!(
                "{op:?}: table {} rules {} routes {} mounts {} record {record} failed {}",
                s.table.is_some(),
                s.rules.len(),
                s.routes.len(),
                s.mounts.len(),
                s.failed
            ));

            // What gets out, by the stand-in's own evaluation.
            let public = Packet {
                daddr: "93.184.216.34".parse().unwrap(),
                udp: false,
                sport: 40000,
                dport: 443,
                mark: 0,
            };
            let packets = [
                public.clone(),
                Packet {
                    udp: true,
                    dport: 443,
                    ..public.clone()
                },
                Packet {
                    udp: true,
                    dport: 3478,
                    ..public.clone()
                },
                Packet {
                    daddr: "2606:2800::1".parse().unwrap(),
                    ..public.clone()
                },
                Packet {
                    daddr: "10.20.30.40".parse().unwrap(),
                    ..public.clone()
                },
                Packet {
                    daddr: "192.168.1.1".parse().unwrap(),
                    udp: true,
                    dport: 53,
                    ..public.clone()
                },
                Packet {
                    daddr: "9.9.9.9".parse().unwrap(),
                    udp: true,
                    dport: 53,
                    ..public.clone()
                },
            ];
            // On while cloak runs, or while its record says the table holds
            // (a record kept after `down` failed to lift DNS only does not).
            let on = world.running.is_some()
                || system::leftover(&dir).is_some_and(|s| s.nft && s.holds_kill_switch());
            if on {
                for p in &packets {
                    let lan = addr_in(
                        "{ 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16, fe80::/10, fc00::/7 }",
                        p.daddr,
                    );
                    let stun = port_in("{ 3478, 5349, 19302-19309 }", p.dport);
                    let opted_in = p.udp
                        && p.dport != 53
                        && direct_udp
                        && (direct_stun || !stun)
                        && !p.daddr.is_ipv6();
                    let guarded = if p.daddr.is_ipv6() {
                        ks || block_ipv6
                    } else {
                        ks
                    };
                    let dns = p.dport == 53;
                    if guarded
                        && (!lan || dns)
                        && !opted_in
                        && fate(&s, mark, p.clone()) == Fate::Out("eth0")
                    {
                        return fail(
                            "never_in_the_clear",
                            seed,
                            step,
                            format!("{p:?} went out directly after {op:?}\n{}", trace.join("\n")),
                        );
                    }
                }
            }
            if (s.table.is_some() || !s.mounts.is_empty()) && !record {
                return fail(
                    "never_blocked_without_record",
                    seed,
                    step,
                    format!(
                        "the table is there with no record after {op:?}\n{}",
                        trace.join("\n")
                    ),
                );
            }
            if matches!(op, Op::Down | Op::Uninstall) && world.running.is_none() {
                // (A leftover `ip rule` into cloak's empty table blocks
                // nothing: its lookups fall through to the main table.)
                let clean = s.table.is_none() && s.mounts.is_empty() && !record;
                if !s.failed && !clean {
                    return fail(
                        "nothing_left_after_down",
                        seed,
                        step,
                        format!("{s:?}, record {record}\n{}", trace.join("\n")),
                    );
                }
            }
            if wiped {
                let blocked = fate(&s, mark, public.clone()) != Fate::Out("eth0");
                let config_left = std::fs::read_to_string(settings.join("vpn.toml"))
                    .is_ok_and(|t| Config::parse(&t).is_ok());
                if !config_left || (blocked && world.running.is_none() && !record) {
                    return fail(
                        "wipe_never_strands_network",
                        seed,
                        step,
                        format!(
                            "blocked {blocked}, record {record}, configuration left {config_left}\n{}",
                            trace.join("\n")
                        ),
                    );
                }
            }
            if world.running.is_none() {
                let blocked = fate(&s, mark, public.clone()) != Fate::Out("eth0");
                drop(s);
                let said = rt.block_on(notice::detect(&dir));
                if (said == Some(Notice::Held)) != blocked {
                    return fail(
                        "notice_agrees",
                        seed,
                        step,
                        format!("notice {said:?}, blocked {blocked}\n{}", trace.join("\n")),
                    );
                }
            }
        }
        // After a wipe, the way out still works: `down` (which needs nothing
        // that was wiped) lifts everything, unless a command fails.
        if wiped {
            {
                let mut s = sys.lock().unwrap();
                s.count = 0;
                s.failed = false;
                s.fail_at = None;
            }
            world.step(Op::Down);
            let s = sys.lock().unwrap();
            let clean =
                s.table.is_none() && s.mounts.is_empty() && !system::state_path(&dir).exists();
            if !clean {
                return fail(
                    "wipe_never_strands_network",
                    seed,
                    99,
                    format!("`down` after a wipe left {s:?}\n{}", trace.join("\n")),
                );
            }
        }
        Ok(())
    })();
    system::sim::install(None);
    cloak_reqwest::vault::lock::forget(&settings);
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&settings);
    result.map(|()| trace.join("\n"))
}
