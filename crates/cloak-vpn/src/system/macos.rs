//! macOS: the utun interface's address and routes (the two halves of the
//! address space, so the real default route stays untouched), DNS through
//! `networksetup` for every network service, and the kill switch as a pf
//! anchor under `com.apple/`, which the stock pf.conf already loads.
//!
//! cloak's own sockets are pinned to the physical interface, so its routes
//! don't catch them. pf can't tell those packets apart, so the kill switch
//! passes exactly what cloak itself talks to (address, port and protocol):
//! VPN servers, direct DNS servers and direct connections, in two anchors
//! of their own (DNS servers, before the rule that blocks DNS elsewhere;
//! the rest after it), reloaded as they change and pruned on reconnect.

use std::collections::BTreeSet;
use std::io;
use std::net::IpAddr;
use std::path::Path;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use serde::{Deserialize, Serialize};

pub use super::pf::pf_rules;
use super::pf::{ALLOW_ANCHOR, DNS_ANCHOR, allow_rules};
use super::{Allowed, FAKE_RANGE, output, run, run_stdin};
use crate::config::{Config, DnsMode, Routes, Udp};

use super::PF_ANCHOR as ANCHOR;

/// What `up` changed, for `down`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct State {
    pub interface: String,
    /// The pf anchor is loaded.
    pub pf: bool,
    /// pf's enable token, released at `down`.
    pub pf_token: Option<String>,
    /// Each network service's DNS servers before (empty: none set).
    pub dns: Vec<(String, Vec<String>)>,
    /// The default route cloak added for the real interface, removed at
    /// `down`.
    #[serde(default)]
    pub scoped_default: Option<String>,
}

/// Whether the kill switch's address table is in use: `allow` adds to it.
static PF_ACTIVE: Mutex<bool> = Mutex::new(false);

pub fn check(config: &Config) -> Result<(), String> {
    if config.udp == Udp::Direct {
        return Err("udp = \"direct\" is only supported on Linux".into());
    }
    if matches!(config.dns.mode, DnsMode::Resolved | DnsMode::ResolvConf) {
        return Err("dns.mode: use \"auto\" or \"none\" on macOS".into());
    }
    Ok(())
}

/// The primary network interface, as the system configuration sees it.
fn primary_interface() -> Option<String> {
    primary().map(|(name, _)| name)
}

/// The primary network interface and its router, if it has one.
fn primary() -> Option<(String, Option<String>)> {
    let out = run_stdin("scutil", &[], "show State:/Network/Global/IPv4\n").ok()?;
    let field = |key: &str| {
        out.lines()
            .find_map(|l| l.trim().strip_prefix(key))
            .map(|s| s.trim().to_string())
    };
    Some((field("PrimaryInterface :")?, field("Router :")))
}

/// A default route that only sockets pinned to `name` use. Without it,
/// once cloak's routes cover everything, macOS finds no route for cloak's
/// own sockets (pinned to the real interface) and they fail with "Network
/// is unreachable". Whether cloak added it (it may already be there).
fn add_scoped_default(name: &str, router: Option<&str>) -> bool {
    let mut args = vec!["-q", "-n", "add", "-inet", "-ifscope", name, "default"];
    match router {
        Some(r) => args.push(r),
        None => args.extend(["-interface", name]),
    }
    run("route", &args).is_ok()
}

fn delete_scoped_default(name: &str) {
    let _ = run(
        "route",
        &["-q", "-n", "delete", "-inet", "-ifscope", name, "default"],
    );
}

fn index_of(name: &str) -> u32 {
    let Ok(c) = std::ffi::CString::new(name) else {
        return 0;
    };
    // SAFETY: a valid C string.
    unsafe { libc::if_nametoindex(c.as_ptr()) }
}

/// cloak's own sockets are pinned to the primary interface.
pub fn bypass(_config: &Config) -> io::Result<cloak_reqwest::Bypass> {
    let name = primary_interface()
        .ok_or_else(|| io::Error::other("no network connection (no primary interface)"))?;
    let index = index_of(&name);
    if index == 0 {
        return Err(io::Error::other(format!("no interface named {name}")));
    }
    Ok(cloak_reqwest::Bypass::Interface(Arc::new(AtomicU32::new(
        index,
    ))))
}

/// Follows the network: when the primary interface changes (Wi-Fi to
/// Ethernet, say), cloak's sockets move with it.
pub async fn watch(bypass: cloak_reqwest::Bypass, tun: String) {
    let cloak_reqwest::Bypass::Interface(index) = bypass else {
        return;
    };
    loop {
        tokio::time::sleep(Duration::from_secs(3)).await;
        let Ok(Some(name)) = tokio::task::spawn_blocking(primary_interface).await else {
            continue;
        };
        if name == tun {
            continue;
        }
        let new = index_of(&name);
        if new != 0 && index.swap(new, Ordering::Relaxed) != new {
            tracing::info!("network changed: now using {name}");
            if let Ok(Some((name, router))) = tokio::task::spawn_blocking(primary).await {
                add_scoped_default(&name, router.as_deref());
            }
        }
    }
}

/// The system's DNS servers, from the resolv.conf macOS keeps up to date.
pub fn system_dns_servers(_config: &Config) -> Vec<String> {
    std::fs::read_to_string("/etc/resolv.conf")
        .map(|t| super::nameservers(&t))
        .unwrap_or_default()
}

/// Network services (Wi-Fi, Ethernet, …) that are turned on.
fn services() -> io::Result<Vec<String>> {
    let out = output("networksetup", &["-listallnetworkservices"])?;
    Ok(out
        .lines()
        .skip(1) // "An asterisk (*) denotes that a network service is disabled."
        .filter(|l| !l.is_empty() && !l.starts_with('*'))
        .map(str::to_string)
        .collect())
}

fn dns_servers_of(service: &str) -> Vec<String> {
    output("networksetup", &["-getdnsservers", service])
        .map(|out| {
            out.lines()
                .map(str::trim)
                .filter(|l| l.parse::<IpAddr>().is_ok())
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

fn set_dns(service: &str, servers: &[String]) -> io::Result<()> {
    let mut args = vec!["-setdnsservers", service];
    if servers.is_empty() {
        args.push("Empty");
    } else {
        args.extend(servers.iter().map(String::as_str));
    }
    run("networksetup", &args)
}

fn flush_dns() {
    let _ = run("dscacheutil", &["-flushcache"]);
    let _ = run("killall", &["-HUP", "mDNSResponder"]);
}

/// Routes the system's traffic into the utun interface. On failure,
/// whatever was done is undone, but with `hold` the kill switch stays.
pub fn up(config: &Config, tun: &cloak_netstack::Tun, hold: bool) -> io::Result<State> {
    let net = &config.network;
    let iface = tun.name().to_string();
    let gateway = net.gateway().to_string();
    // A held kill switch's reference to pf is taken over.
    let held_token = super::leftover(&net.runtime_dir)
        .filter(|s| s.pf)
        .and_then(|s| s.pf_token);
    let mut state = State {
        interface: iface.clone(),
        pf: config.kill_switch || config.block_ipv6,
        pf_token: held_token,
        dns: Vec::new(),
        scoped_default: None,
    };
    if config.dns.mode != DnsMode::None {
        state.dns = services()?
            .into_iter()
            .map(|s| {
                let servers = dns_servers_of(&s);
                (s, servers)
            })
            .collect();
    }
    super::save(&net.runtime_dir, &state)?;
    let result = (|| -> io::Result<()> {
        run(
            "ifconfig",
            &[
                &iface,
                "inet",
                &net.local().to_string(),
                &gateway,
                "netmask",
                "255.255.255.255",
                "mtu",
                &net.mtu.to_string(),
                "up",
            ],
        )?;
        if net.routes == Routes::All
            && let Some((name, router)) = primary()
            && name != iface
            && add_scoped_default(&name, router.as_deref())
        {
            state.scoped_default = Some(name);
            super::save(&net.runtime_dir, &state)?;
        }
        let subnet = format!("{}/24", net.subnet);
        let dests: &[&str] = match net.routes {
            Routes::All => &[&subnet, "0.0.0.0/1", "128.0.0.0/1"],
            Routes::Cloak => &[&subnet, FAKE_RANGE],
        };
        for &dest in dests {
            run(
                "route",
                &["-q", "-n", "add", "-net", dest, "-interface", &iface],
            )?;
        }
        if state.pf {
            flush_allowed();
            // Loading replaces the anchor's rules at once: a held kill
            // switch's stay until these are in.
            run_stdin(
                "pfctl",
                &["-a", ANCHOR, "-f", "-"],
                &pf_rules(config, &iface),
            )?;
            if state.pf_token.is_none() {
                state.pf_token = enable_pf()?;
            }
            super::save(&net.runtime_dir, &state)?;
            *ALLOWED.lock().unwrap() = None;
            *PF_ACTIVE.lock().unwrap() = config.kill_switch;
        }
        for (service, _) in &state.dns {
            set_dns(service, std::slice::from_ref(&gateway))?;
        }
        flush_dns();
        // Routes the network pushed around cloak (TunnelVision).
        for warning in crate::doctor::macos_route_leaks(
            &output("netstat", &["-rn", "-f", "inet"]).unwrap_or_default(),
        ) {
            tracing::warn!("{warning}");
        }
        Ok(())
    })();
    if let Err(e) = result {
        undo(&state, &net.runtime_dir, hold && state.pf);
        return Err(e);
    }
    Ok(state)
}

/// Turns pf on; -E counts references, so other pf users aren't disturbed.
/// Returns the reference's token, released at `down`.
fn enable_pf() -> io::Result<Option<String>> {
    let out = run_stdin("pfctl", &["-E"], "")?;
    Ok(out
        .lines()
        .find_map(|l| l.trim().strip_prefix("Token :"))
        .map(|t| t.trim().to_string()))
}

/// What the kill switch already lets through.
static ALLOWED: Mutex<Option<BTreeSet<Allowed>>> = Mutex::new(None);

/// Empties the anchors of what cloak itself reaches (a previous run's may
/// be left after a crash).
fn flush_allowed() {
    for anchor in [DNS_ANCHOR, ALLOW_ANCHOR] {
        let _ = run("pfctl", &["-a", &format!("{ANCHOR}/{anchor}"), "-F", "all"]);
    }
}

/// Loads the anchors that changed from `old` to `new`.
fn load_allowed(old: &BTreeSet<Allowed>, new: &BTreeSet<Allowed>) -> io::Result<()> {
    for (anchor, dns) in [(DNS_ANCHOR, true), (ALLOW_ANCHOR, false)] {
        let rules = allow_rules(new, dns);
        if rules != allow_rules(old, dns) {
            run_stdin(
                "pfctl",
                &["-a", &format!("{ANCHOR}/{anchor}"), "-f", "-"],
                &rules,
            )?;
        }
    }
    Ok(())
}

/// Lets the kill switch pass these (VPN servers, direct DNS servers and
/// direct connections). Returns once pf has them, so the connection that
/// follows isn't blocked.
pub fn allow(entries: &[Allowed]) {
    update_allowed(entries, false);
}

/// Lets the kill switch pass these and nothing else of cloak's own: on
/// (re)connecting, so servers no longer used drop out. Connections already
/// open stay (pf keeps their state).
pub fn allow_exactly(entries: &[Allowed]) {
    update_allowed(entries, true);
}

fn update_allowed(entries: &[Allowed], replace: bool) {
    if !*PF_ACTIVE.lock().unwrap() {
        return;
    }
    // Held until pfctl is done: a second connection to the same place
    // waits for the first one's pfctl instead of racing ahead of it.
    let mut allowed = ALLOWED.lock().unwrap();
    let old = allowed.clone().unwrap_or_default();
    let mut new = if replace {
        BTreeSet::new()
    } else {
        old.clone()
    };
    new.extend(entries.iter().filter(|e| e.addr.is_ipv4()));
    if new == old {
        return;
    }
    match load_allowed(&old, &new) {
        Ok(()) => *allowed = Some(new),
        Err(e) => tracing::warn!("kill switch: couldn't allow cloak's servers: {e}"),
    }
}

/// Puts the kill switch up on its own (cloak's interface is gone: only the
/// local network gets out, and what cloak itself is about to reach, added
/// to the allow anchors as it goes), recorded so `down` lifts it: at boot,
/// while cloak starts after a run that had it on, and when it can't.
pub fn hold_kill_switch(config: &Config) -> io::Result<()> {
    let runtime_dir = &config.network.runtime_dir;
    let mut state = State {
        interface: "lo0".into(),
        pf: true,
        // A kill switch already held keeps its reference to pf.
        pf_token: super::leftover(runtime_dir)
            .filter(|s| s.pf)
            .and_then(|s| s.pf_token),
        dns: Vec::new(),
        scoped_default: None,
    };
    super::save(runtime_dir, &state)?;
    // Early at boot, pf.conf (which loads the com.apple anchors) may not
    // be loaded yet: without it cloak's anchor wouldn't be consulted.
    if !output("pfctl", &["-s", "Anchors"])
        .unwrap_or_default()
        .contains("com.apple")
    {
        let _ = run("pfctl", &["-f", "/etc/pf.conf"]);
    }
    run_stdin(
        "pfctl",
        &["-a", ANCHOR, "-f", "-"],
        &pf_rules(config, "lo0"),
    )?;
    flush_allowed();
    if state.pf_token.is_none() {
        state.pf_token = enable_pf()?;
    }
    *ALLOWED.lock().unwrap() = None;
    *PF_ACTIVE.lock().unwrap() = true;
    super::save(runtime_dir, &state)
}

/// Undoes `up`. Every step is attempted, whatever fails; problems are
/// returned as warnings.
pub fn down(state: &State, runtime_dir: &Path) -> Vec<String> {
    undo(state, runtime_dir, false)
}

/// Undoes `up` but for the kill switch, which stays (and its record, so
/// `down` still lifts it).
pub fn down_keeping_kill_switch(state: &State, runtime_dir: &Path) -> Vec<String> {
    undo(state, runtime_dir, state.pf)
}

fn undo(state: &State, runtime_dir: &Path, keep_kill_switch: bool) -> Vec<String> {
    let mut warnings = Vec::new();
    let mut attempt = |r: io::Result<()>| {
        if let Err(e) = r {
            warnings.push(e.to_string());
        }
    };
    for (service, servers) in &state.dns {
        attempt(set_dns(service, servers));
    }
    if !state.dns.is_empty() {
        flush_dns();
    }
    if state.pf && !keep_kill_switch {
        *PF_ACTIVE.lock().unwrap() = false;
        *ALLOWED.lock().unwrap() = None;
        flush_allowed();
        attempt(run("pfctl", &["-a", ANCHOR, "-F", "all"]));
        if let Some(token) = &state.pf_token {
            let _ = run("pfctl", &["-X", token]);
        }
    }
    // The routes go with the interface when cloak exits; after a crash the
    // interface is already gone.
    for dest in ["0.0.0.0/1", "128.0.0.0/1", FAKE_RANGE] {
        let _ = run(
            "route",
            &[
                "-q",
                "-n",
                "delete",
                "-net",
                dest,
                "-interface",
                &state.interface,
            ],
        );
    }
    if let Some(name) = &state.scoped_default {
        delete_scoped_default(name);
    }
    if !keep_kill_switch {
        let _ = std::fs::remove_file(super::state_path(runtime_dir));
    }
    warnings
}
