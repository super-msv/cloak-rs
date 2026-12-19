//! Windows: the Wintun adapter's address, routes for the two halves of the
//! address space (the real default route stays), the adapter's DNS server
//! with the lowest metric, and the kill switch in the Windows Filtering
//! Platform (see `wfp`).
//!
//! The adapter, its routes and DNS go when cloak exits. The kill switch's
//! firewall filters don't: if cloak crashes they keep blocking (as on Linux
//! and macOS) until it starts again or `cloak down` removes them.

use std::io;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    FreeMibTable, GetIpForwardTable2, GetIpInterfaceEntry, InitializeIpInterfaceEntry,
    MIB_IPFORWARD_TABLE2, MIB_IPINTERFACE_ROW,
};
use windows_sys::Win32::Networking::WinSock::AF_INET;

use super::{FAKE_RANGE, output, run};
use crate::config::{Config, DnsMode, Routes, Udp};

/// What `up` changed, for `down`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct State {
    pub interface: String,
    pub index: u32,
}

pub fn check(config: &Config) -> Result<(), String> {
    if config.udp == Udp::Direct {
        return Err("udp = \"direct\" is only supported on Linux".into());
    }
    if matches!(config.dns.mode, DnsMode::Resolved | DnsMode::ResolvConf) {
        return Err("dns.mode: use \"auto\" or \"none\" on Windows".into());
    }
    Ok(())
}

/// The interface of the best IPv4 default route: the real network.
fn default_interface() -> Option<u32> {
    let mut table: *mut MIB_IPFORWARD_TABLE2 = std::ptr::null_mut();
    // SAFETY: the call allocates the table; it's freed below.
    if unsafe { GetIpForwardTable2(AF_INET, &mut table) } != 0 {
        return None;
    }
    // SAFETY: on success the table holds NumEntries rows.
    let rows = unsafe {
        std::slice::from_raw_parts((*table).Table.as_ptr(), (*table).NumEntries as usize)
    };
    let best = rows
        .iter()
        .filter(|r| r.DestinationPrefix.PrefixLength == 0)
        .filter_map(|r| {
            // The route's metric adds to its interface's.
            // SAFETY: the row is initialised, then filled by the call.
            let mut iface: MIB_IPINTERFACE_ROW = unsafe { std::mem::zeroed() };
            unsafe { InitializeIpInterfaceEntry(&mut iface) };
            iface.Family = AF_INET;
            iface.InterfaceIndex = r.InterfaceIndex;
            if unsafe { GetIpInterfaceEntry(&mut iface) } != 0 || !iface.Connected {
                return None;
            }
            Some((r.Metric.saturating_add(iface.Metric), r.InterfaceIndex))
        })
        .min()
        .map(|(_, index)| index);
    // SAFETY: allocated by GetIpForwardTable2.
    unsafe { FreeMibTable(table.cast()) };
    best
}

/// cloak's own sockets are pinned to the real network's interface.
pub fn bypass(_config: &Config) -> io::Result<cloak_reqwest::Bypass> {
    let index = default_interface()
        .ok_or_else(|| io::Error::other("no network connection (no default route)"))?;
    Ok(cloak_reqwest::Bypass::Interface(Arc::new(AtomicU32::new(
        index,
    ))))
}

/// Follows the network: when the default route moves to another interface
/// (Wi-Fi to Ethernet, say), cloak's sockets move with it.
pub async fn watch(bypass: cloak_reqwest::Bypass, _tun: String) {
    let cloak_reqwest::Bypass::Interface(index) = bypass else {
        return;
    };
    loop {
        tokio::time::sleep(Duration::from_secs(3)).await;
        if let Some(new) = default_interface()
            && index.swap(new, Ordering::Relaxed) != new
        {
            tracing::info!("network changed: now using interface {new}");
        }
    }
}

fn powershell(script: &str) -> io::Result<String> {
    output(
        "powershell.exe",
        &["-NoProfile", "-NonInteractive", "-Command", script],
    )
}

/// The real network's DNS servers.
pub fn system_dns_servers(_config: &Config) -> Vec<String> {
    let Some(index) = default_interface() else {
        return Vec::new();
    };
    powershell(&format!(
        "(Get-DnsClientServerAddress -InterfaceIndex {index} -AddressFamily IPv4).ServerAddresses"
    ))
    .map(|out| {
        out.lines()
            .map(str::trim)
            .filter(|l| {
                l.parse::<std::net::Ipv4Addr>()
                    .is_ok_and(|ip| !ip.is_loopback())
            })
            .map(str::to_string)
            .collect()
    })
    .unwrap_or_default()
}

fn netsh(args: &[&str]) -> io::Result<()> {
    run("netsh.exe", args)
}

/// Routes the system's traffic into the adapter. On failure, whatever was
/// done is undone, but with `hold` the kill switch stays.
pub fn up(config: &Config, tun: &cloak_netstack::Tun, hold: bool) -> io::Result<State> {
    let net = &config.network;
    let index = tun.index()?;
    let state = State {
        interface: tun.name().to_string(),
        index,
    };
    super::save(&net.runtime_dir, &state)?;
    let idx = index.to_string();
    let gateway = net.gateway().to_string();
    let result = (|| -> io::Result<()> {
        // First in line for DNS. No duplicate-address check: it would leave
        // the address (and so DNS through cloak) unusable for a few seconds,
        // as WireGuard's own client also avoids.
        netsh(&[
            "interface",
            "ipv4",
            "set",
            "interface",
            &idx,
            "metric=1",
            "dadtransmits=0",
            "routerdiscovery=disabled",
            "store=active",
        ])?;
        netsh(&[
            "interface",
            "ipv4",
            "set",
            "address",
            &format!("name={idx}"),
            "source=static",
            &format!("address={}", net.local()),
            "mask=255.255.255.0",
            "gateway=none",
        ])?;
        netsh(&[
            "interface",
            "ipv4",
            "set",
            "subinterface",
            &idx,
            &format!("mtu={}", net.mtu),
            "store=active",
        ])?;
        let dests: &[&str] = match net.routes {
            Routes::All => &["0.0.0.0/1", "128.0.0.0/1"],
            Routes::Cloak => &[FAKE_RANGE],
        };
        for &dest in dests {
            netsh(&[
                "interface",
                "ipv4",
                "add",
                "route",
                dest,
                &idx,
                &gateway,
                "metric=1",
                "store=active",
            ])?;
        }
        if config.dns.mode != DnsMode::None {
            netsh(&[
                "interface",
                "ipv4",
                "set",
                "dnsservers",
                &format!("name={idx}"),
                "source=static",
                &format!("address={gateway}"),
                "register=none",
                "validate=no",
            ])?;
        }
        if config.kill_switch || config.block_ipv6 {
            super::wfp::start(tun.luid(), config.kill_switch, config.block_ipv6)?;
        } else {
            super::wfp::remove()?;
        }
        let _ = run("ipconfig.exe", &["/flushdns"]);
        // Routes the network pushed around cloak (TunnelVision).
        let table = output("route.exe", &["print", "-4"]).unwrap_or_default();
        for warning in crate::doctor::windows_route_leaks(&table, &gateway) {
            tracing::warn!("{warning}");
        }
        Ok(())
    })();
    if let Err(e) = result {
        undo(&state, &net.runtime_dir, hold && config.kill_switch);
        return Err(e);
    }
    Ok(state)
}

/// The firewall lets cloak's own program through, whatever the address.
pub fn allow(_entries: &[super::Allowed]) {}

pub fn allow_exactly(_entries: &[super::Allowed]) {}

/// Undoes `up`. Every step is attempted, whatever fails; problems are
/// returned as warnings.
pub fn down(state: &State, runtime_dir: &Path) -> Vec<String> {
    undo(state, runtime_dir, false)
}

/// Undoes `up` but for the kill switch, whose filters stay (and its
/// record, so `down` still lifts it).
pub fn down_keeping_kill_switch(state: &State, runtime_dir: &Path) -> Vec<String> {
    undo(state, runtime_dir, true)
}

fn undo(state: &State, runtime_dir: &Path, keep_kill_switch: bool) -> Vec<String> {
    let mut warnings = Vec::new();
    // They'd outlive cloak.
    if !keep_kill_switch && let Err(e) = super::wfp::remove() {
        warnings.push(e.to_string());
    }
    // The adapter takes its routes and DNS server with it when cloak exits;
    // these are for when it's still there.
    let idx = state.index.to_string();
    for dest in ["0.0.0.0/1", "128.0.0.0/1", FAKE_RANGE] {
        let _ = netsh(&["interface", "ipv4", "delete", "route", dest, &idx]);
    }
    let _ = run("ipconfig.exe", &["/flushdns"]);
    if !keep_kill_switch {
        let _ = std::fs::remove_file(super::state_path(runtime_dir));
    }
    warnings
}

/// Puts the kill switch up with no adapter (only cloak itself and the
/// local network get out), recorded so `down` lifts it: while cloak
/// starts after a run that had it on, and when it can't. The filters are
/// replaced in one transaction, so the old ones hold until then.
pub fn hold_kill_switch(config: &Config) -> io::Result<()> {
    let state = State {
        interface: String::new(),
        index: 0,
    };
    super::save(&config.network.runtime_dir, &state)?;
    super::wfp::start(0, true, config.block_ipv6).map(drop)
}

/// Removes the kill switch whatever is recorded (`service uninstall`).
pub fn remove_kill_switch() -> io::Result<()> {
    super::wfp::remove()
}
