//! The checks behind `cloak doctor` and the desktop app's "Check for
//! leaks": your address, DNS, IPv6, the system VPN and your settings, each
//! said in plain words.
//!
//! Nothing goes out directly (around the VPN) unless `compare_direct` asks
//! for it, apart from the IPv6 probe, which only runs while the system VPN
//! is up and should be stopped by it. Each check copes with the parts of
//! cloak that aren't installed or set up.

use std::io;
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use std::time::Duration;

use cloak_reqwest::Client;
use cloak_reqwest::cli::VpnArgs;
use serde_json::{Value, json};

/// Answers with the address it sees.
const ADDRESS_ECHO: &str = "https://api.ipify.org";
/// A DNS leak echo (bash.ws, no account): names under `ID.bash.ws` are
/// logged with the resolver that asked, and listed at `/dnsleak/test/ID`.
const DNS_ECHO: &str = "bash.ws";
/// An IPv6 address that answers on 443 (Cloudflare's DNS), for the probe.
const IPV6_PROBE: &str = "[2606:4700:4700::1111]:443";
const TIMEOUT: Duration = Duration::from_secs(20);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Level {
    Ok,
    Warn,
    Fail,
}

impl Level {
    /// "ok", "warn" or "fail".
    pub fn word(self) -> &'static str {
        match self {
            Level::Ok => "ok",
            Level::Warn => "warn",
            Level::Fail => "fail",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Check {
    pub id: &'static str,
    pub level: Level,
    pub text: String,
}

fn check(id: &'static str, level: Level, text: impl Into<String>) -> Check {
    Check {
        id,
        level,
        text: text.into(),
    }
}

/// Runs every check: through the VPN `vpn` configures, the system VPN's,
/// the settings folder's (with the warnings loading it gave) and the
/// installed versions'. `compare_direct` also fetches your own address
/// directly, which the echo service then sees.
pub async fn run(vpn: &VpnArgs, compare_direct: bool, load_warnings: &[String]) -> Vec<Check> {
    let (mut checks, daemon) = network_checks(vpn, compare_direct).await;
    checks.extend(settings_checks(load_warnings));
    let mut found = Vec::new();
    if let Daemon::Up(status) = &daemon {
        found.push((
            "the running system VPN".to_string(),
            status["version"].as_str().map(str::to_string),
        ));
    }
    found.extend(installed_versions());
    checks.push(versions_check(&found));
    checks
}

pub fn to_text(checks: &[Check]) -> String {
    checks
        .iter()
        .map(|c| format!("{:<5} {}\n", c.level.word(), c.text))
        .collect()
}

pub fn to_json(checks: &[Check]) -> Value {
    json!({
        "version": env!("CARGO_PKG_VERSION"),
        "ok": !checks.iter().any(|c| c.level == Level::Fail),
        "checks": checks.iter().map(|c| json!({
            "check": c.id,
            "result": c.level.word(),
            "message": c.text,
        })).collect::<Vec<_>>(),
    })
}

/// What the system VPN said when asked for its status.
#[derive(Debug)]
pub enum Daemon {
    Off,
    /// It may be running, but couldn't be asked (permissions, say).
    Unknown(String),
    Up(Value),
}

async fn ask_daemon() -> Daemon {
    use crate::control::{Request, request};
    match request(&crate::runtime_dir(), &Request::Status).await {
        Ok(r) if r.ok => Daemon::Up(r.data),
        Ok(r) => Daemon::Unknown(r.text),
        Err(e)
            if matches!(
                e.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused
            ) =>
        {
            Daemon::Off
        }
        Err(e) => Daemon::Unknown(e.to_string()),
    }
}

/// Where the system VPN would send a connection to the DNS echo from this
/// program: a profile's name, "direct" or "block".
async fn route_of_echo() -> Option<String> {
    use crate::control::{Request, request};
    let program = std::env::current_exe()
        .ok()
        .map(|p| p.display().to_string());
    let r = request(
        &crate::runtime_dir(),
        &Request::Explain {
            host: format!("test.{DNS_ECHO}"),
            port: 80,
            program,
            uid: None,
        },
    )
    .await
    .ok()?;
    r.data["route"].as_str().map(str::to_string)
}

async fn network_checks(vpn: &VpnArgs, compare_direct: bool) -> (Vec<Check>, Daemon) {
    let mut checks = Vec::new();
    let daemon = ask_daemon().await;
    checks.extend(judge_daemon(&daemon));

    let client = vpn_client(vpn).await;
    let vpn_address = match &client {
        Ok(c) => fetch(c, ADDRESS_ECHO).await.and_then(|t| {
            t.trim()
                .parse::<IpAddr>()
                .map_err(|_| "unexpected answer".into())
        }),
        Err(e) => Err(e.clone()),
    };

    // A test name looked up by cloak's own tunnels.
    let tools_echo = match &client {
        Ok(c) => Some(dns_echo_via_vpn(c).await),
        Err(_) => None,
    };

    // Your own address and provider, only when asked: this is the one
    // request that goes out directly.
    let direct = if compare_direct {
        Some(direct_identity(tools_echo.as_ref().and_then(|e| e.as_ref().ok())).await)
    } else {
        None
    };
    let isp = direct
        .as_ref()
        .and_then(|d| d.as_ref().ok())
        .and_then(|(_, org)| org.as_deref());

    checks.extend(judge_addresses(
        &vpn_address,
        direct.as_ref(),
        matches!(daemon, Daemon::Up(_)),
    ));
    if let Some(echo) = &tools_echo {
        checks.push(judge_echo(
            "dns",
            "DNS for cloak curl, run and socks",
            echo,
            isp,
        ));
    } else {
        checks.push(check(
            "dns",
            Level::Warn,
            "DNS for cloak curl, run and socks: not checked, as the VPN isn't working",
        ));
    }

    if let Daemon::Up(status) = &daemon {
        let kill_switch = status["kill_switch"].as_bool().unwrap_or(false);
        let gateway = status["dns_server"]
            .as_str()
            .and_then(|s| s.parse::<Ipv4Addr>().ok());
        let servers = system_dns_servers();
        let dns = judge_system_dns(gateway, servers.as_deref(), kill_switch);
        let dns_ok = dns.level == Level::Ok;
        checks.push(dns);
        // The test lookup goes through the system's resolver, so only when
        // that's cloak's and the system VPN would carry it, not send it
        // out directly.
        if let Ok(c) = &client
            && dns_ok
            && status["vpn_paused"].is_null()
        {
            let route = route_of_echo().await;
            checks.push(match route.as_deref() {
                Some("direct" | "block") | None => check(
                    "system-dns-echo",
                    Level::Warn,
                    format!(
                        "DNS for other programs: not tested, as {}",
                        if route.is_some() {
                            "the system VPN would send the test around the VPN"
                        } else {
                            "the system VPN couldn't say where the test would go"
                        }
                    ),
                ),
                Some(_) => judge_echo(
                    "system-dns-echo",
                    "DNS for other programs",
                    &dns_echo_via_system(c).await,
                    isp,
                ),
            });
        }

        let block_ipv6 = status["block_ipv6"].as_bool().unwrap_or(false);
        let probe = if block_ipv6 || kill_switch {
            Some(probe_ipv6().await)
        } else {
            None
        };
        checks.push(judge_ipv6(block_ipv6, kill_switch, probe));
        checks.extend(judge_udp(
            status["udp"].as_str().unwrap_or("block"),
            status["direct_stun"].as_bool().unwrap_or(false),
        ));
        #[cfg(target_os = "linux")]
        checks.extend(forwarding_check(kill_switch));
    }
    let kill_switch = match &daemon {
        Daemon::Up(status) => status["kill_switch"].as_bool().unwrap_or(false),
        _ => false,
    };
    checks.push(judge_routes(&route_leaks(&daemon), kill_switch));
    (checks, daemon)
}

/// UDP that `udp = "direct"` lets out from your own address.
pub fn judge_udp(udp: &str, direct_stun: bool) -> Option<Check> {
    if udp != "direct" {
        return None;
    }
    Some(if direct_stun {
        check(
            "udp",
            Level::Fail,
            "UDP: goes out directly, from your own address (udp = \"direct\"), STUN \
             included (direct_stun = true): any website can learn your real address \
             through your browser's WebRTC",
        )
    } else {
        check(
            "udp",
            Level::Warn,
            "UDP: goes out directly, from your own address (udp = \"direct\"): games, \
             calls and QUIC show it to whoever they talk to. STUN stays blocked, so \
             websites can't learn it through WebRTC (set udp = \"block\" to keep it hidden)",
        )
    })
}

/// Whether this computer forwards traffic for containers and VMs.
#[cfg(target_os = "linux")]
fn forwarding_check(kill_switch: bool) -> Option<Check> {
    let on = |p: &str| std::fs::read_to_string(p).is_ok_and(|t| t.trim() == "1");
    let forwarding =
        on("/proc/sys/net/ipv4/ip_forward") || on("/proc/sys/net/ipv6/conf/all/forwarding");
    let mut bridges: Vec<String> = std::fs::read_dir("/sys/class/net")
        .into_iter()
        .flatten()
        .filter_map(|e| e.ok())
        .filter(|e| e.path().join("bridge").is_dir())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    bridges.sort();
    judge_forwarding(forwarding, &bridges, kill_switch)
}

pub fn judge_forwarding(forwarding: bool, bridges: &[String], kill_switch: bool) -> Option<Check> {
    if !forwarding && bridges.is_empty() {
        return None;
    }
    let what = if bridges.is_empty() {
        "this computer forwards traffic".to_string()
    } else {
        format!("this computer has network bridges ({})", bridges.join(", "))
    };
    Some(check(
        "forwarding",
        Level::Warn,
        if kill_switch {
            format!(
                "Containers and VMs: {what}. The system VPN carries their connections and \
                 the kill switch covers them, but `programs` and `users` rules can't tell \
                 them apart"
            )
        } else {
            format!(
                "Containers and VMs: {what}. The system VPN carries their connections while \
                 it runs, but with the kill switch off they go out directly if it stops \
                 (kill_switch = true in the config)"
            )
        },
    ))
}

/// Routes that take addresses on the internet around the VPN, as the
/// network may push them (TunnelVision).
fn route_leaks(daemon: &Daemon) -> Vec<String> {
    let status = match daemon {
        Daemon::Up(s) => Some(s),
        _ => None,
    };
    #[cfg(target_os = "linux")]
    {
        let iface = status
            .and_then(|s| s["interface"].as_str())
            .unwrap_or("cloak0");
        tool_output("ip", &["-4", "route", "show", "table", "main"])
            .map(|t| crate::system::route_leaks(&t, iface))
            .unwrap_or_default()
    }
    #[cfg(target_os = "macos")]
    {
        let _ = status;
        tool_output("netstat", &["-rn", "-f", "inet"])
            .map(|t| macos_route_leaks(&t))
            .unwrap_or_default()
    }
    #[cfg(windows)]
    {
        let gateway = status
            .and_then(|s| s["dns_server"].as_str())
            .unwrap_or("10.89.0.1");
        tool_output("route.exe", &["print", "-4"])
            .map(|t| windows_route_leaks(&t, gateway))
            .unwrap_or_default()
    }
}

/// What a system tool printed, if it ran.
fn tool_output(program: &str, args: &[&str]) -> Option<String> {
    let out = std::process::Command::new(program)
        .args(args)
        .output()
        .ok()?;
    out.status
        .success()
        .then(|| String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Wide routes for the internet on a real interface, from macOS's
/// `netstat -rn -f inet` (cloak's and other VPNs' utun routes aside).
pub fn macos_route_leaks(table: &str) -> Vec<String> {
    table
        .lines()
        .filter_map(|line| {
            let words: Vec<&str> = line.split_whitespace().collect();
            let (dest, netif) = (*words.first()?, *words.get(3)?);
            if dest == "default" || netif.starts_with("utun") {
                return None;
            }
            let (addr, len) = crate::system::parse_prefix(dest)?;
            (len < 8 && !crate::system::private_v4(addr))
                .then(|| crate::system::route_leak_text(dest, line, false))
        })
        .collect()
}

/// The same from Windows' `route print -4`, apart from cloak's own routes
/// (through `gateway`).
pub fn windows_route_leaks(table: &str, gateway: &str) -> Vec<String> {
    table
        .lines()
        .filter_map(|line| {
            let words: Vec<&str> = line.split_whitespace().collect();
            let [dest, mask, via, ..] = words.as_slice() else {
                return None;
            };
            let addr: Ipv4Addr = dest.parse().ok()?;
            let len = u32::from(mask.parse::<Ipv4Addr>().ok()?).leading_ones();
            if len == 0 || *via == gateway || len >= 8 || crate::system::private_v4(addr) {
                return None;
            }
            Some(crate::system::route_leak_text(
                &format!("{addr}/{len}"),
                line,
                false,
            ))
        })
        .collect()
}

pub fn judge_routes(leaks: &[String], kill_switch: bool) -> Check {
    if leaks.is_empty() {
        return check(
            "routes",
            Level::Ok,
            "Routes: the network doesn't route any of the internet around the VPN",
        );
    }
    check(
        "routes",
        if kill_switch {
            Level::Warn
        } else {
            Level::Fail
        },
        format!("Routes: {}", leaks.join("; ")),
    )
}

pub(crate) async fn vpn_client(vpn: &VpnArgs) -> Result<Client, String> {
    if cloak_reqwest::envfile::locked() {
        return Err("your settings are encrypted and their key isn't available \
                    (is the keychain locked?)"
            .into());
    }
    let builder = vpn.builder()?.connect_timeout(Duration::from_secs(15));
    builder
        .reqwest(|b| b.timeout(TIMEOUT))
        .build()
        .await
        .map_err(|e| e.to_string())
}

pub(crate) async fn fetch(http: &reqwest::Client, url: &str) -> Result<String, String> {
    let response = http
        .get(url)
        .timeout(TIMEOUT)
        .send()
        .await
        .map_err(|e| error_text(&e))?;
    let response = response.error_for_status().map_err(|e| error_text(&e))?;
    response.text().await.map_err(|e| error_text(&e))
}

/// reqwest's error with its causes, which say what actually went wrong.
fn error_text(e: &reqwest::Error) -> String {
    let mut text = e.to_string();
    let mut source = std::error::Error::source(e);
    while let Some(s) = source {
        text = format!("{text}: {s}");
        source = s.source();
    }
    text
}

/// One entry of the DNS echo's answer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Echo {
    /// "ip" (who fetched the answer), "dns" (a resolver that looked the
    /// name up) or "conclusion".
    pub kind: String,
    pub ip: String,
    pub org: String,
    pub country: String,
}

pub fn parse_echo(text: &str) -> Result<Vec<Echo>, String> {
    let v: Value =
        serde_json::from_str(text).map_err(|_| "the DNS echo answered oddly".to_string())?;
    let list = v
        .as_array()
        .ok_or_else(|| "the DNS echo answered oddly".to_string())?;
    let s = |e: &Value, k: &str| e[k].as_str().unwrap_or("").to_string();
    Ok(list
        .iter()
        .map(|e| Echo {
            kind: s(e, "type"),
            ip: s(e, "ip"),
            org: s(e, "org"),
            country: s(e, "country_name"),
        })
        .collect())
}

/// A fresh test ID from the echo, through the VPN.
async fn echo_id(http: &reqwest::Client) -> Result<String, String> {
    let id = fetch(http, &format!("https://{DNS_ECHO}/id")).await?;
    let id = id.trim().to_string();
    if id.is_empty() || id.len() > 64 || !id.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return Err("the DNS echo answered oddly".into());
    }
    Ok(id)
}

fn test_name(id: &str) -> String {
    format!("{:x}.{id}.{DNS_ECHO}", rand::random::<u64>())
}

async fn echo_results(http: &reqwest::Client, id: &str) -> Result<Vec<Echo>, String> {
    parse_echo(&fetch(http, &format!("https://{DNS_ECHO}/dnsleak/test/{id}?json")).await?)
}

/// Looks a test name up the way cloak curl, run and socks do (inside the
/// tunnel; connecting is what makes them look it up), and asks the echo
/// which resolvers it saw.
async fn dns_echo_via_vpn(client: &Client) -> Result<(String, Vec<Echo>), String> {
    let id = echo_id(client).await?;
    for _ in 0..2 {
        let _ = tokio::time::timeout(
            Duration::from_secs(10),
            client.connector().connect(&test_name(&id), 80),
        )
        .await;
    }
    Ok((id.clone(), echo_results(client, &id).await?))
}

/// Looks a test name up through the system's resolver (and connects to it:
/// under cloak-vpn, that's when the real lookup happens), then asks the
/// echo, through the VPN, which resolvers it saw.
async fn dns_echo_via_system(client: &Client) -> Result<(String, Vec<Echo>), String> {
    let id = echo_id(client).await?;
    for _ in 0..2 {
        let _ = tokio::time::timeout(
            Duration::from_secs(10),
            tokio::net::TcpStream::connect((test_name(&id), 80)),
        )
        .await;
    }
    Ok((id.clone(), echo_results(client, &id).await?))
}

/// Your own address and internet provider, fetched directly from the DNS
/// echo (it names the provider), else from the address echo.
async fn direct_identity(
    echo: Option<&(String, Vec<Echo>)>,
) -> Result<(IpAddr, Option<String>), String> {
    let direct = reqwest::Client::builder()
        .no_proxy()
        .timeout(TIMEOUT)
        .build()
        .map_err(|e| e.to_string())?;
    if let Some((id, _)) = echo
        && let Ok(entries) = echo_results(&direct, id).await
        && let Some(me) = entries.iter().find(|e| e.kind == "ip")
        && let Ok(ip) = me.ip.parse()
    {
        return Ok((ip, Some(me.org.clone()).filter(|o| !o.is_empty())));
    }
    let text = fetch(&direct, ADDRESS_ECHO).await?;
    let ip = text
        .trim()
        .parse()
        .map_err(|_| "unexpected answer".to_string())?;
    Ok((ip, None))
}

/// Tries one IPv6 connection outside the tunnel.
#[derive(Debug, PartialEq, Eq)]
pub enum Probe {
    Connected,
    Stopped(String),
}

async fn probe_ipv6() -> Probe {
    match tokio::time::timeout(
        Duration::from_secs(4),
        tokio::net::TcpStream::connect(IPV6_PROBE),
    )
    .await
    {
        Ok(Ok(_)) => Probe::Connected,
        Ok(Err(e)) => Probe::Stopped(e.to_string()),
        Err(_) => Probe::Stopped("no answer".into()),
    }
}

/// The DNS servers the system is set to use, if this system says.
pub(crate) fn system_dns_servers() -> Option<Vec<IpAddr>> {
    let output = |program: &str, args: &[&str]| -> Option<String> {
        let out = std::process::Command::new(program)
            .args(args)
            .output()
            .ok()?;
        out.status
            .success()
            .then(|| String::from_utf8_lossy(&out.stdout).into_owned())
    };
    if cfg!(target_os = "macos") {
        return output("scutil", &["--dns"]).map(|t| ips_in(&t));
    }
    if cfg!(windows) {
        return output(
            "powershell",
            &[
                "-NoProfile",
                "-Command",
                "(Get-DnsClientServerAddress).ServerAddresses",
            ],
        )
        .map(|t| ips_in(&t));
    }
    let servers = nameservers(&std::fs::read_to_string("/etc/resolv.conf").ok()?);
    // systemd-resolved's local stub: ask it where it sends lookups.
    if !servers.is_empty()
        && servers.iter().all(|s| s.is_loopback())
        && let Some(t) = output("resolvectl", &["dns"])
    {
        return Some(ips_in(&t));
    }
    Some(servers)
}

/// The `nameserver` lines of a resolv.conf.
pub fn nameservers(resolv_conf: &str) -> Vec<IpAddr> {
    resolv_conf
        .lines()
        .filter_map(|l| {
            let mut words = l.split_whitespace();
            (words.next()? == "nameserver").then_some(())?;
            words.next()?.split('%').next()?.parse().ok()
        })
        .collect()
}

/// Every IP address that appears as a word in some tool's output.
pub fn ips_in(text: &str) -> Vec<IpAddr> {
    text.split(|c: char| c.is_whitespace() || c == ',')
        .filter_map(|w| w.split(['%', '#']).next()?.parse().ok())
        .collect()
}

pub fn judge_daemon(daemon: &Daemon) -> Vec<Check> {
    let status = match daemon {
        Daemon::Off => {
            return vec![check(
                "system-vpn",
                Level::Warn,
                "System VPN: not running, so only what you start with cloak goes \
                 through the VPN (`sudo cloak up` covers everything)",
            )];
        }
        Daemon::Unknown(e) => {
            return vec![check(
                "system-vpn",
                Level::Warn,
                format!("System VPN: couldn't ask it: {e}"),
            )];
        }
        Daemon::Up(status) => status,
    };
    let mut out = Vec::new();
    let default = status["default"].as_str().unwrap_or("?");
    let broken: Vec<&str> = status["profiles"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|p| !p["error"].is_null())
        .filter_map(|p| p["name"].as_str())
        .collect();
    out.push(if let Some(p) = status["vpn_paused"].as_str() {
        check(
            "system-vpn",
            Level::Fail,
            format!("System VPN: paused {p}: connections go out directly (`cloak resume`)"),
        )
    } else if default == "direct" {
        check(
            "system-vpn",
            Level::Warn,
            "System VPN: running, but connections no rule matches go out directly \
             (default = \"direct\")",
        )
    } else if !broken.is_empty() {
        check(
            "system-vpn",
            Level::Warn,
            format!(
                "System VPN: running, but not connected for {} (`cloak status`)",
                broken.join(", ")
            ),
        )
    } else {
        check(
            "system-vpn",
            Level::Ok,
            format!("System VPN: running; connections no rule matches go to `{default}`"),
        )
    });
    out.push(if status["kill_switch"].as_bool() == Some(true) {
        check(
            "kill-switch",
            Level::Ok,
            "Kill switch: on, so nothing gets out around the VPN if it stops",
        )
    } else {
        check(
            "kill-switch",
            Level::Warn,
            "Kill switch: off, so if the system VPN stops or crashes, traffic goes \
             out directly (`kill_switch = true` in the config)",
        )
    });
    out
}

pub fn judge_addresses(
    vpn: &Result<IpAddr, String>,
    direct: Option<&Result<(IpAddr, Option<String>), String>>,
    daemon_up: bool,
) -> Vec<Check> {
    let mut out = vec![match vpn {
        Ok(ip) => check(
            "vpn-address",
            Level::Ok,
            format!("Address through the VPN: sites see {ip}"),
        ),
        Err(e) => check(
            "vpn-address",
            Level::Fail,
            format!("Address through the VPN: couldn't get through: {e}"),
        ),
    }];
    let through = if daemon_up {
        " (the system VPN is up, so that's its address)"
    } else {
        ""
    };
    out.extend(direct.map(|d| match (d, vpn) {
        (Ok((own, _)), Ok(ip)) if own == ip => check(
            "direct-address",
            Level::Fail,
            format!("Your own address is the same as the VPN's ({ip}): it isn't hidden"),
        ),
        (Ok((own, org)), _) => check(
            "direct-address",
            Level::Ok,
            format!(
                "Your own address, fetched directly, is {own}{}{through}",
                org.as_deref()
                    .map(|o| format!(" ({o})"))
                    .unwrap_or_default()
            ),
        ),
        (Err(e), _) => check(
            "direct-address",
            Level::Warn,
            format!("Your own address: couldn't fetch it directly: {e}"),
        ),
    }));
    out
}

/// Which resolvers looked the test name up, and whether one of them is
/// your own provider's (`isp`, known with --compare-direct).
pub fn judge_echo(
    id: &'static str,
    what: &str,
    echo: &Result<(String, Vec<Echo>), String>,
    isp: Option<&str>,
) -> Check {
    let entries = match echo {
        Ok((_, entries)) => entries,
        Err(e) => {
            return check(id, Level::Warn, format!("{what}: not tested ({e})"));
        }
    };
    let resolvers: Vec<&Echo> = entries.iter().filter(|e| e.kind == "dns").collect();
    if resolvers.is_empty() {
        return check(
            id,
            Level::Warn,
            format!("{what}: the test lookup never reached the echo, so not tested"),
        );
    }
    let mut names: Vec<String> = resolvers
        .iter()
        .map(|e| match (e.org.as_str(), e.country.as_str()) {
            ("", "") => e.ip.clone(),
            (org, "") => org.to_string(),
            ("", country) => format!("{} ({country})", e.ip),
            (org, country) => format!("{org} ({country})"),
        })
        .collect();
    names.dedup();
    let names = names.join(", ");
    match isp.filter(|isp| !isp.is_empty()) {
        Some(isp) if resolvers.iter().any(|e| e.org.eq_ignore_ascii_case(isp)) => check(
            id,
            Level::Fail,
            format!("{what}: looked up by your own internet provider ({isp}): it leaks"),
        ),
        Some(_) => check(
            id,
            Level::Ok,
            format!("{what}: looked up by {names}, not your own provider"),
        ),
        None => check(
            id,
            Level::Ok,
            format!("{what}: looked up by {names} (these should be your VPN's)"),
        ),
    }
}

pub fn judge_system_dns(
    gateway: Option<Ipv4Addr>,
    servers: Option<&[IpAddr]>,
    kill_switch: bool,
) -> Check {
    let (Some(gateway), Some(servers)) = (gateway, servers) else {
        return check(
            "system-dns",
            Level::Warn,
            "System DNS: couldn't tell which DNS servers this system uses",
        );
    };
    if servers.contains(&IpAddr::V4(gateway)) {
        return check(
            "system-dns",
            Level::Ok,
            format!(
                "System DNS: goes to the system VPN ({gateway}), which looks names up through the VPN"
            ),
        );
    }
    let list = if servers.is_empty() {
        "none".to_string()
    } else {
        servers
            .iter()
            .map(IpAddr::to_string)
            .collect::<Vec<_>>()
            .join(", ")
    };
    if kill_switch {
        check(
            "system-dns",
            Level::Warn,
            format!(
                "System DNS: set to {list}, not the system VPN's {gateway}; the kill \
                 switch should stop those lookups, so some names may not resolve"
            ),
        )
    } else {
        check(
            "system-dns",
            Level::Fail,
            format!(
                "System DNS: set to {list}, not the system VPN's {gateway}: lookups \
                 go out directly"
            ),
        )
    }
}

pub fn judge_ipv6(block_ipv6: bool, kill_switch: bool, probe: Option<Probe>) -> Check {
    match probe {
        _ if !block_ipv6 && !kill_switch => check(
            "ipv6",
            Level::Fail,
            "IPv6: neither blocked nor stopped by a kill switch, so IPv6 connections go \
             around the VPN, from your own address",
        ),
        Some(Probe::Connected) => check(
            "ipv6",
            Level::Fail,
            "IPv6: a test connection outside the tunnel got out: IPv6 leaks around the VPN",
        ),
        Some(Probe::Stopped(why)) => check(
            "ipv6",
            Level::Ok,
            format!("IPv6: blocked; a test connection outside the tunnel didn't get out ({why})"),
        ),
        None => check("ipv6", Level::Ok, "IPv6: blocked"),
    }
}

fn settings_checks(load_warnings: &[String]) -> Vec<Check> {
    let mut out: Vec<Check> = load_warnings
        .iter()
        .map(|w| check("settings", Level::Warn, format!("Settings: {w}")))
        .collect();
    let Some(dir) = cloak_reqwest::envfile::config_dir() else {
        out.push(check(
            "settings",
            Level::Warn,
            "Settings: can't tell where your settings folder is",
        ));
        return out;
    };
    let mut files = cloak_reqwest::vault::secret_files(&dir);
    files.sort();
    let plaintext: Vec<String> = files
        .iter()
        .filter(|f| {
            std::fs::read(f)
                .map(|b| !cloak_reqwest::vault::is_sealed(&b))
                .unwrap_or(false)
        })
        .map(|f| relative(&dir, f))
        .collect();
    let keeper = if files.is_empty() {
        None
    } else {
        cloak_reqwest::vault::keeper(&dir)
    };
    out.push(judge_vault(&dir, files.len(), &plaintext, keeper));

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = |p: &Path| std::fs::metadata(p).ok().map(|m| m.permissions().mode());
        let mut modes: Vec<(String, u32)> = files
            .iter()
            .filter_map(|f| Some((relative(&dir, f), mode(f)?)))
            .collect();
        let key = dir.join("vault.key");
        if let Some(m) = mode(&key) {
            modes.push(("vault.key".into(), m));
        }
        if let Some(c) = judge_permissions(&dir, mode(&dir), &modes) {
            out.push(c);
        }
    }
    out
}

fn relative(dir: &Path, f: &Path) -> String {
    f.strip_prefix(dir).unwrap_or(f).display().to_string()
}

pub fn judge_vault(dir: &Path, files: usize, plaintext: &[String], keeper: Option<&str>) -> Check {
    if files == 0 {
        return check(
            "settings-encrypted",
            Level::Ok,
            format!(
                "Settings: nothing saved in {} (`cloak setup` saves credentials there, encrypted)",
                dir.display()
            ),
        );
    }
    if !plaintext.is_empty() {
        return check(
            "settings-encrypted",
            Level::Fail,
            format!(
                "Settings: not encrypted: {} (`cloak vault seal` encrypts them)",
                plaintext.join(", ")
            ),
        );
    }
    match keeper {
        Some("keychain") => check(
            "settings-encrypted",
            Level::Ok,
            "Settings: encrypted, with the key in your system's keychain",
        ),
        _ => check(
            "settings-encrypted",
            Level::Warn,
            "Settings: encrypted, but the key is in vault.key right next to them \
             (no keychain here), so a copy of the folder includes the key",
        ),
    }
}

/// Unix permissions: secrets only the owner can read.
#[cfg_attr(not(unix), allow(dead_code))]
pub fn judge_permissions(
    dir: &Path,
    dir_mode: Option<u32>,
    files: &[(String, u32)],
) -> Option<Check> {
    dir_mode?;
    let loose: Vec<&str> = files
        .iter()
        .filter(|(_, m)| m & 0o077 != 0)
        .map(|(f, _)| f.as_str())
        .collect();
    Some(if !loose.is_empty() {
        check(
            "settings-permissions",
            Level::Fail,
            format!(
                "Settings: other users can read {} (`chmod 600` them)",
                loose.join(", ")
            ),
        )
    } else if dir_mode.is_some_and(|m| m & 0o077 != 0) {
        check(
            "settings-permissions",
            Level::Warn,
            format!(
                "Settings: other users can list the folder, though not read the files \
                 (`chmod 700 {}`)",
                dir.display()
            ),
        )
    } else {
        check(
            "settings-permissions",
            Level::Ok,
            "Settings: only you can read them",
        )
    })
}

/// Other cloak programs on the PATH, with their versions.
fn installed_versions() -> Vec<(String, Option<String>)> {
    let me = std::env::current_exe().and_then(|p| p.canonicalize()).ok();
    let mut found = Vec::new();
    for name in ["cloak", "cloak-curl", "cloak-tunnel", "cloak-vpn"] {
        let Some(path) = on_path(name) else {
            continue;
        };
        if path.canonicalize().ok() == me {
            continue;
        }
        let version = std::process::Command::new(&path)
            .arg("--version")
            .stdin(std::process::Stdio::null())
            .output()
            .ok()
            .and_then(|o| parse_version(&String::from_utf8_lossy(&o.stdout)));
        found.push((path.display().to_string(), version));
    }
    found
}

fn on_path(name: &str) -> Option<PathBuf> {
    let file = format!("{name}{}", std::env::consts::EXE_SUFFIX);
    std::env::split_paths(&std::env::var_os("PATH")?)
        .map(|d| d.join(&file))
        .find(|p| p.is_file())
}

/// The version in `--version` output: "cloak-vpn 0.7.0", "cloak 0.7.0 (beta)".
pub fn parse_version(text: &str) -> Option<String> {
    text.split_whitespace()
        .find(|w| {
            w.starts_with(|c: char| c.is_ascii_digit())
                && w.contains('.')
                && w.chars()
                    .all(|c| c.is_ascii_alphanumeric() || ".-+".contains(c))
        })
        .map(str::to_string)
}

pub fn versions_check(found: &[(String, Option<String>)]) -> Check {
    let ours = env!("CARGO_PKG_VERSION");
    let others: Vec<String> = found
        .iter()
        .filter(|(_, v)| v.as_deref() != Some(ours))
        .map(|(what, v)| format!("{what} is {}", v.as_deref().unwrap_or("an older one")))
        .collect();
    if found.is_empty() {
        check(
            "versions",
            Level::Ok,
            format!("Versions: this is {ours}, and no other cloak programs are installed"),
        )
    } else if others.is_empty() {
        check(
            "versions",
            Level::Ok,
            format!("Versions: every cloak program found is {ours}, like this one"),
        )
    } else {
        check(
            "versions",
            Level::Warn,
            format!(
                "Versions: this is {ours}, but {}: update them to match",
                others.join("; ")
            ),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_and_json() {
        let checks = vec![
            check("a", Level::Ok, "fine"),
            check("b", Level::Fail, "broken"),
        ];
        assert_eq!(to_text(&checks), "ok    fine\nfail  broken\n");
        let j = to_json(&checks);
        assert_eq!(j["ok"], false);
        assert_eq!(j["checks"][1]["check"], "b");
        assert_eq!(j["checks"][1]["result"], "fail");
        assert_eq!(j["checks"][0]["message"], "fine");
        assert_eq!(to_json(&checks[..1])["ok"], true);
    }

    #[test]
    fn reads_nameservers_and_tool_output() {
        let conf =
            "# comment\nnameserver 10.89.0.1\nnameserver fe80::1%eth0\noptions edns0\nsearch lan\n";
        assert_eq!(
            nameservers(conf),
            [
                "10.89.0.1".parse::<IpAddr>().unwrap(),
                "fe80::1".parse().unwrap()
            ]
        );
        let resolvectl = "Global:\nLink 2 (eth0): 192.168.1.1\nLink 5 (cloak0): 10.89.0.1#dns\n";
        assert_eq!(
            ips_in(resolvectl),
            [
                "192.168.1.1".parse::<IpAddr>().unwrap(),
                "10.89.0.1".parse().unwrap()
            ]
        );
        assert!(ips_in("nameserver[0] : 10.89.0.1").contains(&"10.89.0.1".parse().unwrap()));
    }

    #[test]
    fn parses_versions() {
        assert_eq!(parse_version("cloak-vpn 0.7.0\n").as_deref(), Some("0.7.0"));
        assert_eq!(
            parse_version("cloak 0.8.0 (beta)").as_deref(),
            Some("0.8.0")
        );
        assert_eq!(parse_version("nothing here"), None);
    }

    #[test]
    fn versions_must_match() {
        let ours = env!("CARGO_PKG_VERSION");
        assert_eq!(versions_check(&[]).level, Level::Ok);
        assert_eq!(
            versions_check(&[("cloak-vpn".into(), Some(ours.into()))]).level,
            Level::Ok
        );
        let c = versions_check(&[
            ("cloak-vpn".into(), Some(ours.into())),
            ("the running system VPN".into(), None),
            ("/bin/cloak-tunnel".into(), Some("0.0.1".into())),
        ]);
        assert_eq!(c.level, Level::Warn);
        assert!(
            c.text.contains("the running system VPN is an older one"),
            "{}",
            c.text
        );
        assert!(c.text.contains("/bin/cloak-tunnel is 0.0.1"), "{}", c.text);
        assert!(!c.text.contains("cloak-vpn is"), "{}", c.text);
    }

    fn status(extra: Value) -> Daemon {
        let mut s = json!({
            "default": "vpn",
            "vpn_paused": null,
            "kill_switch": true,
            "block_ipv6": true,
            "profiles": [{"name": "vpn", "error": null}],
        });
        for (k, v) in extra.as_object().unwrap() {
            s[k] = v.clone();
        }
        Daemon::Up(s)
    }

    fn levels(checks: &[Check]) -> Vec<(&str, Level)> {
        checks.iter().map(|c| (c.id, c.level)).collect()
    }

    #[test]
    fn judges_the_system_vpn() {
        assert_eq!(
            levels(&judge_daemon(&Daemon::Off)),
            [("system-vpn", Level::Warn)]
        );
        assert_eq!(
            levels(&judge_daemon(&status(json!({})))),
            [("system-vpn", Level::Ok), ("kill-switch", Level::Ok)]
        );
        assert_eq!(
            levels(&judge_daemon(&status(
                json!({"vpn_paused": "for 5m", "kill_switch": false})
            ))),
            [("system-vpn", Level::Fail), ("kill-switch", Level::Warn)]
        );
        assert_eq!(
            judge_daemon(&status(json!({"default": "direct"})))[0].level,
            Level::Warn
        );
        let broken = judge_daemon(&status(
            json!({"profiles": [{"name": "swiss", "error": "no endpoints"}]}),
        ));
        assert_eq!(broken[0].level, Level::Warn);
        assert!(broken[0].text.contains("swiss"));
    }

    #[test]
    fn judges_addresses() {
        let vpn: Result<IpAddr, String> = Ok("203.0.113.1".parse().unwrap());
        assert_eq!(
            levels(&judge_addresses(&vpn, None, false)),
            [("vpn-address", Level::Ok)]
        );
        let same = Ok(("203.0.113.1".parse().unwrap(), None));
        assert_eq!(
            judge_addresses(&vpn, Some(&same), false)[1].level,
            Level::Fail
        );
        let other = Ok(("198.51.100.7".parse().unwrap(), Some("Home ISP".into())));
        let c = &judge_addresses(&vpn, Some(&other), false)[1];
        assert_eq!(c.level, Level::Ok);
        assert!(c.text.contains("Home ISP"));
        assert_eq!(
            judge_addresses(&Err("no VPN".into()), None, false)[0].level,
            Level::Fail
        );
    }

    fn echo(kind: &str, org: &str) -> Echo {
        Echo {
            kind: kind.into(),
            ip: "192.0.2.1".into(),
            org: org.into(),
            country: "Sweden".into(),
        }
    }

    #[test]
    fn judges_the_dns_echo() {
        let seen = Ok((
            "id".to_string(),
            vec![
                echo("ip", "Home ISP"),
                echo("dns", "VPN Co"),
                echo("conclusion", ""),
            ],
        ));
        let c = judge_echo("dns", "DNS", &seen, None);
        assert_eq!(c.level, Level::Ok);
        assert!(c.text.contains("VPN Co (Sweden)"), "{}", c.text);
        assert_eq!(
            judge_echo("dns", "DNS", &seen, Some("Other")).level,
            Level::Ok
        );
        assert_eq!(
            judge_echo("dns", "DNS", &seen, Some("vpn co")).level,
            Level::Fail
        );
        let nothing = Ok(("id".to_string(), vec![echo("ip", "Home ISP")]));
        assert_eq!(judge_echo("dns", "DNS", &nothing, None).level, Level::Warn);
        assert_eq!(
            judge_echo("dns", "DNS", &Err("down".into()), None).level,
            Level::Warn
        );
    }

    #[test]
    fn parses_the_dns_echo() {
        let text = r#"[{"ip":"192.0.2.1","country":"se","country_name":"Sweden","asn":"AS1 X","org":"VPN Co","type":"dns"},
                       {"ip":"","country":"","country_name":"","asn":"","org":"","type":"conclusion"}]"#;
        let entries = parse_echo(text).unwrap();
        assert_eq!(entries[0], echo("dns", "VPN Co"));
        assert_eq!(entries[1].kind, "conclusion");
        assert!(parse_echo("<html>").is_err());
        assert!(parse_echo("{}").is_err());
    }

    #[test]
    fn judges_system_dns() {
        let gw: Ipv4Addr = "10.89.0.1".parse().unwrap();
        let ours = ["10.89.0.1".parse().unwrap()];
        let theirs = ["192.168.1.1".parse().unwrap()];
        assert_eq!(
            judge_system_dns(Some(gw), Some(&ours), false).level,
            Level::Ok
        );
        assert_eq!(
            judge_system_dns(Some(gw), Some(&theirs), true).level,
            Level::Warn
        );
        assert_eq!(
            judge_system_dns(Some(gw), Some(&theirs), false).level,
            Level::Fail
        );
        assert_eq!(judge_system_dns(Some(gw), None, false).level, Level::Warn);
        assert_eq!(
            judge_system_dns(None, Some(&ours), false).level,
            Level::Warn
        );
    }

    #[test]
    fn judges_ipv6() {
        assert_eq!(judge_ipv6(false, false, None).level, Level::Fail);
        assert_eq!(
            judge_ipv6(true, false, Some(Probe::Connected)).level,
            Level::Fail
        );
        assert_eq!(
            judge_ipv6(true, true, Some(Probe::Stopped("refused".into()))).level,
            Level::Ok
        );
    }

    #[test]
    fn judges_direct_udp_and_forwarding() {
        assert!(judge_udp("block", true).is_none());
        let c = judge_udp("direct", false).unwrap();
        assert_eq!(c.level, Level::Warn);
        assert!(c.text.contains("STUN stays blocked"), "{}", c.text);
        assert_eq!(judge_udp("direct", true).unwrap().level, Level::Fail);

        assert!(judge_forwarding(false, &[], true).is_none());
        let c = judge_forwarding(true, &["docker0".into(), "virbr0".into()], true).unwrap();
        assert_eq!(c.level, Level::Warn);
        assert!(c.text.contains("docker0, virbr0"), "{}", c.text);
        let c = judge_forwarding(true, &[], false).unwrap();
        assert!(c.text.contains("kill_switch = true"), "{}", c.text);
    }

    #[test]
    fn finds_routes_around_the_vpn() {
        let mac = "Routing tables\n\nInternet:\n\
                   Destination        Gateway            Flags               Netif Expire\n\
                   default            192.168.1.1        UGScg                 en0\n\
                   0/1                10.89.0.1          UGScg               utun4\n\
                   0/1                192.168.1.66       UGSc                  en0\n\
                   128.0/1            192.168.1.66       UGSc                  en0\n\
                   10.8/16            192.168.1.1        UGSc                  en0\n\
                   192.168.1          link#11            UCS                   en0      !\n";
        let found = macos_route_leaks(mac);
        assert_eq!(found.len(), 2, "{found:?}");
        assert!(found[0].contains("0/1") && found[0].contains("192.168.1.66"));
        let win = "IPv4 Route Table\n\
                   Active Routes:\n\
                   Network Destination        Netmask          Gateway       Interface  Metric\n\
                   0.0.0.0          0.0.0.0      192.168.1.1    192.168.1.20     25\n\
                   0.0.0.0        128.0.0.0        10.89.0.1        10.89.0.2      1\n\
                   0.0.0.0        128.0.0.0     192.168.1.66    192.168.1.20     25\n\
                   128.0.0.0        128.0.0.0     192.168.1.66    192.168.1.20     25\n\
                   192.168.1.0    255.255.255.0         On-link    192.168.1.20    281\n";
        let found = windows_route_leaks(win, "10.89.0.1");
        assert_eq!(found.len(), 2, "{found:?}");
        assert!(found[0].starts_with("the network routes 0.0.0.0/1"));
        assert_eq!(judge_routes(&[], false).level, Level::Ok);
        assert_eq!(judge_routes(&found, true).level, Level::Warn);
        assert_eq!(judge_routes(&found, false).level, Level::Fail);
    }

    #[test]
    fn judges_settings() {
        let dir = Path::new("/home/me/.config/cloak");
        assert_eq!(judge_vault(dir, 0, &[], None).level, Level::Ok);
        assert_eq!(
            judge_vault(dir, 2, &["ivpn.env".into()], Some("keychain")).level,
            Level::Fail
        );
        assert_eq!(judge_vault(dir, 2, &[], Some("keychain")).level, Level::Ok);
        assert_eq!(judge_vault(dir, 2, &[], Some("file")).level, Level::Warn);

        let private = [("ivpn.env".to_string(), 0o100600)];
        let open = [("ivpn.env".to_string(), 0o100644)];
        assert_eq!(judge_permissions(dir, None, &private), None);
        assert_eq!(
            judge_permissions(dir, Some(0o40700), &private)
                .unwrap()
                .level,
            Level::Ok
        );
        assert_eq!(
            judge_permissions(dir, Some(0o40755), &private)
                .unwrap()
                .level,
            Level::Warn
        );
        let c = judge_permissions(dir, Some(0o40700), &open).unwrap();
        assert_eq!(c.level, Level::Fail);
        assert!(c.text.contains("ivpn.env"));
    }
}
