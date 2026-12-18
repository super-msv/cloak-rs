//! The running VPN: decides where each connection goes, carries it there,
//! and answers the control socket.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime};

use cloak_netstack::{BoxFuture, DnsVerdict, Flow, Handler, Upstream};
use cloak_policy::rules::{BLOCK, DIRECT};
use cloak_policy::{Filter, Owner, Route, Rule, Subject};
use cloak_reqwest::Connector;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpSocket, TcpStream, UdpSocket};
use tokio::sync::{Notify, broadcast};

use crate::config::Config;
use crate::control::{Event, Request, Response, What, human_duration, now_ms};
use crate::procinfo;
use crate::profiles::{self, Options};

const HISTORY: usize = 1000;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);

/// Changes made at runtime, kept across restarts.
#[derive(Debug, Default, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Runtime {
    /// `set` changes per profile.
    pub overrides: BTreeMap<String, Options>,
    /// `set --route`: replaces the config's `default`.
    pub route: Option<String>,
    /// `block on|off`; `None`: as configured.
    pub blocking: Option<bool>,
    pub added_lists: Vec<String>,
    pub removed_lists: Vec<String>,
    pub allow: Vec<String>,
    pub deny: Vec<String>,
    /// Rules added here (the desktop app), tried before the config's.
    pub rules: Vec<cloak_policy::RuleConfig>,
    /// Settings that take effect at the next start.
    pub advanced: Advanced,
}

/// Lists added while running (or by the desktop app) are presets, groups
/// and https URLs: a file the VPN would read as root goes in the config
/// file, which only an admin can change.
fn user_lists(lists: &[String]) -> Result<(), String> {
    match lists.iter().find(|l| cloak_policy::blocklist::is_file(l)) {
        Some(l) => Err(format!(
            "`{l}`: a list from a file goes in the config file's [block] lists"
        )),
        None => Ok(()),
    }
}

/// Network settings changed at runtime; they apply when the VPN starts.
#[derive(Debug, Default, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Advanced {
    pub kill_switch: Option<bool>,
    pub block_ipv6: Option<bool>,
    pub udp: Option<crate::config::Udp>,
}

impl Advanced {
    /// Puts these over the config file's.
    pub fn apply(&self, config: &mut Config) {
        if let Some(v) = self.kill_switch {
            config.kill_switch = v;
        }
        if let Some(v) = self.block_ipv6 {
            config.block_ipv6 = v;
        }
        if let Some(v) = self.udp {
            config.udp = v;
        }
    }
}

impl Runtime {
    /// Where the VPN keeps them.
    pub fn path(config: &Config) -> PathBuf {
        config.network.state_dir.join("runtime.json")
    }

    pub fn load(config: &Config) -> Runtime {
        std::fs::read(Runtime::path(config))
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default()
    }

    fn save(&self, config: &Config) -> io::Result<()> {
        std::fs::create_dir_all(&config.network.state_dir)?;
        self.write(&Runtime::path(config))
    }

    /// Reads a file written by [`Runtime::write`].
    pub fn read(path: &std::path::Path) -> Result<Runtime, String> {
        let bytes = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
        serde_json::from_slice(&bytes).map_err(|e| format!("{}: {e}", path.display()))
    }

    pub fn write(&self, path: &std::path::Path) -> io::Result<()> {
        let tmp = path.with_extension("tmp");
        std::fs::write(&tmp, serde_json::to_vec_pretty(self).expect("serializable"))?;
        std::fs::rename(tmp, path)
    }

    /// Checks these against the config file and makes them the ones the
    /// VPN starts with (`up --runtime`: changes made in the desktop app
    /// while the VPN was off).
    pub fn adopt(&self, config: &Config) -> Result<(), String> {
        self.check(config)?;
        self.save(config)
            .map_err(|e| format!("saving the changes: {e}"))
    }

    fn check(&self, config: &Config) -> Result<(), String> {
        // The advanced settings don't change what rules and lists mean.
        compile(config, self)?;
        user_lists(&self.added_lists)?;
        cloak_policy::blocklist::resolve(&block_lists(config, self))?;
        Ok(())
    }

    /// Makes a lasting change as the running VPN would, for when it isn't
    /// running: hosts, lists, rules, the default route and the network
    /// settings. Anything else needs it running.
    pub fn change(&mut self, config: &Config, request: Request) -> Result<String, String> {
        let normalize = |hosts: &[String]| -> Vec<String> {
            hosts
                .iter()
                .map(|h| cloak_policy::rules::normalize_pattern(h))
                .collect()
        };
        let before = self.clone();
        let text = match request {
            Request::Set {
                profile: None,
                ref args,
                route: Some(ref route),
            } if args.is_empty() => {
                if route != DIRECT && route != BLOCK && !config.profile_names().contains(route) {
                    return Err(format!("no profile named `{route}`"));
                }
                self.route = Some(route.clone());
                format!("default route: {route}")
            }
            Request::Reset { profile: None } => {
                self.route = None;
                self.overrides.clear();
                "back to the configured settings".into()
            }
            Request::BlockOn | Request::BlockOff => {
                let on = matches!(request, Request::BlockOn);
                self.blocking = Some(on);
                if on { "blocking on" } else { "blocking off" }.into()
            }
            Request::BlockAdd { ref lists } | Request::BlockRemove { ref lists } => {
                let add = matches!(request, Request::BlockAdd { .. });
                if add {
                    user_lists(lists)?;
                }
                cloak_policy::blocklist::resolve(lists)?;
                for l in lists {
                    self.added_lists.retain(|x| x != l);
                    self.removed_lists.retain(|x| x != l);
                    if add {
                        self.added_lists.push(l.clone());
                        self.blocking = Some(true);
                    } else {
                        self.removed_lists.push(l.clone());
                    }
                }
                format!(
                    "{} {}",
                    if add { "added" } else { "removed" },
                    lists.join(", ")
                )
            }
            Request::Allow {
                ref hosts,
                seconds: None,
            } => {
                let hosts = normalize(hosts);
                for h in &hosts {
                    self.deny.retain(|x| x != h);
                    if !self.allow.contains(h) {
                        self.allow.push(h.clone());
                    }
                }
                format!("always allowing {}", hosts.join(", "))
            }
            Request::Deny { ref hosts } | Request::Unlist { ref hosts } => {
                let deny = matches!(request, Request::Deny { .. });
                let hosts = normalize(hosts);
                for h in &hosts {
                    self.allow.retain(|x| x != h);
                    self.deny.retain(|x| x != h);
                    if deny {
                        self.deny.push(h.clone());
                    }
                }
                if deny {
                    format!("always blocking {}", hosts.join(", "))
                } else {
                    format!("{} no longer on your allow or deny list", hosts.join(", "))
                }
            }
            Request::Rules { rules } => {
                self.rules = rules;
                "rules saved".into()
            }
            Request::Advanced {
                kill_switch,
                block_ipv6,
                udp,
            } => {
                self.advanced = Advanced {
                    kill_switch,
                    block_ipv6,
                    udp,
                };
                "saved: these apply when the VPN next starts".into()
            }
            _ => return Err("that needs the VPN running".into()),
        };
        if let Err(e) = self.check(config) {
            *self = before;
            return Err(e);
        }
        Ok(text)
    }
}

/// What a settings screen shows, the VPN running or not: the changes kept
/// by the VPN, and what the config file says (which only an administrator
/// can edit).
pub fn settings(config: &Config, runtime: &Runtime) -> serde_json::Value {
    serde_json::json!({
        "allow": runtime.allow,
        "deny": runtime.deny,
        "config_allow": config.block.allow,
        "config_deny": config.block.deny,
        "rules": runtime.rules,
        "config_rules": config.rules,
        "added_lists": runtime.added_lists,
        "removed_lists": runtime.removed_lists,
        "config_lists": config.block.lists,
        "presets": cloak_policy::blocklist::PRESETS.iter()
            .map(|p| serde_json::json!({"name": p.name, "description": p.description}))
            .collect::<Vec<_>>(),
        "profile_names": config.profile_names(),
        "advanced": runtime.advanced,
    })
}

/// [`settings`] plus what the VPN would run with, for when it's off.
pub fn settings_off(config: &Config, runtime: &Runtime) -> serde_json::Value {
    let a = &runtime.advanced;
    let mut v = settings(config, runtime);
    let extra = serde_json::json!({
        "default": runtime.route.clone().unwrap_or_else(|| config.default.clone()),
        "blocking": runtime.blocking.unwrap_or(config.block.enabled),
        "lists": block_lists(config, runtime).iter()
            .map(|l| serde_json::json!({"name": l, "domains": null}))
            .collect::<Vec<_>>(),
        "kill_switch": a.kill_switch.unwrap_or(config.kill_switch),
        "block_ipv6": a.block_ipv6.unwrap_or(config.block_ipv6),
        "udp": a.udp.unwrap_or(config.udp),
        "off": true,
    });
    for (k, val) in extra.as_object().expect("object") {
        v[k] = val.clone();
    }
    v
}

/// Temporary changes, forgotten on restart.
#[derive(Default)]
struct Pauses {
    /// `Some(None)`: paused until resumed.
    vpn: Option<Option<Instant>>,
    blocking: Option<Option<Instant>>,
    allow: Vec<(String, Instant)>,
}

fn active(p: &Option<Option<Instant>>) -> bool {
    match p {
        None => false,
        Some(None) => true,
        Some(Some(until)) => Instant::now() < *until,
    }
}

fn remaining(p: &Option<Option<Instant>>) -> Option<String> {
    match p {
        Some(None) => Some("until resumed".into()),
        Some(Some(until)) if Instant::now() < *until => Some(format!(
            "for {}",
            human_duration(until.duration_since(Instant::now()).as_secs())
        )),
        _ => None,
    }
}

struct Profile {
    options: Options,
    connector: Option<Connector>,
    error: Option<String>,
}

/// What the config compiles into.
struct Policy {
    rules: Vec<Rule>,
    default: Route,
    needs_owner: bool,
    needs_process: bool,
}

pub struct Daemon {
    pub config: RwLock<Arc<Config>>,
    policy: RwLock<Arc<Policy>>,
    profiles: RwLock<HashMap<String, Arc<Profile>>>,
    filter: RwLock<Arc<Filter>>,
    runtime: Mutex<Runtime>,
    pauses: Mutex<Pauses>,
    events: broadcast::Sender<Event>,
    history: Mutex<VecDeque<Event>>,
    direct_dns: Vec<SocketAddr>,
    bypass: Option<cloak_reqwest::Bypass>,
    /// While above zero, the daemon itself is making requests that pass
    /// through the TUN device (fetching server lists): look out for them.
    own_requests: AtomicUsize,
    pub shutdown: Notify,
    started: Instant,
    counters: Mutex<Counters>,
    /// Decisions made when connections were attempted, for when they're
    /// opened: keyed by the program's address and port.
    decided: Mutex<HashMap<std::net::SocketAddrV4, Decision>>,
}

struct Decision {
    route: Route,
    reason: String,
    owner: Option<Owner>,
    at: Instant,
}

#[derive(Default, Serialize)]
struct Counters {
    connections: u64,
    vpn: u64,
    direct: u64,
    blocked: u64,
    dns_blocked: u64,
    errors: u64,
}

fn compile(config: &Config, runtime: &Runtime) -> Result<Policy, String> {
    let names = config.profile_names();
    for r in &runtime.rules {
        if r.route != DIRECT && r.route != BLOCK && !names.contains(&r.route) {
            return Err(format!("no profile named `{}`", r.route));
        }
    }
    let mut rules: Vec<Rule> = runtime
        .rules
        .iter()
        .enumerate()
        .map(|(i, r)| {
            let mut r = r.clone();
            r.name.get_or_insert_with(|| format!("your rule {}", i + 1));
            Rule::compile(i, &r)
        })
        .collect::<Result<_, _>>()?;
    let n = rules.len();
    for (i, r) in config.rules.iter().enumerate() {
        rules.push(Rule::compile(n + i, r)?);
    }
    let default = Route::parse(runtime.route.as_deref().unwrap_or(&config.default));
    Ok(Policy {
        needs_owner: rules.iter().any(Rule::needs_owner),
        needs_process: rules.iter().any(Rule::needs_process),
        rules,
        default,
    })
}

fn block_lists(config: &Config, runtime: &Runtime) -> Vec<String> {
    let mut lists: Vec<String> = config
        .block
        .lists
        .iter()
        .chain(&runtime.added_lists)
        .filter(|l| !runtime.removed_lists.contains(l))
        .cloned()
        .collect();
    lists.dedup();
    lists
}

impl Daemon {
    /// Checks the configuration and runtime changes and connects the
    /// profiles in use. Server lists are fetched here, before the system's
    /// traffic is redirected.
    pub async fn new(
        config: Config,
        bypass: Option<cloak_reqwest::Bypass>,
    ) -> Result<Arc<Daemon>, String> {
        let runtime = Runtime::load(&config);
        let mut config = config;
        runtime.advanced.apply(&mut config);
        let policy = compile(&config, &runtime)?;
        cloak_policy::blocklist::resolve(&block_lists(&config, &runtime))?;
        let direct_dns = crate::config::parse_servers(&crate::system::direct_dns_servers(&config))?;
        tracing::debug!("direct DNS servers: {direct_dns:?}");
        let (events, _) = broadcast::channel(1024);
        let daemon = Arc::new(Daemon {
            config: RwLock::new(Arc::new(config)),
            policy: RwLock::new(Arc::new(policy)),
            profiles: RwLock::new(HashMap::new()),
            filter: RwLock::new(Arc::new(Filter::default())),
            runtime: Mutex::new(runtime),
            pauses: Mutex::new(Pauses::default()),
            events,
            history: Mutex::new(VecDeque::new()),
            direct_dns,
            bypass,
            own_requests: AtomicUsize::new(0),
            shutdown: Notify::new(),
            started: Instant::now(),
            counters: Mutex::new(Counters::default()),
            decided: Mutex::new(HashMap::new()),
        });
        daemon.connect_profiles(None).await?;
        daemon.load_blocklists(false).await;
        Ok(daemon)
    }

    /// Lets the kill switch pass every connected profile's servers, and
    /// the direct DNS servers.
    pub fn allow_servers(&self) {
        for p in self.profiles.read().unwrap().values() {
            if let Some(c) = &p.connector {
                allow_endpoints(c);
            }
        }
        let dns: Vec<IpAddr> = self.direct_dns.iter().map(|s| s.ip()).collect();
        crate::system::allow(&dns);
    }

    fn config(&self) -> Arc<Config> {
        self.config.read().unwrap().clone()
    }

    /// (Re)builds profiles in use: all of them, or just `only`. A profile
    /// that can't connect is an error at startup, a warning later.
    async fn connect_profiles(&self, only: Option<&[String]>) -> Result<Vec<String>, String> {
        let config = self.config();
        let runtime = self.runtime.lock().unwrap().clone();
        let policy = self.policy.read().unwrap().clone();
        let mut used = config.used_profiles_with(&runtime.rules);
        if let Route::Profile(p) = &policy.default
            && !used.contains(p)
        {
            used.push(p.clone());
        }
        let mut report = Vec::new();
        for name in used {
            if only.is_some_and(|o| !o.contains(&name)) {
                continue;
            }
            let base = match config.profiles.get(&name) {
                Some(table) => {
                    profiles::from_table(table).map_err(|e| format!("profile {name}: {e}"))?
                }
                None if name == crate::config::DEFAULT_PROFILE => Options::new(),
                None => return Err(format!("no profile named `{name}`")),
            };
            let options = match runtime.overrides.get(&name) {
                Some(changes) => profiles::merge(&base, changes),
                None => base,
            };
            self.own_requests.fetch_add(1, Ordering::SeqCst);
            let built = profiles::build(&options, self.bypass.clone()).await;
            if let Ok(connector) = &built {
                allow_endpoints(connector);
            }
            self.own_requests.fetch_sub(1, Ordering::SeqCst);
            let profile = match built {
                Ok(connector) => {
                    report.push(format!("{name}: {}", summary(&connector)));
                    Profile {
                        options,
                        connector: Some(connector),
                        error: None,
                    }
                }
                Err(e) => {
                    if only.is_none() && self.profiles.read().unwrap().is_empty() {
                        return Err(format!("profile {name}: {e}"));
                    }
                    report.push(format!("{name}: {e}"));
                    Profile {
                        options,
                        connector: None,
                        error: Some(e),
                    }
                }
            };
            self.profiles
                .write()
                .unwrap()
                .insert(name, Arc::new(profile));
        }
        Ok(report)
    }

    /// Loads blocklists: from the cache, or (with `download`) fetching what
    /// is missing or old, through a VPN profile when there is one.
    pub async fn load_blocklists(&self, download: bool) -> String {
        let config = self.config();
        // A reload may point it somewhere new: root only trusts its own.
        #[cfg(unix)]
        if let Err(e) = crate::folders::private_dir(&config.block.cache_dir) {
            tracing::warn!("{e}");
            return e;
        }
        let runtime = self.runtime.lock().unwrap().clone();
        let lists =
            cloak_policy::blocklist::resolve(&block_lists(&config, &runtime)).unwrap_or_default();
        let cache = cloak_policy::Cache {
            dir: config.block.cache_dir.join("blocklists"),
            max_age: Duration::from_secs(config.block.refresh_hours.max(1) * 3600),
        };
        let client = if download {
            self.download_client().await
        } else {
            None
        };
        let loaded =
            cloak_policy::blocklist::load(&lists, &cache, client.as_ref().map(Download::client))
                .await;
        drop(client);
        self.own_requests
            .fetch_sub(download as usize, Ordering::SeqCst);
        for w in &loaded.warnings {
            tracing::warn!("{w}");
        }
        let n = loaded.blocklist.len();
        let mut deny = config.block.deny.clone();
        deny.extend(runtime.deny.iter().cloned());
        let mut allow = config.block.allow.clone();
        allow.extend(runtime.allow.iter().cloned());
        *self.filter.write().unwrap() =
            Arc::new(Filter::new(Arc::new(loaded.blocklist), &allow, &deny));
        if loaded.stale > 0 && !download {
            tracing::info!("{} blocklists to download", loaded.stale);
        }
        format!("blocking {n} domains from {} lists", lists.len())
    }

    /// An HTTP client for list downloads: through the first VPN profile, or
    /// direct when none is in use. Counts as an own request until the
    /// caller is done.
    async fn download_client(&self) -> Option<Download> {
        self.own_requests.fetch_add(1, Ordering::SeqCst);
        let connector = self
            .profiles
            .read()
            .unwrap()
            .values()
            .find_map(|p| p.connector.clone());
        match connector {
            Some(c) => c.client().await.ok().map(Download::Vpn),
            None => reqwest::Client::builder()
                .no_proxy()
                .build()
                .ok()
                .map(Download::Direct),
        }
    }

    /// Downloads blocklists now and then, for as long as the daemon runs.
    pub async fn refresh_blocklists(self: Arc<Self>) {
        loop {
            let summary = self.load_blocklists(true).await;
            tracing::info!("{summary}");
            let hours = self.config().block.refresh_hours.max(1);
            tokio::time::sleep(Duration::from_secs(hours * 3600)).await;
        }
    }

    fn blocking_on(&self) -> bool {
        let configured = self.config().block.enabled;
        let enabled = self.runtime.lock().unwrap().blocking.unwrap_or(configured);
        enabled && !active(&self.pauses.lock().unwrap().blocking)
    }

    /// Why `host` is blocked, if it is.
    fn blocked(&self, host: &str) -> Option<String> {
        if !self.blocking_on() {
            return None;
        }
        let host = host.to_ascii_lowercase();
        {
            let mut pauses = self.pauses.lock().unwrap();
            let now = Instant::now();
            pauses.allow.retain(|(_, until)| *until > now);
            if pauses
                .allow
                .iter()
                .any(|(p, _)| cloak_policy::host_matches(p, &host))
            {
                return None;
            }
        }
        self.filter.read().unwrap().check(&host)
    }

    fn emit(&self, event: Event) {
        {
            let mut c = self.counters.lock().unwrap();
            match event.kind.as_str() {
                "dns-block" => c.dns_blocked += 1,
                "block" => c.blocked += 1,
                "error" => c.errors += 1,
                _ => {
                    c.connections += 1;
                    if event.route == DIRECT {
                        c.direct += 1
                    } else {
                        c.vpn += 1
                    }
                }
            }
        }
        let mut history = self.history.lock().unwrap();
        if history.len() == HISTORY {
            history.pop_front();
        }
        history.push_back(event.clone());
        let _ = self.events.send(event);
    }

    /// Where a connection goes, and why.
    fn decide(&self, subject: &Subject) -> (Route, String) {
        if let Some(host) = &subject.host
            && let Some(list) = self.blocked(host)
        {
            return (Route::Block, list);
        }
        let policy = self.policy.read().unwrap().clone();
        let (route, reason) = policy
            .rules
            .iter()
            .find(|r| r.matches(subject))
            .map(|r| (r.route.clone(), r.label.clone()))
            .unwrap_or_else(|| (policy.default.clone(), "default".into()));
        if matches!(route, Route::Profile(_)) && active(&self.pauses.lock().unwrap().vpn) {
            return (Route::Direct, "VPN paused".into());
        }
        (route, reason)
    }

    /// Resolves a name with the direct DNS servers, around the VPN.
    async fn resolve_direct(&self, host: &str) -> io::Result<Vec<Ipv4Addr>> {
        use cloak_reqwest::dns::{Answer, TYPE_A, parse_response, query};
        let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).await?;
        if let Some(bypass) = &self.bypass {
            bypass.apply(&socket, false)?;
        }
        let id: u16 = rand_id();
        let msg = query(id, host, TYPE_A)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "bad host name"))?;
        for server in &self.direct_dns {
            for _ in 0..2 {
                socket.send_to(&msg, server).await?;
                let mut buf = [0u8; 1500];
                let Ok(Ok((n, from))) =
                    tokio::time::timeout(Duration::from_secs(2), socket.recv_from(&mut buf)).await
                else {
                    continue;
                };
                if from != *server {
                    continue;
                }
                match parse_response(&buf[..n], TYPE_A) {
                    Some((rid, Answer::Addresses(addrs))) if rid == id => {
                        let v4: Vec<Ipv4Addr> = addrs
                            .into_iter()
                            .filter_map(|a| match a {
                                IpAddr::V4(v4) => Some(v4),
                                IpAddr::V6(_) => None,
                            })
                            .collect();
                        if !v4.is_empty() {
                            return Ok(v4);
                        }
                    }
                    Some((rid, Answer::NoSuchName | Answer::NoData)) if rid == id => {
                        return Err(io::Error::new(
                            io::ErrorKind::NotFound,
                            format!("{host} doesn't exist"),
                        ));
                    }
                    _ => {}
                }
            }
        }
        Err(io::Error::new(
            io::ErrorKind::TimedOut,
            format!("couldn't resolve {host} directly"),
        ))
    }

    /// An ordinary connection, marked so it goes around the VPN.
    async fn connect_direct(
        &self,
        host: Option<&str>,
        ip: Ipv4Addr,
        port: u16,
    ) -> io::Result<TcpStream> {
        let addrs = match host {
            Some(h) => self.resolve_direct(h).await?,
            None => vec![ip],
        };
        let mut last = io::Error::new(io::ErrorKind::NotFound, "no address");
        for addr in addrs {
            let socket = TcpSocket::new_v4()?;
            if let Some(bypass) = &self.bypass {
                bypass.apply(&socket, false)?;
            }
            crate::system::allow(&[addr.into()]);
            match tokio::time::timeout(CONNECT_TIMEOUT, socket.connect((addr, port).into())).await {
                Ok(Ok(s)) => return Ok(s),
                Ok(Err(e)) => last = e,
                Err(_) => last = io::Error::new(io::ErrorKind::TimedOut, "timed out"),
            }
        }
        Err(last)
    }

    /// Where a new connection goes: looks up its owner if rules or a
    /// monitor need it.
    fn decide_flow(&self, flow: &Flow) -> Decision {
        let policy = self.policy.read().unwrap().clone();
        let own = self.own_requests.load(Ordering::SeqCst) > 0;
        let watching = self.events.receiver_count() > 0;
        let owner: Option<Owner> = if policy.needs_owner || own || watching {
            procinfo::owner(flow.src, flow.dst, policy.needs_process || own || watching)
        } else {
            None
        };
        let (route, reason) = if owner.as_ref().and_then(|o| o.pid) == Some(std::process::id()) {
            (Route::Direct, "cloak-vpn itself".to_string())
        } else {
            let subject = Subject {
                host: flow.host.clone(),
                ip: flow.host.is_none().then_some(*flow.dst.ip()),
                port: flow.dst.port(),
                owner: owner.clone(),
            };
            self.decide(&subject)
        };
        Decision {
            route,
            reason,
            owner,
            at: Instant::now(),
        }
    }

    fn event(flow: &Flow, decision: &Decision) -> Event {
        let owner = decision.owner.as_ref();
        Event {
            time: now_ms(),
            kind: "connect".into(),
            host: flow.target(),
            port: flow.dst.port(),
            route: decision.route.name().to_string(),
            reason: decision.reason.clone(),
            program: owner.and_then(|o| o.program().map(str::to_string)),
            pid: owner.and_then(|o| o.pid),
            user: owner.map(|o| procinfo::user_name(o.uid)),
            ..Default::default()
        }
    }

    /// At the SYN: refuses blocked connections, remembers the rest's route.
    fn accept(&self, flow: &Flow) -> bool {
        let decision = self.decide_flow(flow);
        if decision.route == Route::Block {
            let mut event = Daemon::event(flow, &decision);
            event.kind = "block".into();
            self.emit(event);
            return false;
        }
        let mut decided = self.decided.lock().unwrap();
        // Forget attempts that never completed.
        if decided.len() > 1024 {
            decided.retain(|_, d| d.at.elapsed() < Duration::from_secs(60));
        }
        decided.insert(flow.src, decision);
        true
    }

    async fn handle(self: Arc<Self>, flow: Flow) -> io::Result<Upstream> {
        let host = flow.host.clone();
        let port = flow.dst.port();
        let target = flow.target();
        let decided = self.decided.lock().unwrap().remove(&flow.src);
        let decision = decided.unwrap_or_else(|| self.decide_flow(&flow));
        let mut event = Daemon::event(&flow, &decision);
        let route = decision.route;

        let result = match &route {
            Route::Block => {
                event.kind = "block".into();
                Err(io::Error::new(io::ErrorKind::ConnectionRefused, "blocked"))
            }
            Route::Direct => self
                .connect_direct(host.as_deref(), *flow.dst.ip(), port)
                .await
                .map(Upstream::Tcp),
            Route::Profile(name) => {
                let profile = self.profiles.read().unwrap().get(name).cloned();
                match profile.as_ref().and_then(|p| p.connector.as_ref()) {
                    Some(connector) => match connector.connect_via(&target, port).await {
                        Ok((stream, endpoint)) => {
                            event.via = Some(endpoint.name.clone());
                            event.country = endpoint.country.clone();
                            Ok(Upstream::Vpn(stream))
                        }
                        Err(e) => Err(e),
                    },
                    None => Err(io::Error::new(
                        io::ErrorKind::NotConnected,
                        profile
                            .and_then(|p| p.error.clone())
                            .unwrap_or_else(|| format!("profile {name} isn't connected")),
                    )),
                }
            }
        };
        if let Err(e) = &result
            && event.kind == "connect"
        {
            tracing::debug!("{target}:{port} ({route:?}) failed: {e}");
            event.kind = "error".into();
            event.error = Some(e.to_string());
        }
        self.emit(event);
        result
    }

    /// The control socket.
    pub async fn serve(self: Arc<Self>, mut listener: crate::ipc::Listener) {
        loop {
            let stream = match listener.accept().await {
                Ok(s) => s,
                Err(e) => {
                    tracing::debug!("control: {e}");
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                }
            };
            let daemon = self.clone();
            tokio::spawn(async move {
                if let Err(e) = daemon.client(stream).await {
                    tracing::debug!("control client: {e}");
                }
            });
        }
    }

    async fn client(self: Arc<Self>, stream: impl crate::ipc::Conn) -> io::Result<()> {
        let (read, mut write) = tokio::io::split(stream);
        let mut line = String::new();
        // One request a line, and a request is small: a client can't make
        // the daemon hold more than this.
        BufReader::new(read.take(256 * 1024))
            .read_line(&mut line)
            .await?;
        let request: Request = match serde_json::from_str(&line) {
            Ok(r) => r,
            Err(e) => {
                return send(&mut write, &Response::error(format!("bad request: {e}"))).await;
            }
        };
        if let Request::Monitor { history } = request {
            let mut rx = self.events.subscribe();
            let past: Vec<Event> = {
                let h = self.history.lock().unwrap();
                h.iter()
                    .skip(h.len().saturating_sub(history))
                    .cloned()
                    .collect()
            };
            for e in past {
                send(&mut write, &e).await?;
            }
            loop {
                match rx.recv().await {
                    Ok(e) => send(&mut write, &e).await?,
                    Err(broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(broadcast::error::RecvError::Closed) => return Ok(()),
                }
            }
        }
        let response = self.clone().answer(request).await;
        send(&mut write, &response).await
    }

    /// A lasting change, checked against the configuration, then saved.
    fn change(&self, request: Request) -> Result<String, String> {
        let config = self.config();
        let text = self.runtime.lock().unwrap().change(&config, request)?;
        self.save_runtime()?;
        Ok(text)
    }

    fn save_runtime(&self) -> Result<(), String> {
        self.runtime
            .lock()
            .unwrap()
            .save(&self.config())
            .map_err(|e| format!("couldn't save the change: {e}"))
    }

    pub async fn answer(self: Arc<Self>, request: Request) -> Response {
        match self.clone().answer_inner(request).await {
            Ok(r) => r,
            Err(e) => Response::error(e),
        }
    }

    async fn answer_inner(self: Arc<Self>, request: Request) -> Result<Response, String> {
        Ok(match request {
            Request::Status => self.status(),
            Request::Set {
                profile,
                args,
                route,
            } => {
                if let Some(route) = route {
                    let config = self.config();
                    if route != DIRECT && route != BLOCK && !config.profile_names().contains(&route)
                    {
                        return Err(format!("no profile named `{route}`"));
                    }
                    self.runtime.lock().unwrap().route = Some(route);
                    self.recompile()?;
                }
                let changes = profiles::from_args(&args)?;
                let targets = self.set_targets(profile)?;
                if !changes.is_empty() {
                    // Check before changing anything.
                    for name in &targets {
                        let current = self
                            .profiles
                            .read()
                            .unwrap()
                            .get(name)
                            .map(|p| p.options.clone());
                        profiles::parse(&profiles::merge(&current.unwrap_or_default(), &changes))?;
                    }
                    {
                        let mut rt = self.runtime.lock().unwrap();
                        for name in &targets {
                            let entry = rt.overrides.entry(name.clone()).or_default();
                            entry.extend(changes.clone());
                        }
                    }
                }
                self.save_runtime()?;
                let report = self.connect_profiles(Some(&targets)).await?;
                let default = self.policy.read().unwrap().default.name().to_string();
                Response::ok(format!("default route: {default}\n{}", report.join("\n")))
            }
            Request::Reset { profile } => {
                let targets = self.set_targets(profile.clone())?;
                {
                    let mut rt = self.runtime.lock().unwrap();
                    for t in &targets {
                        rt.overrides.remove(t);
                    }
                    if profile.is_none() {
                        rt.route = None;
                    }
                }
                self.save_runtime()?;
                self.recompile()?;
                let report = self.connect_profiles(Some(&targets)).await?;
                Response::ok(format!(
                    "back to the configured settings\n{}",
                    report.join("\n")
                ))
            }
            Request::Pause { what, seconds } => {
                let until = seconds.map(|s| Instant::now() + Duration::from_secs(s));
                let mut p = self.pauses.lock().unwrap();
                if matches!(what, What::Vpn | What::All) {
                    p.vpn = Some(until);
                }
                if matches!(what, What::Blocking | What::All) {
                    p.blocking = Some(until);
                }
                let span = seconds
                    .map(|s| format!("for {}", human_duration(s)))
                    .unwrap_or("until `cloak-vpn resume`".into());
                Response::ok(match what {
                    What::Vpn => format!(
                        "VPN paused {span}: connections go out directly, from your own address"
                    ),
                    What::Blocking => format!("blocking paused {span}"),
                    What::All => format!("VPN and blocking paused {span}"),
                })
            }
            Request::Resume { what } => {
                let mut p = self.pauses.lock().unwrap();
                if matches!(what, What::Vpn | What::All) {
                    p.vpn = None;
                }
                if matches!(what, What::Blocking | What::All) {
                    p.blocking = None;
                    p.allow.clear();
                }
                Response::ok("resumed")
            }
            Request::BlockOn | Request::BlockOff => {
                let on = matches!(request, Request::BlockOn);
                self.change(request)?;
                if on {
                    self.pauses.lock().unwrap().blocking = None;
                }
                Response::ok(if on { "blocking on" } else { "blocking off" })
            }
            Request::BlockAdd { .. } | Request::BlockRemove { .. } => {
                self.change(request)?;
                Response::ok(self.load_blocklists(true).await)
            }
            Request::BlockRefresh => {
                // Ignore the cache's age: fetch everything again.
                let dir = self.config().block.cache_dir.join("blocklists");
                if let Ok(entries) = std::fs::read_dir(&dir) {
                    for e in entries.flatten() {
                        let _ = filetime_old(&e.path());
                    }
                }
                Response::ok(self.load_blocklists(true).await)
            }
            Request::Allow { hosts, seconds } => {
                let hosts: Vec<String> = hosts
                    .iter()
                    .map(|h| cloak_policy::rules::normalize_pattern(h))
                    .collect();
                match seconds {
                    Some(s) => {
                        let until = Instant::now() + Duration::from_secs(s);
                        let mut p = self.pauses.lock().unwrap();
                        for h in &hosts {
                            p.allow.push((h.clone(), until));
                        }
                        Response::ok(format!(
                            "allowing {} for {}",
                            hosts.join(", "),
                            human_duration(s)
                        ))
                    }
                    None => {
                        let text = self.change(Request::Allow {
                            hosts,
                            seconds: None,
                        })?;
                        self.load_blocklists(false).await;
                        Response::ok(text)
                    }
                }
            }
            Request::Deny { .. } | Request::Unlist { .. } => {
                let text = self.change(request)?;
                self.load_blocklists(false).await;
                Response::ok(text)
            }
            Request::Explain {
                host,
                port,
                program,
                uid,
            } => {
                let ip = host.parse::<Ipv4Addr>().ok();
                let owner = (program.is_some() || uid.is_some()).then(|| Owner {
                    uid: uid.unwrap_or(0),
                    exe: program.clone(),
                    ..Default::default()
                });
                let subject = Subject {
                    host: ip.is_none().then(|| host.clone()),
                    ip,
                    port,
                    owner,
                };
                let (route, reason) = self.decide(&subject);
                let text = match &route {
                    Route::Block => format!("{host}:{port} → blocked ({reason})"),
                    Route::Direct => {
                        format!("{host}:{port} → direct, from your own address ({reason})")
                    }
                    Route::Profile(p) => format!("{host}:{port} → VPN profile `{p}` ({reason})"),
                };
                let mut r = Response::ok(text);
                r.data = serde_json::json!({ "route": route.name(), "reason": reason });
                r
            }
            Request::Reload => {
                let path = crate::config_path();
                let mut config = Config::load(&path)?;
                self.runtime
                    .lock()
                    .unwrap()
                    .advanced
                    .clone()
                    .apply(&mut config);
                let old = self.config();
                if config.network.interface != old.network.interface
                    || config.network.subnet != old.network.subnet
                    || config.network.mark != old.network.mark
                    || config.kill_switch != old.kill_switch
                    || config.block_ipv6 != old.block_ipv6
                    || config.dns.mode != old.dns.mode
                {
                    return Err("network, kill switch and DNS settings changed: restart with `cloak-vpn down && cloak-vpn up`".into());
                }
                *self.config.write().unwrap() = Arc::new(config);
                self.recompile()?;
                self.profiles.write().unwrap().clear();
                let report = self.connect_profiles(None).await?;
                let blocking = self.load_blocklists(true).await;
                Response::ok(format!("reloaded\n{}\n{blocking}", report.join("\n")))
            }
            Request::Rules { .. } => {
                self.change(request)?;
                self.recompile()?;
                // A rule may send things to a profile not connected yet.
                let report = self.connect_profiles(None).await?;
                Response::ok(format!("rules saved\n{}", report.join("\n")))
            }
            Request::Advanced { .. } => Response::ok(self.change(request)?),
            Request::Shutdown => {
                self.shutdown.notify_one();
                Response::ok("stopping")
            }
            Request::Monitor { .. } => unreachable!("streamed"),
        })
    }

    fn recompile(&self) -> Result<(), String> {
        let rt = self.runtime.lock().unwrap().clone();
        let policy = compile(&self.config(), &rt)?;
        *self.policy.write().unwrap() = Arc::new(policy);
        Ok(())
    }

    /// The profiles a `set` or `reset` changes: the one named, else all in use.
    fn set_targets(&self, profile: Option<String>) -> Result<Vec<String>, String> {
        let config = self.config();
        match profile {
            Some(p) if config.profile_names().contains(&p) => Ok(vec![p]),
            Some(p) => Err(format!(
                "no profile named `{p}` (profiles: {})",
                config.profile_names().join(", ")
            )),
            None => {
                let rules = self.runtime.lock().unwrap().rules.clone();
                let mut used = config.used_profiles_with(&rules);
                if let Route::Profile(p) = &self.policy.read().unwrap().default
                    && !used.contains(p)
                {
                    used.push(p.clone());
                }
                if used.is_empty() {
                    Ok(config.profile_names())
                } else {
                    Ok(used)
                }
            }
        }
    }

    fn status(&self) -> Response {
        let config = self.config();
        let policy = self.policy.read().unwrap().clone();
        let pauses = self.pauses.lock().unwrap();
        let vpn_pause = remaining(&pauses.vpn);
        let block_pause = remaining(&pauses.blocking);
        drop(pauses);
        let runtime = self.runtime.lock().unwrap().clone();
        let blocking_enabled = runtime.blocking.unwrap_or(config.block.enabled);
        let filter = self.filter.read().unwrap().clone();
        let lists: Vec<serde_json::Value> = filter
            .lists
            .lists()
            .map(|(l, n)| serde_json::json!({"name": l, "domains": n}))
            .collect();
        let mut profiles: Vec<serde_json::Value> = Vec::new();
        let mut names: Vec<String> = self.profiles.read().unwrap().keys().cloned().collect();
        names.sort();
        for name in &names {
            let p = self
                .profiles
                .read()
                .unwrap()
                .get(name)
                .cloned()
                .expect("listed");
            let (endpoints, countries) = match &p.connector {
                Some(c) => {
                    let mut countries: Vec<String> = c
                        .endpoints()
                        .iter()
                        .filter_map(|e| e.country.clone())
                        .collect();
                    countries.sort();
                    countries.dedup();
                    (c.endpoints().len(), countries)
                }
                None => (0, Vec::new()),
            };
            profiles.push(serde_json::json!({
                "name": name,
                "endpoints": endpoints,
                "countries": countries,
                "options": profiles::to_args(&p.options),
                "error": p.error,
            }));
        }
        let counters = serde_json::to_value(&*self.counters.lock().unwrap()).unwrap_or_default();
        let data = serde_json::json!({
            "uptime": self.started.elapsed().as_secs(),
            "default": policy.default.name(),
            "rules": policy.rules.len(),
            "vpn_paused": vpn_pause,
            "blocking": blocking_enabled,
            "blocking_paused": block_pause,
            "blocked_domains": filter.lists.len(),
            "lists": lists,
            "profiles": profiles,
            "counters": counters,
            "kill_switch": config.kill_switch,
            "interface": config.network.interface,
            "block_ipv6": config.block_ipv6,
            "udp": config.udp,
            // Where the system's DNS should point while it's up, and which
            // version is running: for `cloak doctor`.
            "dns_server": config.network.gateway().to_string(),
            "version": env!("CARGO_PKG_VERSION"),
        });
        let mut data = data;
        // For settings screens (`rules` there is the list, not the count).
        for (k, v) in settings(&config, &runtime).as_object().expect("object") {
            data[k] = v.clone();
        }
        // So the desktop app can keep a copy to start with next time.
        data["runtime"] = serde_json::to_value(&runtime).unwrap_or_default();
        let mut text = format!(
            "cloak-vpn up for {}; unmatched connections go to: {}{}\n",
            human_duration(self.started.elapsed().as_secs()),
            policy.default.name(),
            if policy.rules.is_empty() {
                String::new()
            } else {
                format!(" ({} rules)", policy.rules.len())
            },
        );
        if let Some(p) = &vpn_pause {
            text += &format!("VPN PAUSED {p}: traffic goes out directly\n");
        }
        for p in &profiles {
            match p["error"].as_str() {
                Some(e) => {
                    text += &format!(
                        "profile {}: NOT CONNECTED: {e}\n",
                        p["name"].as_str().unwrap_or("")
                    )
                }
                None => {
                    text += &format!(
                        "profile {}: {} servers in {}\n",
                        p["name"].as_str().unwrap_or(""),
                        p["endpoints"],
                        p["countries"]
                            .as_array()
                            .map(|c| c
                                .iter()
                                .filter_map(|x| x.as_str())
                                .collect::<Vec<_>>()
                                .join(", "))
                            .unwrap_or_default()
                    )
                }
            }
        }
        text += &match (blocking_enabled, &block_pause) {
            (false, _) => "blocking: off\n".to_string(),
            (true, Some(p)) => format!("blocking: PAUSED {p}\n"),
            (true, None) => format!(
                "blocking: {} domains ({})\n",
                filter.lists.len(),
                filter
                    .lists
                    .lists()
                    .map(|(l, _)| l.to_string())
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        };
        let c = &data["counters"];
        text += &format!(
            "connections: {} through the VPN, {} direct, {} blocked, {} lookups blocked, {} failed\n",
            c["vpn"], c["direct"], c["blocked"], c["dns_blocked"], c["errors"]
        );
        Response {
            ok: true,
            text,
            data,
        }
    }
}

/// Makes a cached file look old, so the next load fetches it again.
fn filetime_old(path: &std::path::Path) -> io::Result<()> {
    let f = std::fs::File::options().write(true).open(path)?;
    f.set_modified(SystemTime::UNIX_EPOCH)
}

/// The client blocklists are downloaded with.
enum Download {
    Vpn(cloak_reqwest::Client),
    Direct(reqwest::Client),
}

impl Download {
    fn client(&self) -> &reqwest::Client {
        match self {
            Download::Vpn(c) => c,
            Download::Direct(c) => c,
        }
    }
}

fn summary(c: &Connector) -> String {
    let mut countries: Vec<String> = c
        .endpoints()
        .iter()
        .filter_map(|e| e.country.clone())
        .collect();
    countries.sort();
    countries.dedup();
    format!(
        "{} servers in {}",
        c.endpoints().len(),
        countries.join(", ")
    )
}

/// Lets the kill switch pass a profile's VPN servers (where it can't tell
/// cloak's own packets apart).
fn allow_endpoints(connector: &Connector) {
    let addrs: Vec<IpAddr> = connector
        .endpoints()
        .iter()
        .map(|e| e.wireguard.remote().ip())
        .collect();
    crate::system::allow(&addrs);
}

fn rand_id() -> u16 {
    rand::random()
}

async fn send<T: Serialize>(
    w: &mut (impl tokio::io::AsyncWrite + Unpin),
    value: &T,
) -> io::Result<()> {
    let mut line = serde_json::to_string(value).expect("serializable");
    line.push('\n');
    w.write_all(line.as_bytes()).await
}

/// The stack's handler.
pub struct Net(pub Arc<Daemon>);

impl Handler for Net {
    fn connect(&self, flow: Flow) -> BoxFuture<io::Result<Upstream>> {
        Box::pin(self.0.clone().handle(flow))
    }

    fn accept(&self, flow: &Flow) -> bool {
        self.0.accept(flow)
    }

    fn dns(&self, name: &str) -> DnsVerdict {
        match self.0.blocked(name) {
            Some(list) => {
                self.0.emit(Event {
                    time: now_ms(),
                    kind: "dns-block".into(),
                    host: name.to_string(),
                    route: BLOCK.into(),
                    reason: list,
                    ..Default::default()
                });
                DnsVerdict::Block
            }
            None => DnsVerdict::Answer,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn first_match(p: &Policy, host: &str) -> String {
        let s = Subject {
            host: Some(host.into()),
            ip: None,
            port: 443,
            owner: None,
        };
        p.rules
            .iter()
            .find(|r| r.matches(&s))
            .map(|r| r.label.clone())
            .unwrap_or_default()
    }

    #[test]
    fn rules_from_the_app_come_first_and_are_checked() {
        let config = Config::parse(
            "[[rule]]\nname = \"from the file\"\nhosts = [\"example.com\"]\nroute = \"direct\"\n",
        )
        .unwrap();
        let mut rt = Runtime {
            rules: vec![cloak_policy::RuleConfig {
                hosts: vec!["example.com".into()],
                route: "block".into(),
                ..Default::default()
            }],
            ..Default::default()
        };
        let p = compile(&config, &rt).unwrap();
        assert_eq!(first_match(&p, "www.example.com"), "your rule 1");
        assert_eq!(p.rules.len(), 2);
        rt.rules[0].route = "nowhere".into();
        assert!(compile(&config, &rt).is_err());
    }

    #[test]
    fn advanced_settings_go_over_the_file() {
        let mut config = Config::parse("kill_switch = true\n").unwrap();
        let a = Advanced {
            kill_switch: Some(false),
            block_ipv6: None,
            udp: Some(crate::config::Udp::Direct),
        };
        a.apply(&mut config);
        assert!(!config.kill_switch);
        assert!(config.block_ipv6);
        assert_eq!(config.udp, crate::config::Udp::Direct);
        let json = serde_json::to_string(&Runtime {
            advanced: a.clone(),
            ..Default::default()
        })
        .unwrap();
        let back: Runtime = serde_json::from_str(&json).unwrap();
        assert_eq!(back.advanced, a);
    }

    #[test]
    fn changes_while_off_are_checked_and_shown() {
        let config =
            Config::parse("[block]\nlists = [\"ads\"]\ndeny = [\"file.example\"]\n").unwrap();
        let mut rt = Runtime::default();
        rt.change(
            &config,
            Request::Deny {
                hosts: vec!["Tracker.Example".into()],
            },
        )
        .unwrap();
        assert_eq!(rt.deny, ["tracker.example"]);
        // Allowing a denied host moves it.
        rt.change(
            &config,
            Request::Allow {
                hosts: vec!["tracker.example".into()],
                seconds: None,
            },
        )
        .unwrap();
        assert!(rt.deny.is_empty());
        assert_eq!(rt.allow, ["tracker.example"]);
        rt.change(
            &config,
            Request::BlockRemove {
                lists: vec!["ads".into()],
            },
        )
        .unwrap();
        rt.change(
            &config,
            Request::BlockAdd {
                lists: vec!["threats".into()],
            },
        )
        .unwrap();
        for list in ["/etc/shadow", "./x.txt", "http://lists.example/x"] {
            assert!(
                rt.change(
                    &config,
                    Request::BlockAdd {
                        lists: vec![list.into()]
                    }
                )
                .is_err(),
                "{list}"
            );
        }
        assert!(
            rt.change(
                &config,
                Request::BlockAdd {
                    lists: vec!["no-such-list".into()]
                }
            )
            .is_err()
        );
        // A rule to a profile that doesn't exist is refused, and nothing changes.
        let bad = cloak_policy::RuleConfig {
            hosts: vec!["x.example".into()],
            route: "nowhere".into(),
            ..Default::default()
        };
        assert!(
            rt.change(&config, Request::Rules { rules: vec![bad] })
                .is_err()
        );
        assert!(rt.rules.is_empty());
        rt.change(
            &config,
            Request::Advanced {
                kill_switch: Some(false),
                block_ipv6: None,
                udp: None,
            },
        )
        .unwrap();
        // Temporary things need it running.
        assert!(
            rt.change(
                &config,
                Request::Allow {
                    hosts: vec!["a.example".into()],
                    seconds: Some(60)
                }
            )
            .is_err()
        );

        let v = settings_off(&config, &rt);
        assert_eq!(v["off"], true);
        assert_eq!(v["kill_switch"], false);
        assert_eq!(v["config_deny"][0], "file.example");
        let lists: Vec<&str> = v["lists"]
            .as_array()
            .unwrap()
            .iter()
            .map(|l| l["name"].as_str().unwrap())
            .collect();
        assert_eq!(lists, ["threats"]);

        // What the app hands to `up --runtime`.
        let dir = std::env::temp_dir().join(format!("cloak-rt-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("changes.json");
        rt.write(&file).unwrap();
        let back = Runtime::read(&file).unwrap();
        assert_eq!(back.allow, rt.allow);
        assert_eq!(back.advanced, rt.advanced);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
