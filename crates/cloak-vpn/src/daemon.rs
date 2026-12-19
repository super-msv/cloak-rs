//! The running VPN: decides where each connection goes, carries it there,
//! and answers the control socket.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime};

use cloak_netstack::{BoxFuture, DnsVerdict, Flow, Handler, Upstream};
use cloak_policy::rules::{BLOCK, DIRECT};
use cloak_policy::{Filter, Owner, Route, Rule, Subject};
use cloak_reqwest::Connector;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpSocket, TcpStream};
use tokio::sync::{Notify, broadcast};

use crate::config::Config;
use crate::control::{Event, Request, Response, What, human_duration, now_ms};
use crate::procinfo;
use crate::profiles::{self, Options};
use crate::system::Allowed;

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
    /// Apps added with `cloak-vpn app` (or the desktop app), tried before
    /// any rule.
    pub apps: Vec<cloak_policy::AppConfig>,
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
        self.write_for(&Runtime::path(config), config.control_group.as_deref())
    }

    /// Reads a file written by [`Runtime::write`] (`up --runtime`): it's
    /// encrypted with the VPN's key, which the VPN is handed with it. One
    /// in plaintext (from before) is read as it is.
    pub fn read(path: &std::path::Path) -> Result<Runtime, String> {
        let bytes = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
        let bytes = if cloak_reqwest::vault::is_sealed(&bytes) {
            cloak_reqwest::vault::read(path).map_err(|e| format!("{}: {e}", path.display()))?
        } else {
            bytes
        };
        serde_json::from_slice(&bytes).map_err(|e| format!("{}: {e}", path.display()))
    }

    /// Writes them for `up --runtime`, encrypted in the vault (in the
    /// settings folder, with the VPN's key: see
    /// [`cloak_reqwest::vault::cover::VPN_CHANGES`]).
    pub fn write(&self, path: &std::path::Path) -> io::Result<()> {
        let bytes = serde_json::to_vec_pretty(self).expect("serializable");
        cloak_reqwest::vault::write(path, &bytes)
    }

    /// The same, readable by `group` too (they name sites you allowed and
    /// blocked).
    fn write_for(&self, path: &std::path::Path, group: Option<&str>) -> io::Result<()> {
        let bytes = serde_json::to_vec_pretty(self).expect("serializable");
        #[cfg(unix)]
        return crate::folders::write_private(path, &bytes, group).map_err(io::Error::other);
        #[cfg(not(unix))]
        {
            let _ = group;
            let tmp = path.with_extension("tmp");
            std::fs::write(&tmp, bytes)?;
            std::fs::rename(tmp, path)
        }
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
        for changes in self.overrides.values() {
            profiles::check_settable(changes, &config.env_dir)?;
        }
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
            Request::App { mut app } => {
                // The binary's hash as the VPN reads it, where it can: what
                // a direct app must still be to go direct.
                if let Some(path) = app.path.clone() {
                    match crate::apps::file_hash(std::path::Path::new(&path)) {
                        Ok(h) => app.sha256 = Some(h),
                        Err(e) if app.sha256.is_none() && app.id.is_none() => {
                            return Err(format!("{path}: {e}"));
                        }
                        Err(_) => {}
                    }
                }
                let route = app.route.clone();
                if route != DIRECT && route != BLOCK && !config.profile_names().contains(&route) {
                    return Err(format!(
                        "no profile named `{route}` (profiles: {})",
                        config.profile_names().join(", ")
                    ));
                }
                app.validate()?;
                let text = format!("{}: {}", app.name, crate::apps::route_words(&route));
                crate::apps::upsert(&mut self.apps, app);
                text
            }
            Request::AppRemove { ref name } => {
                if !self.apps.iter().any(|a| a.name == *name) {
                    return Err(if config.apps.iter().any(|a| a.name == *name) {
                        format!("`{name}` is in the config file: take it out there")
                    } else {
                        format!("no app named `{name}` (`cloak vpn app list`)")
                    });
                }
                self.apps.retain(|a| a.name != *name);
                format!("{name}: back to the rules and the default route")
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
        "apps": app_list(config, runtime),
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
pub struct Policy {
    rules: Vec<Rule>,
    default: Route,
    needs_owner: bool,
    needs_process: bool,
    /// Some app rule needs executables' hashes.
    needs_hash: bool,
    /// There are app rules, so processes' app ids are looked up.
    has_apps: bool,
}

impl Policy {
    /// Where a connection goes by the rules (blocklists aside), and why;
    /// `vpn_paused`: what would go through the VPN goes out directly.
    pub fn route(&self, subject: &Subject, vpn_paused: bool) -> (Route, String) {
        let (route, reason) = self
            .rules
            .iter()
            .find(|r| r.matches(subject))
            .map(|r| (r.route.clone(), r.label.clone()))
            .unwrap_or_else(|| (self.default.clone(), "default".into()));
        if matches!(route, Route::Profile(_)) && vpn_paused {
            return (Route::Direct, "VPN paused".into());
        }
        (route, reason)
    }

    /// Whether matching needs executables' hashes.
    pub fn needs_hash(&self) -> bool {
        self.needs_hash
    }
}

/// Every app and where it goes: the ones added at runtime, then the config
/// file's, each with whether it runs now and whether its binary changed
/// since it was added (a direct app then goes through the VPN instead).
pub fn app_list(config: &Config, runtime: &Runtime) -> serde_json::Value {
    let running = crate::apps::running();
    let entries = runtime
        .apps
        .iter()
        .map(|a| (a, "yours"))
        .chain(config.apps.iter().map(|a| (a, "config")));
    serde_json::Value::Array(
        entries
            .map(|(a, source)| {
                let changed = match (&a.path, &a.sha256) {
                    (Some(p), Some(h)) => crate::apps::cached_hash(std::path::Path::new(p))
                        .is_some_and(|now| !now.eq_ignore_ascii_case(h)),
                    _ => false,
                };
                let processes: usize = running
                    .iter()
                    .filter(|r| {
                        a.path.as_deref() == Some(r.path.as_str())
                            || (a.id.is_some() && a.id == r.id)
                    })
                    .map(|r| r.processes)
                    .sum();
                serde_json::json!({
                    "name": a.name,
                    "route": a.route,
                    "path": a.path,
                    "id": a.id,
                    "sha256": a.sha256,
                    "source": source,
                    "changed": changed,
                    "running": processes,
                })
            })
            .collect(),
    )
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
    /// How providers' APIs are reached before a tunnel is up: around the
    /// VPN route and the kill switch, with the direct DNS servers.
    bootstrap: Option<cloak_reqwest::Bootstrap>,
    pub shutdown: Notify,
    started: Instant,
    counters: Mutex<Counters>,
    /// Decisions made when connections were attempted, for when they're
    /// opened: keyed by the program's address and port.
    decided: Mutex<HashMap<std::net::SocketAddrV4, Decision>>,
    /// Blocklists are due but weren't downloaded: no VPN profile was
    /// connected to fetch them through.
    lists_waiting: Mutex<bool>,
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

/// The config file and the changes made at runtime as one policy: apps
/// first (blocked ones, then the rest; yours, then the file's), then rules
/// (yours, then the file's), then the default route.
pub fn compile(config: &Config, runtime: &Runtime) -> Result<Policy, String> {
    let names = config.profile_names();
    let routes = runtime
        .rules
        .iter()
        .map(|r| &r.route)
        .chain(runtime.apps.iter().map(|a| &a.route));
    for route in routes {
        if route != DIRECT && route != BLOCK && !names.contains(route) {
            return Err(format!("no profile named `{route}`"));
        }
    }
    // Blocked apps first: one that's also listed (say, by another path)
    // with another route still never gets out.
    let (blocked, others): (Vec<_>, Vec<_>) = runtime
        .apps
        .iter()
        .chain(&config.apps)
        .partition(|a| a.route == BLOCK);
    let mut rules: Vec<Rule> = blocked
        .into_iter()
        .chain(others)
        .map(Rule::from_app)
        .collect::<Result<_, _>>()?;
    let apps = rules.len();
    for (i, r) in runtime.rules.iter().enumerate() {
        let mut r = r.clone();
        r.name.get_or_insert_with(|| format!("your rule {}", i + 1));
        rules.push(Rule::compile(i, &r)?);
    }
    let n = runtime.rules.len();
    for (i, r) in config.rules.iter().enumerate() {
        rules.push(Rule::compile(n + i, r)?);
    }
    let default = Route::parse(runtime.route.as_deref().unwrap_or(&config.default));
    Ok(Policy {
        needs_owner: rules.iter().any(Rule::needs_owner),
        needs_process: rules.iter().any(Rule::needs_process),
        needs_hash: rules.iter().any(Rule::needs_hash),
        has_apps: apps > 0,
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
        // Where the kill switch passes exact addresses (macOS), each one
        // cloak's own requests reach is added just before.
        let lookups = config.dns.bootstrap()?;
        tracing::debug!("cloak's own lookups: {}", lookups.describe());
        let bootstrap = bypass.as_ref().map(|b| {
            cloak_reqwest::Bootstrap::new(Some(b.clone()), direct_dns.clone())
                .lookups(lookups.clone())
                .before_connect(|addr, tcp| crate::system::allow(&[Allowed { tcp, addr }]))
        });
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
            bootstrap,
            shutdown: Notify::new(),
            started: Instant::now(),
            counters: Mutex::new(Counters::default()),
            decided: Mutex::new(HashMap::new()),
            lists_waiting: Mutex::new(false),
        });
        daemon.connect_profiles(None).await?;
        daemon.load_blocklists(false).await;
        Ok(daemon)
    }

    /// Lets the kill switch pass every connected profile's servers and the
    /// direct DNS servers, and no longer what else it let through before
    /// (servers dropped on reconnecting, direct connections).
    pub fn allow_servers(&self) {
        let mut entries: Vec<Allowed> = self
            .profiles
            .read()
            .unwrap()
            .values()
            .filter_map(|p| p.connector.as_ref())
            .flat_map(endpoints_to_allow)
            .collect();
        entries.extend(self.direct_dns.iter().map(|s| Allowed::udp(*s)));
        crate::system::allow_exactly(&entries);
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
        let mut used = config.used_profiles_with(&runtime.rules, &runtime.apps);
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
            // Once a tunnel is up, providers are asked through it (this
            // profile's own, else another's), never around the VPN.
            let through = {
                let profiles = self.profiles.read().unwrap();
                profiles
                    .get(&name)
                    .and_then(|p| p.connector.clone())
                    .or_else(|| profiles.values().find_map(|p| p.connector.clone()))
            };
            let tunnelled = through.is_some();
            let built = profiles::build(
                &options,
                self.bypass.clone(),
                self.bootstrap.clone(),
                through,
                &config.dns.bootstrap()?,
            )
            .await
            .map_err(|e| {
                if tunnelled {
                    format!(
                        "{e} (the provider was asked through the VPN; if the VPN itself is \
                         what's failing, restart it with `cloak down`, then `cloak up`)"
                    )
                } else {
                    e
                }
            });
            if let Ok(connector) = &built {
                crate::system::allow(&endpoints_to_allow(connector));
            }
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
        self.allow_servers();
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
            self.download_client(&config).await
        } else {
            Err(String::new())
        };
        let loaded = cloak_policy::blocklist::load(
            &lists,
            &cache,
            client.as_ref().ok().map(Download::client),
        )
        .await;
        let held_back = match &client {
            Err(e) if !e.is_empty() && loaded.stale > 0 => Some(e.clone()),
            _ => None,
        };
        drop(client);
        for w in &loaded.warnings {
            tracing::warn!("{w}");
        }
        if let Some(e) = &held_back {
            tracing::warn!("{e}");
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
        *self.lists_waiting.lock().unwrap() = held_back.is_some();
        let summary = format!("blocking {n} domains from {} lists", lists.len());
        match held_back {
            Some(e) => format!("{summary}\n{e}"),
            None => summary,
        }
    }

    /// An HTTP client for list downloads: through the first connected VPN
    /// profile; directly (around the VPN, as cloak's own requests go) only
    /// when `[block] download_direct` says so.
    async fn download_client(&self, config: &Config) -> Result<Download, String> {
        let connector = self
            .profiles
            .read()
            .unwrap()
            .values()
            .find_map(|p| p.connector.clone());
        let in_use = !self.profiles.read().unwrap().is_empty();
        download_route(connector.is_some(), in_use, config.block.download_direct)?;
        match connector {
            Some(c) => c
                .client()
                .await
                .map(Download::Vpn)
                .map_err(|e| format!("blocklists not downloaded: {e}")),
            None => {
                let fetch = match &self.bootstrap {
                    Some(b) => cloak_reqwest::provider::Fetch::bootstrapped(b, None).await,
                    None => cloak_reqwest::provider::Fetch::direct_with(
                        None,
                        &config
                            .dns
                            .bootstrap()
                            .map_err(|e| format!("blocklists: {e}"))?,
                    ),
                };
                fetch
                    .map(Download::Direct)
                    .map_err(|e| format!("blocklists not downloaded: {e}"))
            }
        }
    }

    /// Downloads blocklists now and then, for as long as the daemon runs;
    /// while they wait for a VPN profile to connect, every few minutes.
    pub async fn refresh_blocklists(self: Arc<Self>) {
        loop {
            let summary = self.load_blocklists(true).await;
            tracing::info!("{summary}");
            let wait = if *self.lists_waiting.lock().unwrap() {
                Duration::from_secs(300)
            } else {
                Duration::from_secs(self.config().block.refresh_hours.max(1) * 3600)
            };
            tokio::time::sleep(wait).await;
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
        policy.route(subject, active(&self.pauses.lock().unwrap().vpn))
    }

    /// Resolves a name with the direct DNS servers, around the VPN: for a
    /// connection routed directly (your choice), so its name is looked up
    /// the way the system would, plain DNS.
    async fn resolve_direct(&self, host: &str) -> io::Result<Vec<Ipv4Addr>> {
        cloak_reqwest::Bootstrap::new(self.bypass.clone(), self.direct_dns.clone())
            .lookups(cloak_reqwest::doh::BootstrapDns::System)
            .resolve(host)
            .await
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
            crate::system::allow(&[Allowed::tcp((addr, port).into())]);
            match tokio::time::timeout(CONNECT_TIMEOUT, socket.connect((addr, port).into())).await {
                Ok(Ok(s)) => return Ok(s),
                Ok(Err(e)) => last = e,
                Err(_) => last = io::Error::new(io::ErrorKind::TimedOut, "timed out"),
            }
        }
        Err(last)
    }

    /// Where a new connection goes: looks up its owner if rules or a
    /// monitor need it. cloak's own requests don't come here (they go
    /// around the VPN or through a tunnel); one that did would follow the
    /// rules like any program's, never go out directly on its own.
    fn decide_flow(&self, flow: &Flow) -> Decision {
        let policy = self.policy.read().unwrap().clone();
        let watching = self.events.receiver_count() > 0;
        let mut owner: Option<Owner> = if policy.needs_owner || watching {
            procinfo::owner(flow.src, flow.dst, policy.needs_process || watching)
        } else {
            None
        };
        if let Some(o) = owner.as_mut()
            && (policy.has_apps || watching)
        {
            crate::apps::complete(o, policy.needs_hash);
        }
        let subject = Subject {
            host: flow.host.clone(),
            ip: flow.host.is_none().then_some(*flow.dst.ip()),
            port: flow.dst.port(),
            owner: owner.clone(),
        };
        let (route, reason) = self.decide(&subject);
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
            app: owner.and_then(|o| o.app_id.clone()),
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
                    profiles::check_settable(&changes, &self.config().env_dir)?;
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
                let owner = (program.is_some() || uid.is_some()).then(|| {
                    let mut o = Owner {
                        uid: uid.unwrap_or(0),
                        exe: program.clone(),
                        ..Default::default()
                    };
                    // A path: what app rules know it by (its hash, its
                    // bundle), as for a running program.
                    if let Some(p) = program.as_deref().filter(|p| p.contains(['/', '\\'])) {
                        o.sha256 = crate::apps::cached_hash(std::path::Path::new(p));
                        o.app_id = crate::apps::app_id(None, Some(p), None);
                    }
                    o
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
            Request::App { .. } | Request::AppRemove { .. } => {
                let text = self.change(request)?;
                self.recompile()?;
                let report = self.connect_profiles(None).await?;
                Response::ok(
                    std::iter::once(text)
                        .chain(report)
                        .collect::<Vec<_>>()
                        .join("\n"),
                )
            }
            Request::Apps => {
                let config = self.config();
                let runtime = self.runtime.lock().unwrap().clone();
                let list = app_list(&config, &runtime);
                let mut r = Response::ok(apps_text(&list));
                r.data = list;
                r
            }
            Request::Leaks => {
                let config = self.config();
                let mut r = Response::ok("");
                r.data = serde_json::json!({
                    "firewall": crate::system::firewall_check(&config),
                    "direct_dns": self.direct_dns.iter().map(|s| s.ip().to_string()).collect::<Vec<_>>(),
                    "pid": std::process::id(),
                    "kill_switch": config.kill_switch,
                    "block_ipv6": config.block_ipv6,
                    "udp": config.udp,
                    "direct_stun": config.direct_stun,
                    "interface": config.network.interface,
                    "mark": config.network.mark,
                });
                r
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
                let (rules, apps) = {
                    let rt = self.runtime.lock().unwrap();
                    (rt.rules.clone(), rt.apps.clone())
                };
                let mut used = config.used_profiles_with(&rules, &apps);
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
            let quantum = p
                .connector
                .as_ref()
                .is_some_and(|c| c.is_quantum_resistant());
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
                "post_quantum": quantum,
                "options": profiles::to_args(&p.options),
                "error": p.error,
            }));
        }
        let counters = serde_json::to_value(&*self.counters.lock().unwrap()).unwrap_or_default();
        let data = serde_json::json!({
            "uptime": self.started.elapsed().as_secs(),
            "default": policy.default.name(),
            "rules": policy.rules.len(),
            // Rules (apps' too) that send something around the VPN: with
            // any, the VPN doesn't cover everything (cloak-code asks).
            "direct_rules": policy
                .rules
                .iter()
                .filter(|r| matches!(r.route, Route::Direct))
                .count(),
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
            "direct_stun": config.direct_stun,
            "bootstrap_dns": config
                .dns
                .bootstrap()
                .map(|b| b.describe())
                .unwrap_or_default(),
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
                        "profile {}: {} servers in {}{}\n",
                        p["name"].as_str().unwrap_or(""),
                        p["endpoints"],
                        p["countries"]
                            .as_array()
                            .map(|c| c
                                .iter()
                                .filter_map(|x| x.as_str())
                                .collect::<Vec<_>>()
                                .join(", "))
                            .unwrap_or_default(),
                        if p["post_quantum"] == true {
                            "; post-quantum (ML-KEM-1024)"
                        } else {
                            ""
                        }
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
        text += &format!(
            "cloak's own lookups before the VPN is up: {}\n",
            data["bootstrap_dns"].as_str().unwrap_or("")
        );
        if let Some(apps) = data["apps"].as_array().filter(|a| !a.is_empty()) {
            text += &format!(
                "apps: {}\n",
                apps.iter()
                    .map(|a| format!(
                        "{} → {}",
                        a["name"].as_str().unwrap_or("?"),
                        match a["route"].as_str().unwrap_or("?") {
                            DIRECT => "DIRECT",
                            BLOCK => "blocked",
                            p => p,
                        }
                    ))
                    .collect::<Vec<_>>()
                    .join(", ")
            );
        }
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

/// [`app_list`] in words, one app a line.
pub fn apps_text(list: &serde_json::Value) -> String {
    let apps = list.as_array().map(Vec::as_slice).unwrap_or_default();
    if apps.is_empty() {
        return "no apps of yours yet: e.g. `cloak vpn app firefox --profile ch`, \
                `--block`, or `--direct` (around the VPN)\n"
            .into();
    }
    apps.iter()
        .map(|a| {
            let s = |k: &str| a[k].as_str().unwrap_or("");
            let mut line = format!("{:<16} {}", s("name"), crate::apps::route_words(s("route")));
            let what = [s("id"), s("path")]
                .into_iter()
                .filter(|v| !v.is_empty())
                .collect::<Vec<_>>()
                .join(", ");
            if !what.is_empty() {
                line += &format!(" [{what}]");
            }
            if a["changed"].as_bool() == Some(true) {
                line += if s("route") == DIRECT {
                    " (CHANGED since you added it: it goes through the VPN until you add it again)"
                } else {
                    " (changed since you added it)"
                };
            }
            if s("source") == "config" {
                line += " (config file)";
            }
            line + "\n"
        })
        .collect()
}

/// Makes a cached file look old, so the next load fetches it again.
fn filetime_old(path: &std::path::Path) -> io::Result<()> {
    let f = std::fs::File::options().write(true).open(path)?;
    f.set_modified(SystemTime::UNIX_EPOCH)
}

/// Whether blocklists may be downloaded: through a connected profile, or
/// directly when `direct` (`[block] download_direct`) allows it. Never
/// directly otherwise; the error says why and how to allow it. `in_use`:
/// some profile is in use (it may connect later).
fn download_route(connected: bool, in_use: bool, direct: bool) -> Result<(), String> {
    if connected || direct {
        return Ok(());
    }
    let why = if in_use {
        "no VPN profile is connected yet to fetch them through (tried again in 5 minutes)"
    } else {
        "no VPN profile is in use to fetch them through"
    };
    Err(format!(
        "blocklists not downloaded: {why}. To download them from your own address, around \
         the VPN, set `download_direct = true` under [block] in vpn.toml."
    ))
}

/// The client blocklists are downloaded with.
enum Download {
    Vpn(cloak_reqwest::Client),
    Direct(cloak_reqwest::provider::Fetch),
}

impl Download {
    fn client(&self) -> &reqwest::Client {
        match self {
            Download::Vpn(c) => c,
            Download::Direct(f) => f.http(),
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
        "{} servers in {}{}",
        c.endpoints().len(),
        countries.join(", "),
        if c.is_quantum_resistant() {
            "; post-quantum (ML-KEM-1024)"
        } else {
            ""
        }
    )
}

/// What the kill switch must pass for a profile's VPN servers (where it
/// can't tell cloak's own packets apart): WireGuard's UDP, or TCP when
/// it's wrapped in TCP.
fn endpoints_to_allow(connector: &Connector) -> Vec<Allowed> {
    connector
        .endpoints()
        .iter()
        .map(|e| {
            let wg = &e.wireguard;
            match wg.obfuscation {
                cloak_reqwest::Obfuscation::None => Allowed::udp(wg.remote()),
                _ => Allowed::tcp(wg.remote()),
            }
        })
        .collect()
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
        // The system VPN doesn't reach onion services (only `--tor` does):
        // "no such name", never a lookup through the VPN.
        if cloak_reqwest::onion::is_onion(name) {
            self.0.emit(Event {
                time: now_ms(),
                kind: "dns-block".into(),
                host: name.to_string(),
                route: BLOCK.into(),
                reason:
                    "onion address: only reachable over Tor (cloak curl --tor, cloak-tunnel --tor)"
                        .into(),
                ..Default::default()
            });
            return DnsVerdict::Block;
        }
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

    /// Blocklists come through the VPN, or directly only when allowed.
    #[test]
    fn blocklists_never_download_directly_unasked() {
        assert!(download_route(true, true, false).is_ok());
        assert!(download_route(false, false, true).is_ok());
        let e = download_route(false, true, false).unwrap_err();
        assert!(e.contains("download_direct = true"), "{e}");
        assert!(e.contains("connected yet"));
        let e = download_route(false, false, false).unwrap_err();
        assert!(
            e.contains("download_direct = true") && e.contains("in use"),
            "{e}"
        );
        let c = Config::parse("[block]\ndownload_direct = true").unwrap();
        assert!(c.block.download_direct);
        assert!(!Config::parse("").unwrap().block.download_direct);
    }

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

    fn by(exe: &str, hash: Option<&str>) -> Subject {
        Subject {
            host: Some("example.com".into()),
            port: 443,
            owner: Some(Owner {
                exe: Some(exe.into()),
                sha256: hash.map(Into::into),
                ..Default::default()
            }),
            ..Default::default()
        }
    }

    #[test]
    fn apps_come_before_rules_and_are_hashed_when_added() {
        let dir = std::env::temp_dir().join(format!("cloak-daemon-apps-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let ff = dir.join("firefox");
        std::fs::write(&ff, b"firefox, version 1").unwrap();
        let ff_path = ff.to_string_lossy().into_owned();
        let config = Config::parse(
            "[profiles.ch]\n[profiles.vpn]\n[[rule]]\nname = \"to ch\"\nroute = \"ch\"\n",
        )
        .unwrap();
        let mut rt = Runtime::default();
        let add = |rt: &mut Runtime, route: &str| {
            rt.change(
                &config,
                Request::App {
                    app: cloak_policy::AppConfig {
                        name: "firefox".into(),
                        path: Some(ff_path.clone()),
                        route: route.into(),
                        ..Default::default()
                    },
                },
            )
        };
        let text = add(&mut rt, "block").unwrap();
        assert!(text.contains("blocked"), "{text}");
        let hash = rt.apps[0].sha256.clone().expect("hashed when added");
        let p = compile(&config, &rt).unwrap();
        assert!(p.needs_hash());
        assert_eq!(p.route(&by(&ff_path, Some(&hash)), false).0, Route::Block);
        // Renamed: still blocked, by its hash; and pausing the VPN doesn't
        // let it out.
        assert_eq!(p.route(&by("/tmp/x", Some(&hash)), true).0, Route::Block);
        // Something else: the config's rule.
        let (route, reason) = p.route(&by("/usr/bin/curl", Some("00")), false);
        assert_eq!(
            (route, reason.as_str()),
            (Route::Profile("ch".into()), "to ch")
        );

        // Changed to direct, by name: one entry.
        let text = add(&mut rt, "direct").unwrap();
        assert!(text.contains("DIRECT"), "{text}");
        assert_eq!(rt.apps.len(), 1);
        let p = compile(&config, &rt).unwrap();
        assert_eq!(p.route(&by(&ff_path, Some(&hash)), false).0, Route::Direct);
        // Another binary in its place doesn't go direct.
        let (route, reason) = p.route(&by(&ff_path, Some("ff")), false);
        assert_eq!(
            (route, reason.as_str()),
            (Route::Profile("ch".into()), "to ch")
        );

        assert!(add(&mut rt, "nowhere").unwrap_err().contains("no profile"));
        let list = app_list(&config, &rt);
        assert_eq!(list[0]["route"], "direct");
        assert_eq!(list[0]["changed"], false);
        std::fs::write(&ff, b"firefox, version 2, swapped").unwrap();
        let list = app_list(&config, &rt);
        assert_eq!(list[0]["changed"], true);
        assert!(apps_text(&list).contains("CHANGED"), "{}", apps_text(&list));

        // Kept across restarts.
        let json = serde_json::to_string(&rt).unwrap();
        let back: Runtime = serde_json::from_str(&json).unwrap();
        assert_eq!(back.apps, rt.apps);

        rt.change(
            &config,
            Request::AppRemove {
                name: "firefox".into(),
            },
        )
        .unwrap();
        assert!(rt.apps.is_empty());
        assert!(
            rt.change(
                &config,
                Request::AppRemove {
                    name: "firefox".into()
                }
            )
            .is_err()
        );
        std::fs::remove_dir_all(&dir).unwrap();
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
