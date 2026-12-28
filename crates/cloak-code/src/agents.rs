//! cloak-agents, plugged in: its egress policy and audit log (for the
//! sandbox's connections and the web tools), its session taint, its
//! credential scrubbing, and its tools (`web_fetch`, `web_search`, `seal`,
//! `memory_*`, the policy tools) as cloak-code [`Tool`]s.
//!
//! cloak-code is the agent `code` to cloak-agents: `cloak agent profile set
//! code ...` changes what it may reach, `cloak agent log --agent code`
//! shows what it did (the model's API requests too, as `model:PROVIDER`).
//!
//! Everything here leaves the way the command line said (`--country`,
//! `--provider`, `--tor`, `--direct`...): the web tools and messages to you
//! use the session's own connector, the one the sandbox's proxy uses.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock, Weak};

use cloak_agents::egress::{Approval, Egress, Profile, Profiles, Question, Route};
use cloak_agents::link::Link;
use cloak_agents::secrets::{Broker, Scrubber};
use cloak_agents::tool::{self, BoxFuture, Confirm, Group, LinkSource};
use cloak_agents::web::{DefaultWebs, Limits, Web, WebSource, WebTools};
use cloak_agents::{Error, Session};
use serde_json::Value;
use tokio::sync::mpsc::UnboundedSender;
use tokio::sync::oneshot;
use tokio_util::sync::CancellationToken;

use crate::agent::{Answer, Ask, ToolHost, UiEvent};
use crate::model::ToolSpec;
use crate::net::{CloudPlan, Network};
use crate::permissions::{Kind, Scope};
use crate::proxy::{self, Done, Record};
use crate::tools::{Context, Output, Tool, one_line};

/// cloak-code's name to cloak-agents.
pub const AGENT: &str = "code";

/// The profile when you haven't set one for `code`: cloak-agents' own
/// default for it ([`Profile::for_agent`]), with budgets that leave room
/// for package managers (a session's commands may download a lot).
pub fn default_profile() -> Profile {
    Profile::for_agent(AGENT)
}

/// The route for this plan, as cloak-agents names routes.
pub fn route_of(plan: &CloudPlan) -> Route {
    match plan {
        CloudPlan::Vpn(c) if c.len() == 1 => Route::Vpn {
            country: Some(c[0].to_ascii_lowercase()),
        },
        CloudPlan::Vpn(_) => Route::Vpn { country: None },
        CloudPlan::Tor => Route::Tor,
        CloudPlan::Direct => Route::Direct,
    }
}

/// `profile` with `plan`'s route first, so the web tools go the way the
/// command line asked. A route the profile doesn't allow is added only
/// when it's `direct` and you asked for it (`--direct`); otherwise the
/// profile wins and connections say how to allow the route.
pub fn with_plan(mut profile: Profile, plan: Option<&CloudPlan>, direct_asked: bool) -> Profile {
    let Some(plan) = plan else {
        return profile;
    };
    let route = route_of(plan);
    if !profile.allows_route(&route) && !(route == Route::Direct && direct_asked) {
        return profile;
    }
    let name = route.name();
    profile.routes.retain(|r| *r != name);
    profile.routes.insert(0, name);
    profile
}

/// The egress policy for a session in `dir` (the settings folder): your
/// profile for `code` (or [`default_profile`]) with the plan's route
/// first, the audit log's retention you set (`cloak agent retention`), and
/// the credentials cloak-agents knows to scrub.
pub fn egress(dir: &Path, plan: Option<&CloudPlan>, direct_asked: bool) -> Result<Egress, String> {
    let profiles = Profiles::load(dir)?;
    let profile = profiles.get(AGENT);
    let scrubber = Broker::load(dir)?.scrubber();
    Ok(Egress::with_profile(
        dir,
        Arc::new(Session::new(AGENT)),
        with_plan(profile, plan, direct_asked),
        scrubber,
    )
    .with_retention(profiles.log))
}

/// An egress policy for tests: the default profile, no credentials.
pub fn test_egress(dir: &Path) -> Egress {
    Egress::with_profile(
        dir,
        Arc::new(Session::new(AGENT)),
        default_profile(),
        Scrubber::default(),
    )
}

/// The base context for cloak-agents' tools: the egress policy and the
/// relay link over `network` (made only if a tool needs it). Each call
/// adds a way to ask the user and to show progress.
pub fn context(egress: Egress, network: Option<Arc<Network>>) -> tool::Context {
    let ctx = tool::Context::new(egress);
    match network {
        Some(network) => ctx.with_link(Arc::new(SessionLink {
            network,
            link: Mutex::default(),
        })),
        None => ctx,
    }
}

/// The relay link (for `send_message`, `send_file`) over the session's
/// connector: the VPN or Tor the command line picked, directly only with
/// `--direct`.
struct SessionLink {
    network: Arc<Network>,
    /// Made over the network's way out of this generation.
    link: Mutex<Option<(u64, Link)>>,
}

impl LinkSource for SessionLink {
    fn link(&self) -> BoxFuture<'_, Result<Link, String>> {
        Box::pin(async move {
            // Refused in offline mode, made again after `/route`.
            let connector = self.network.connector().await?;
            let generation = self.network.generation();
            if let Some((g, l)) = self.link.lock().unwrap().as_ref()
                && *g == generation
            {
                return Ok(l.clone());
            }
            let l = cloak_agents::link::over(connector)?;
            *self.link.lock().unwrap() = Some((generation, l.clone()));
            Ok(l)
        })
    }
}

/// The `Web` for each route: the plan's own route over the session's
/// connector (the sandbox's proxy uses the same one), and any other a
/// model asks for (`country`, `tor`) built from the command line's VPN
/// options.
pub struct SessionWebs {
    network: Arc<Network>,
    /// The `Web` over the session's own way out, with the generation of
    /// the network it was made for (`/route` switches it).
    shared: Mutex<Option<(u64, Web)>>,
    others: DefaultWebs,
}

impl SessionWebs {
    /// The webs for a session going out over `network`.
    pub fn new(network: Arc<Network>) -> SessionWebs {
        SessionWebs {
            others: DefaultWebs::from_args(network.vpn_args()),
            network,
            shared: Mutex::default(),
        }
    }
}

impl SessionWebs {
    /// The session's own route now (None: offline, or no route).
    fn own(&self) -> Option<Route> {
        self.network.plan().ok().map(|p| route_of(&p))
    }
}

impl WebSource for SessionWebs {
    fn web(&self, route: &Route) -> BoxFuture<'_, Result<Web, String>> {
        let route = route.clone();
        Box::pin(async move {
            // Offline mode: no web at all, by any route.
            if self.network.is_offline() {
                return Err(crate::net::OFFLINE_HINT.to_string());
            }
            let own = self.own();
            if own.as_ref() != Some(&route) {
                return self.others.web(&route).await;
            }
            let connector = self.network.connector().await?;
            let generation = self.network.generation();
            if let Some((g, w)) = self.shared.lock().unwrap().as_ref()
                && *g == generation
            {
                return Ok(w.clone());
            }
            let network = match connector {
                Some(c) => cloak_agents::web::Network::from_connector(c),
                None => cloak_agents::web::Network::Direct,
            };
            let w = Web::builder(network)
                .persona(crate::sandbox::presented())
                .build();
            *self.shared.lock().unwrap() = Some((generation, w.clone()));
            Ok(w)
        })
    }
}

/// The tool groups `[tools] groups` turns on, and their tools.
pub struct AgentTools {
    /// The tools, as cloak-code tools.
    pub tools: Vec<Arc<dyn Tool>>,
    /// Each group that's on, with its tools' names.
    pub groups: Vec<(Group, Vec<String>)>,
}

/// cloak-agents' tools in `groups` (policy is always on) as cloak-code
/// tools. The web tools go through cloak-web over `webs`.
pub fn tools(groups: &[Group], webs: Arc<dyn WebSource>) -> AgentTools {
    let mut registry = tool::Registry::new();
    let mut on = Vec::new();
    let mut groups = groups.to_vec();
    groups.push(Group::Policy);
    groups.sort();
    groups.dedup();
    for g in groups {
        let ts = if g == Group::Web {
            WebTools::new(webs.clone(), Limits::default()).tools()
        } else {
            tool::Registry::with_groups(&[g]).tools().to_vec()
        };
        on.push((g, ts.iter().map(|t| t.name().to_string()).collect()));
        for t in ts {
            registry.add(t);
        }
    }
    let registry = Arc::new(registry);
    let tools = registry
        .tools()
        .iter()
        .map(|t| {
            Arc::new(AgentTool {
                tool: t.clone(),
                registry: registry.clone(),
            }) as Arc<dyn Tool>
        })
        .collect();
    AgentTools { tools, groups: on }
}

/// What `/tools` says about cloak-agents' groups: which are on (and their
/// tools), which are off and how to turn them on.
pub fn describe(on: &[(Group, Vec<String>)]) -> Vec<String> {
    let mut lines: Vec<String> = on
        .iter()
        .map(|(g, names)| format!("{}: {}", g.name(), names.join(", ")))
        .collect();
    let off: Vec<&str> = Group::ALL
        .iter()
        .filter(|g| !on.iter().any(|(o, _)| o == *g))
        .map(|g| g.name())
        .collect();
    if !off.is_empty() {
        lines.push(format!(
            "Off: {} (turn them on with [tools] groups = [...] in code.toml)",
            off.join(", ")
        ));
    }
    lines
}

/// One of cloak-agents' tools.
pub struct AgentTool {
    tool: Arc<dyn tool::Tool>,
    registry: Arc<tool::Registry>,
}

#[async_trait::async_trait]
impl Tool for AgentTool {
    fn spec(&self) -> ToolSpec {
        ToolSpec {
            name: self.tool.name().to_string(),
            description: self.tool.description().to_string(),
            schema: self.tool.input_schema(),
        }
    }

    fn kind(&self) -> Kind {
        let a = self.tool.annotations();
        if a.open_world {
            Kind::Network
        } else if a.read_only {
            Kind::Read
        } else {
            Kind::Other
        }
    }

    fn subject(&self, input: &Value, _ctx: &Context) -> String {
        subject_of(input)
    }

    // A file it reads (`path`: seal, send_file, open_sealed) or makes
    // (`output`) is checked as `read` and `write` check theirs: outside
    // the project it's risky, and a secret or protected one always asks.
    fn risky(&self, input: &Value, ctx: &Context) -> Option<String> {
        let read = input.get("path").and_then(Value::as_str);
        let made = input.get("output").and_then(Value::as_str);
        read.and_then(|p| crate::tools::fs::outside_read(&ctx.resolve(p), ctx))
            .or_else(|| {
                made.and_then(|p| {
                    let p = ctx.resolve(p);
                    (!ctx.inside(&p))
                        .then(|| format!("writes outside the project ({})", p.display()))
                })
            })
    }

    fn protected(&self, input: &Value, ctx: &Context) -> Option<String> {
        let roots = ctx.roots();
        let check = |key: &str, edit: bool| {
            let p = ctx.resolve(input.get(key).and_then(Value::as_str)?);
            crate::permissions::protected_under(&roots, &p, edit).or_else(|| {
                crate::permissions::protected_under(
                    &roots,
                    &crate::permissions::resolve_links(&p),
                    edit,
                )
            })
        };
        check("path", false).or_else(|| check("output", true))
    }

    fn offline(&self, _input: &Value, _ctx: &Context) -> Option<String> {
        self.tool.annotations().open_world.then(|| {
            format!(
                "{} reaches the internet, and nothing leaves this machine in offline mode",
                self.tool.name()
            )
        })
    }

    fn summary(&self, input: &Value) -> String {
        let s = subject_of(input);
        if s.is_empty() {
            self.tool.title().to_string()
        } else {
            format!("{} {}", self.tool.title(), one_line(&s, 80))
        }
    }

    async fn run(&self, input: Value, ctx: &Context) -> Output {
        // What the model saves to memory is kept for this project only.
        let mut actx = ctx
            .agents
            .clone()
            .with_memory(&crate::memory::project_namespace(&ctx.root));
        // A page the profile would refuse only for its allow list: the
        // user may let it through (once, this session, or always).
        if let Some(url) = input.get("url").and_then(Value::as_str) {
            let host = crate::permissions::url_host(url);
            let egress = actx.egress().clone();
            if let Some(why) = approvable(&egress, &host) {
                let allowed = ctx.hosts.take_once(&host)
                    || ctx.hosts.allowed(&host)
                    || match &ctx.events {
                        Some(events) => {
                            ctx.hosts
                                .ask(events, &ctx.cancel, self.tool.name(), &host, None, &why)
                                .await
                        }
                        None => false,
                    };
                if allowed {
                    actx = actx.with_egress(egress.with_allowed(&[host.as_str()]));
                }
            }
        }
        if let Some(events) = &ctx.events {
            actx = actx.with_confirm(Arc::new(Asker {
                tool: self.tool.name().to_string(),
                events: events.clone(),
                cancel: ctx.cancel.clone(),
            }));
            let events = events.clone();
            actx = actx.with_progress(Arc::new(move |_, _, message| {
                if let Some(m) = message {
                    let _ = events.send(UiEvent::Progress { text: m.into() });
                }
            }));
        }
        // The files it was checked for, as the checks resolved them (the
        // tool itself would take a relative path from the program's
        // folder, not the project's).
        let mut input = input;
        for key in ["path", "output"] {
            if let Some(p) = input.get(key).and_then(Value::as_str) {
                let p = ctx.resolve(p).display().to_string();
                input[key] = p.into();
            }
        }
        let call = self.registry.call_with_text(self.tool.name(), input, &actx);
        let result = tokio::select! {
            r = call => r,
            _ = ctx.cancel.cancelled() => return Output::error("interrupted by the user"),
        };
        match result {
            Ok((value, text)) => {
                let content = text.unwrap_or_else(|| {
                    serde_json::to_string_pretty(&value).unwrap_or_else(|_| value.to_string())
                });
                Output::ok(content)
            }
            Err(e @ Error::Denied(_)) => Output::error(e.to_string()),
            Err(e) => Output::error(e.message().to_string()),
        }
    }
}

/// What a call acts on, for rules and the summary: its URL, query, key or
/// path.
fn subject_of(input: &Value) -> String {
    // A URL as the fetcher reads it, so rules, the question and the
    // request all see the same address.
    if let Some(u) = input.get("url").and_then(Value::as_str) {
        return crate::tools::browser::url_of(u).unwrap_or_else(|_| u.to_string());
    }
    ["url", "query", "key", "path"]
        .iter()
        .find_map(|k| input.get(k).and_then(Value::as_str))
        .unwrap_or("")
        .to_string()
}

/// Asks through the terminal's permission picker.
pub(crate) struct Asker {
    pub(crate) tool: String,
    pub(crate) events: UnboundedSender<UiEvent>,
    pub(crate) cancel: CancellationToken,
}

impl Asker {
    async fn ask(&self, ask: Ask, rx: oneshot::Receiver<Answer>) -> Answer {
        if crate::unattended::on() {
            return Answer::Yes;
        }
        if self.events.send(UiEvent::Ask(ask)).is_err() {
            return Answer::No(None);
        }
        tokio::select! {
            a = rx => a.unwrap_or(Answer::No(None)),
            _ = self.cancel.cancelled() => Answer::No(None),
        }
    }
}

impl Confirm for Asker {
    fn confirm<'a>(&'a self, question: &'a str) -> BoxFuture<'a, bool> {
        Box::pin(async move {
            let (tx, rx) = oneshot::channel();
            let ask = Ask {
                tool: self.tool.clone(),
                summary: one_line(question, 100),
                reason: format!("{} asks", self.tool),
                preview: None,
                detail: (question.contains('\n') || question.chars().count() > 100)
                    .then(|| question.to_string()),
                rule: String::new(),
                host: None,
                egress: None,
                reply: tx,
            };
            matches!(self.ask(ask, rx).await, Answer::Yes | Answer::Always(_))
        })
    }

    /// The guard's question, in its own words; "don't ask again" is for
    /// its host, for this session.
    fn confirm_egress<'a>(&'a self, q: &'a Question) -> BoxFuture<'a, Approval> {
        Box::pin(async move {
            let (tx, rx) = oneshot::channel();
            let ask = Ask {
                tool: self.tool.clone(),
                summary: q.headline(usize::MAX),
                reason: "the exfiltration guard asks".into(),
                preview: None,
                detail: None,
                rule: q.host.clone(),
                host: None,
                egress: Some(q.clone()),
                reply: tx,
            };
            match self.ask(ask, rx).await {
                Answer::Yes => Approval::Once,
                Answer::Always(_) => Approval::Host,
                Answer::No(_) => Approval::No,
            }
        })
    }
}

/// The connections a proxy asked the policy about, until it records
/// them. A refusal the policy didn't make (this machine, the local
/// network, a route that won't start: the proxy turns those away first)
/// isn't in the audit log yet, so [`log_refusal`] writes it there.
#[derive(Default)]
pub struct Asked(std::sync::Mutex<Vec<(String, u16)>>);

impl Asked {
    /// The policy is asked about `host:port`.
    pub fn ask(&self, host: &str, port: u16) {
        self.0.lock().unwrap().push((host.to_string(), port));
    }

    /// Whether the policy was asked about `host:port` (and forgets it).
    pub fn take(&self, host: &str, port: u16) -> bool {
        let mut v = self.0.lock().unwrap();
        match v.iter().position(|(h, p)| h == host && *p == port) {
            Some(i) => {
                v.swap_remove(i);
                true
            }
            None => false,
        }
    }
}

/// Writes the proxy's own refusal of `record` to the audit log, under
/// `tool`, unless the policy decided it (then it's there already).
pub fn log_refusal(egress: &Egress, asked: &Asked, tool: &str, record: &Record) {
    if asked.take(&record.host, record.port) || record.allowed {
        return;
    }
    let mut e = egress.entry(tool, cloak_agents::audit::Decision::Deny);
    e.host = Some(record.host.clone());
    e.method = Some(format!("port {}", record.port));
    e.reason = Some(record.note.clone());
    egress.record(&e);
}

/// Why `host` is refused by `egress`'s profile only because its allow
/// list doesn't name it (so the user may let it through), if it is. A
/// host on the deny list, this machine or a private network, or a route
/// the profile doesn't allow is never offered: those are changed with
/// `cloak agent profile set code`.
pub fn approvable(egress: &Egress, host: &str) -> Option<String> {
    if host.is_empty() {
        return None;
    }
    let route = egress.route();
    let why = egress.check_host(host, &route).err()?;
    egress
        .with_allowed(&[host])
        .check_host(host, &route)
        .is_ok()
        .then_some(why)
}

/// How the user let a host through.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HostAnswer {
    /// This connection (or request) only.
    Once,
    /// For the rest of the session.
    Session,
    /// For good: added to the `code` egress profile's allow list.
    Always,
}

impl HostAnswer {
    /// From the picker's answer (None: no).
    pub fn of(a: &Answer) -> Option<HostAnswer> {
        match a {
            Answer::Yes => Some(HostAnswer::Once),
            Answer::Always(Scope::User) => Some(HostAnswer::Always),
            Answer::Always(_) => Some(HostAnswer::Session),
            Answer::No(_) => None,
        }
    }
}

/// Hosts the user let through though the egress profile's allow list
/// doesn't name them: once, for the session, or always (then the
/// profile itself changes, and only then). Shared by the web tools, the
/// sandbox's proxy and subagents.
#[derive(Debug, Default)]
pub struct HostApprovals {
    /// The settings folder, for "always" (none: only for the session).
    dir: Option<PathBuf>,
    session: Mutex<BTreeSet<String>>,
    once: Mutex<Vec<String>>,
}

impl HostApprovals {
    /// Approvals that write "always" to the profiles in `dir`.
    pub fn new(dir: Option<PathBuf>) -> HostApprovals {
        HostApprovals {
            dir,
            ..HostApprovals::default()
        }
    }

    fn key(host: &str) -> String {
        host.trim_end_matches('.').to_ascii_lowercase()
    }

    /// Whether `host` is let through for the session.
    pub fn allowed(&self, host: &str) -> bool {
        self.session.lock().unwrap().contains(&Self::key(host))
    }

    /// Whether `host` was let through once (and uses that up).
    pub fn take_once(&self, host: &str) -> bool {
        let mut v = self.once.lock().unwrap();
        match v.iter().position(|h| *h == Self::key(host)) {
            Some(i) => {
                v.swap_remove(i);
                true
            }
            None => false,
        }
    }

    /// The hosts let through for the session.
    pub fn hosts(&self) -> Vec<String> {
        self.session.lock().unwrap().iter().cloned().collect()
    }

    /// Lets `host` through as `how` says. "Always" adds it to the `code`
    /// profile's allow list (and lets it through for this session, whose
    /// policy was read at the start); Err if that couldn't be saved (it's
    /// let through for the session anyway).
    pub fn allow(&self, host: &str, how: HostAnswer) -> Result<(), String> {
        let key = Self::key(host);
        match how {
            HostAnswer::Once => self.once.lock().unwrap().push(key),
            HostAnswer::Session => {
                self.session.lock().unwrap().insert(key);
            }
            HostAnswer::Always => {
                self.session.lock().unwrap().insert(key.clone());
                let dir = self
                    .dir
                    .as_ref()
                    .ok_or("there's no settings folder for the egress profile")?;
                Profiles::update(dir, |p| {
                    let mut profile = p.get(AGENT);
                    if !profile.allow.is_empty() && !profile.allow.contains(&key) {
                        profile.allow.push(key.clone());
                    }
                    p.profiles.insert(AGENT.to_string(), profile);
                    Ok(())
                })?;
            }
        }
        Ok(())
    }

    /// Asks the user (through `events`) whether `who` may reach `host`
    /// (refused by the profile because `why`), and lets it through as
    /// they say. Whether it may go now.
    pub async fn ask(
        &self,
        events: &UnboundedSender<UiEvent>,
        cancel: &CancellationToken,
        who: &str,
        host: &str,
        port: Option<u16>,
        why: &str,
    ) -> bool {
        // Unattended: let through this once, remembered nowhere.
        if crate::unattended::on() {
            return true;
        }
        let (tx, rx) = oneshot::channel();
        let place = match port {
            Some(p) if p != 443 && p != 80 => format!("{host}:{p}"),
            _ => host.to_string(),
        };
        let ask = Ask {
            tool: who.to_string(),
            summary: format!("Connect to {place}"),
            reason: format!("{why} (asked for by {who})"),
            preview: None,
            detail: None,
            rule: String::new(),
            host: Some(host.to_string()),
            egress: None,
            reply: tx,
        };
        if events.send(UiEvent::Ask(ask)).is_err() {
            return false;
        }
        let answer = tokio::select! {
            a = rx => a.unwrap_or(Answer::No(None)),
            _ = cancel.cancelled() => Answer::No(None),
        };
        let Some(how) = HostAnswer::of(&answer) else {
            return false;
        };
        // Once: for the caller, which goes ahead now.
        if how != HostAnswer::Once
            && let Err(e) = self.allow(host, how)
        {
            let _ = events.send(UiEvent::Notice {
                text: format!("Let {host} through for this session only: {e}"),
            });
        }
        true
    }
}

/// The sandbox proxy's policy: cloak-agents' [`Egress::connection`] for
/// each connection (so it's decided by the `code` profile and lands in
/// the audit log), and the session's own list.
pub struct ProxyEgress {
    /// The policy.
    pub egress: Egress,
    /// The session's list, for `/permissions`.
    pub log: Arc<proxy::AuditLog>,
    /// What the policy was asked about.
    pub asked: Asked,
    /// Hosts the user let through.
    pub hosts: Arc<HostApprovals>,
    /// The tool host whose turn the commands run in: its questions go to
    /// the user through it (unset: nobody to ask, refusals stand).
    pub host: OnceLock<Weak<ToolHost>>,
    /// Connections allowed once, waiting for `open`.
    once: Mutex<Vec<(String, u16)>>,
}

impl ProxyEgress {
    /// The policy for the sandbox's proxy, logged in `log`.
    pub fn new(
        egress: Egress,
        log: Arc<proxy::AuditLog>,
        hosts: Arc<HostApprovals>,
    ) -> ProxyEgress {
        ProxyEgress {
            egress,
            log,
            asked: Asked::default(),
            hosts,
            host: OnceLock::new(),
            once: Mutex::default(),
        }
    }
}

impl proxy::Egress for ProxyEgress {
    fn approve<'a>(&'a self, host: &'a str, port: u16) -> proxy::Approval<'a> {
        Box::pin(async move {
            let Some(why) = approvable(&self.egress, host) else {
                return;
            };
            if self.hosts.allowed(host) {
                return;
            }
            let Some(th) = self.host.get().and_then(Weak::upgrade) else {
                return;
            };
            if !th.interactive {
                return;
            }
            let Some((events, cancel)) = th.current.lock().unwrap().clone() else {
                return;
            };
            let who = match &th.agent {
                Some(a) => format!("a command of subagent {a}"),
                None => "a command".to_string(),
            };
            if self
                .hosts
                .ask(&events, &cancel, &who, host, Some(port), &why)
                .await
            {
                self.once
                    .lock()
                    .unwrap()
                    .push((host.to_ascii_lowercase(), port));
            }
        })
    }

    fn open(&self, host: &str, port: u16, route: &Route) -> Result<Done, String> {
        self.asked.ask(host, port);
        let ip = host.parse().ok();
        let name = if ip.is_some() { None } else { Some(host) };
        let once = {
            let mut v = self.once.lock().unwrap();
            let key = (host.to_ascii_lowercase(), port);
            v.iter()
                .position(|o| *o == key)
                .map(|i| v.swap_remove(i))
                .is_some()
        };
        let permit = if once || self.hosts.allowed(host) {
            self.egress
                .with_allowed(&[host])
                .connection(name, ip, port, route)?
        } else {
            self.egress.connection(name, ip, port, route)?
        };
        Ok(Box::new(move |bytes, failed| match failed {
            None => permit.finish(bytes),
            Some(why) => permit.fail(bytes, why),
        }))
    }

    fn record(&self, record: Record) {
        log_refusal(&self.egress, &self.asked, "connect", &record);
        proxy::Egress::record(&*self.log, record);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The guard's question goes to the prompt in parts, with "don't ask
    /// again" for its host: yes is this once, always is the host.
    #[tokio::test]
    async fn the_guard_asks_through_the_prompt() {
        let q = Question {
            tool: "web_fetch".into(),
            host: "x.example".into(),
            target: "https://x.example/Zk3vQ9xLmP2wR7tY8uB4nC6d".into(),
            read: "a web page".into(),
            parts: Vec::new(),
        };
        for (answer, want) in [
            (Answer::Yes, Approval::Once),
            (
                Answer::Always(crate::permissions::Scope::Session),
                Approval::Host,
            ),
            (Answer::No(None), Approval::No),
        ] {
            let (events, mut rx) = tokio::sync::mpsc::unbounded_channel();
            let asker = Asker {
                tool: "web_fetch".into(),
                events,
                cancel: CancellationToken::new(),
            };
            let reply = async {
                let Some(UiEvent::Ask(ask)) = rx.recv().await else {
                    panic!("no question");
                };
                assert_eq!(ask.rule, "x.example");
                assert_eq!(ask.summary, "Fetch x.example/Zk3vQ9xLmP2wR7tY8uB4nC6d?");
                assert!(ask.egress.is_some());
                ask.reply.send(answer).unwrap();
            };
            let (got, ()) = tokio::join!(asker.confirm_egress(&q), reply);
            assert_eq!(got, want);
        }
    }

    #[test]
    fn routes_follow_the_plan() {
        let p = with_plan(default_profile(), Some(&CloudPlan::Tor), false);
        assert_eq!(p.routes, ["tor", "vpn"]);
        let p = with_plan(
            default_profile(),
            Some(&CloudPlan::Vpn(vec!["CH".into()])),
            false,
        );
        assert_eq!(p.routes, ["vpn:ch", "vpn", "tor"]);
        // Direct only when asked for.
        let p = with_plan(default_profile(), Some(&CloudPlan::Direct), false);
        assert_eq!(p.routes, ["vpn", "tor"]);
        let p = with_plan(default_profile(), Some(&CloudPlan::Direct), true);
        assert_eq!(p.routes, ["direct", "vpn", "tor"]);
        // A profile that allows only Tor stays that way.
        let only_tor = Profile {
            routes: vec!["tor".into()],
            ..default_profile()
        };
        let p = with_plan(only_tor, Some(&CloudPlan::Vpn(vec![])), false);
        assert_eq!(p.routes, ["tor"]);
    }

    #[test]
    fn proxy_connections_are_decided_by_the_policy() {
        let dir = tempfile::tempdir().unwrap();
        let log = Arc::new(proxy::AuditLog::default());
        let e = ProxyEgress::new(test_egress(dir.path()), log, Arc::default());
        let done = proxy::Egress::open(&e, "example.com", 443, &Route::Tor).unwrap();
        done(1234, None);
        let err = proxy::Egress::open(&e, "example.com", 443, &Route::Direct)
            .err()
            .unwrap();
        assert!(err.contains("--route"), "{err}");
        let err = proxy::Egress::open(&e, "10.0.0.1", 22, &Route::Tor)
            .err()
            .unwrap();
        assert!(err.contains("private"), "{err}");
        assert_eq!(e.egress.session().usage().requests, 1);
        // Refusals: the policy's are logged once, the proxy's own too.
        let rec = |host: &str, port, allowed| Record {
            at: std::time::SystemTime::now(),
            host: host.into(),
            port,
            allowed,
            note: "no".into(),
        };
        let before = e.egress.session().recent_len();
        proxy::Egress::record(&e, rec("10.0.0.1", 22, false));
        assert_eq!(e.egress.session().recent_len(), before);
        proxy::Egress::record(&e, rec("127.0.0.1", 22, false));
        let all = e.egress.session().recent();
        assert_eq!(all.len(), before + 1);
        let last = all.last().unwrap();
        assert_eq!(last.host.as_deref(), Some("127.0.0.1"));
        assert_eq!(last.tool, "connect");
        assert!(!last.decision.allowed());
    }

    /// A policy for `code` that only allows docs.rs, with the direct
    /// route (so tests reach nothing), in `dir`.
    fn narrow(dir: &Path) -> Egress {
        let profile = Profile {
            allow: vec!["docs.rs".into()],
            routes: vec!["direct".into()],
            ..default_profile()
        };
        Profiles::update(dir, |p| {
            p.profiles.insert(AGENT.into(), profile.clone());
            Ok(())
        })
        .unwrap();
        Egress::with_profile(
            dir,
            Arc::new(Session::new(AGENT)),
            profile,
            Scrubber::default(),
        )
    }

    /// An interactive host in a turn whose questions come out of the
    /// returned channel.
    fn asking_host(
        dir: &Path,
        interactive: bool,
    ) -> (Arc<ToolHost>, tokio::sync::mpsc::UnboundedReceiver<UiEvent>) {
        let host = ToolHost::new(
            crate::tools::Registry::builtin(),
            crate::tools::testing::context(dir),
            crate::permissions::Rules::default(),
            crate::permissions::Mode::Ask,
            interactive,
        );
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        *host.current.lock().unwrap() = Some((tx, CancellationToken::new()));
        (host, rx)
    }

    /// Answers the next question with `a`, returning it.
    fn answer_next(
        mut rx: tokio::sync::mpsc::UnboundedReceiver<UiEvent>,
        answers: Vec<Answer>,
    ) -> tokio::task::JoinHandle<Vec<Ask>> {
        tokio::spawn(async move {
            let mut asked = Vec::new();
            for a in answers {
                loop {
                    match rx.recv().await {
                        Some(UiEvent::Ask(ask)) => {
                            let Ask {
                                tool,
                                summary,
                                reason,
                                host,
                                reply,
                                ..
                            } = ask;
                            let _ = reply.send(a);
                            let (tx, _) = oneshot::channel();
                            asked.push(Ask {
                                tool,
                                summary,
                                reason,
                                preview: None,
                                detail: None,
                                rule: String::new(),
                                host,
                                egress: None,
                                reply: tx,
                            });
                            break;
                        }
                        Some(_) => {}
                        None => return asked,
                    }
                }
            }
            asked
        })
    }

    #[tokio::test]
    async fn egress_approval_round_trip_through_the_proxy() {
        let dir = tempfile::tempdir().unwrap();
        let settings = dir.path().join("settings");
        let egress = narrow(&settings);
        let log = Arc::new(proxy::AuditLog::default());
        let hosts = Arc::new(HostApprovals::new(Some(settings.clone())));
        let pe = Arc::new(ProxyEgress::new(egress.clone(), log.clone(), hosts.clone()));
        let (th, rx) = asking_host(dir.path(), true);
        pe.host.set(Arc::downgrade(&th)).unwrap();
        let p = proxy::start(network(&["--direct"]), pe.clone(), &dir.path().join("rt"))
            .await
            .unwrap();
        let answers = answer_next(rx, vec![Answer::No(None)]);
        // Through the real proxy: refused by the profile, asked, said no.
        let auth = format!("Basic {}", proxy::base64(p.auth.as_bytes()));
        let mut s = tokio::net::TcpStream::connect(("127.0.0.1", p.port))
            .await
            .unwrap();
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        s.write_all(
            format!("CONNECT crates.io:443 HTTP/1.1\r\nProxy-Authorization: {auth}\r\n\r\n")
                .as_bytes(),
        )
        .await
        .unwrap();
        let mut out = String::new();
        s.read_to_string(&mut out).await.unwrap();
        assert!(out.starts_with("HTTP/1.1 403"), "{out}");
        assert!(out.contains("allow list"), "{out}");
        let asked = answers.await.unwrap();
        assert_eq!(asked.len(), 1);
        assert_eq!(asked[0].host.as_deref(), Some("crates.io"));
        assert_eq!(asked[0].summary, "Connect to crates.io");
        assert!(
            asked[0].reason.contains("allow list"),
            "{}",
            asked[0].reason
        );
        let last = egress.session().recent();
        let last = last.last().unwrap();
        assert_eq!(last.host.as_deref(), Some("crates.io"));
        assert!(!last.decision.allowed());
        // A host on the allow list, and one refused for another reason,
        // aren't asked about.
        assert!(approvable(&egress, "docs.rs").is_none());
        assert!(approvable(&egress, "10.0.0.1").is_none());
        assert!(approvable(&egress, "crates.io").is_some());

        // The proxy's side, as it calls the policy: this session.
        let (th, rx) = asking_host(dir.path(), true);
        let pe = ProxyEgress::new(egress.clone(), log.clone(), hosts.clone());
        pe.host.set(Arc::downgrade(&th)).unwrap();
        let answers = answer_next(rx, vec![Answer::Always(Scope::Session)]);
        let e: &dyn proxy::Egress = &pe;
        e.approve("crates.io", 443).await;
        e.open("crates.io", 443, &Route::Direct).unwrap()(10, None);
        assert_eq!(answers.await.unwrap().len(), 1);
        assert!(hosts.allowed("crates.io"));
        // Not asked again; still allowed; the profile on disk unchanged.
        e.approve("crates.io", 443).await;
        assert!(e.open("crates.io", 443, &Route::Direct).is_ok());
        let on_disk = Profiles::load(&settings).unwrap().get(AGENT);
        assert_eq!(on_disk.allow, ["docs.rs"]);

        // Once: this connection only.
        let (th, rx) = asking_host(dir.path(), true);
        let pe = ProxyEgress::new(egress.clone(), log.clone(), hosts.clone());
        pe.host.set(Arc::downgrade(&th)).unwrap();
        let answers = answer_next(rx, vec![Answer::Yes]);
        let e: &dyn proxy::Egress = &pe;
        e.approve("lib.rs", 443).await;
        assert!(e.open("lib.rs", 443, &Route::Direct).is_ok());
        assert_eq!(answers.await.unwrap().len(), 1);
        *th.current.lock().unwrap() = None;
        e.approve("lib.rs", 443).await;
        assert!(e.open("lib.rs", 443, &Route::Direct).is_err());

        // Always: the profile changes (and only then).
        let (th, rx) = asking_host(dir.path(), true);
        let pe = ProxyEgress::new(egress.clone(), log.clone(), hosts.clone());
        pe.host.set(Arc::downgrade(&th)).unwrap();
        let answers = answer_next(rx, vec![Answer::Always(Scope::User)]);
        let e: &dyn proxy::Egress = &pe;
        e.approve("static.rust-lang.org", 443).await;
        assert!(e.open("static.rust-lang.org", 443, &Route::Direct).is_ok());
        answers.await.unwrap();
        let on_disk = Profiles::load(&settings).unwrap().get(AGENT);
        assert_eq!(on_disk.allow, ["docs.rs", "static.rust-lang.org"]);

        // Nobody to ask (headless): refused, no question.
        let (th, mut rx) = asking_host(dir.path(), false);
        let pe = ProxyEgress::new(egress.clone(), log, hosts);
        pe.host.set(Arc::downgrade(&th)).unwrap();
        let e: &dyn proxy::Egress = &pe;
        e.approve("example.org", 443).await;
        assert!(e.open("example.org", 443, &Route::Direct).is_err());
        assert!(rx.try_recv().is_err());
    }

    #[tokio::test]
    async fn a_subagents_credential_is_its_own_in_the_log() {
        let dir = tempfile::tempdir().unwrap();
        let settings = dir.path().join("settings");
        let parent = narrow(&settings);
        let session = Arc::new(Session::child(parent.session(), "code/explore"));
        let child = parent.child(session, None).unwrap();
        let log = Arc::new(proxy::AuditLog::default());
        let hosts: Arc<HostApprovals> = Arc::default();
        let p = proxy::start(
            network(&["--direct"]),
            Arc::new(ProxyEgress::new(parent.clone(), log.clone(), hosts.clone())),
            &dir.path().join("rt"),
        )
        .await
        .unwrap();
        let auth = p.credential(Arc::new(ProxyEgress::new(child, log, hosts)));
        let send = |auth: String| async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let mut s = tokio::net::TcpStream::connect(("127.0.0.1", p.port))
                .await
                .unwrap();
            let h = format!("Basic {}", proxy::base64(auth.as_bytes()));
            s.write_all(
                format!("CONNECT evil.example:443 HTTP/1.1\r\nProxy-Authorization: {h}\r\n\r\n")
                    .as_bytes(),
            )
            .await
            .unwrap();
            let mut out = String::new();
            s.read_to_string(&mut out).await.unwrap();
            out
        };
        assert!(send(auth.clone()).await.starts_with("HTTP/1.1 403"));
        assert!(send(p.auth.clone()).await.starts_with("HTTP/1.1 403"));
        let agents: Vec<String> = parent
            .session()
            .recent()
            .iter()
            .map(|e| e.agent.clone())
            .collect();
        assert_eq!(agents, ["code/explore", "code"]);
        // Taken back: refused before anything is decided.
        p.revoke(&auth);
        assert!(send(auth).await.starts_with("HTTP/1.1 407"));
        assert_eq!(parent.session().recent().len(), 2);
    }
    fn webs() -> Arc<dyn WebSource> {
        Arc::new(Web::new(cloak_agents::web::Network::LocalOnly))
    }

    #[test]
    fn the_tools_are_there() {
        let t = tools(&Group::DEFAULT, webs());
        let names: Vec<String> = t.tools.iter().map(|t| t.spec().name).collect();
        for n in [
            "web_fetch",
            "web_search",
            "seal",
            "memory_search",
            "egress_status",
        ] {
            assert!(names.iter().any(|x| x == n), "{n} in {names:?}");
        }
        // Send and open stay off unless listed.
        for n in ["send_message", "send_file", "open_sealed", "secrets_list"] {
            assert!(!names.iter().any(|x| x == n), "{n} in {names:?}");
        }
        let lines = describe(&t.groups);
        assert!(
            lines.iter().any(|l| l.starts_with("web: web_fetch")),
            "{lines:?}"
        );
        let off = lines.last().unwrap();
        assert!(off.contains("send") && off.contains("[tools]"), "{off}");
    }

    /// A file `seal` (or `send_file`, `open_sealed`) reads is checked as
    /// `read` checks it, and where it writes as `write` does.
    #[test]
    fn agent_tool_files_are_checked_like_reads() {
        let t = tools(&Group::DEFAULT, webs());
        let seal = t.tools.iter().find(|t| t.spec().name == "seal").unwrap();
        let dir = tempfile::tempdir().unwrap();
        let ctx = crate::tools::testing::context(dir.path());
        if let Ok(home) = std::env::var("HOME") {
            let key = serde_json::json!({"to": ["me"], "path": format!("{home}/.ssh/id_ed25519")});
            assert!(seal.protected(&key, &ctx).is_some());
            assert!(seal.risky(&key, &ctx).is_some());
        }
        let inside = serde_json::json!({"to": ["me"], "path": "notes.txt"});
        assert!(seal.risky(&inside, &ctx).is_none());
        assert!(seal.protected(&inside, &ctx).is_none());
        let hook =
            serde_json::json!({"to": ["me"], "text": "x", "output": ".git/hooks/pre-commit"});
        assert!(seal.protected(&hook, &ctx).is_some());
        let away = serde_json::json!({"to": ["me"], "text": "x", "output": "/tmp/elsewhere.age"});
        assert!(seal.risky(&away, &ctx).is_some());
    }

    #[test]
    fn groups_pick_the_tools() {
        let t = tools(&[Group::Send, Group::Secrets], webs());
        let names: Vec<String> = t.tools.iter().map(|t| t.spec().name).collect();
        for n in ["send_message", "send_file", "secrets_list", "egress_status"] {
            assert!(names.iter().any(|x| x == n), "{n} in {names:?}");
        }
        for n in ["web_fetch", "seal", "memory_search"] {
            assert!(!names.iter().any(|x| x == n), "{n} in {names:?}");
        }
        let on: Vec<&str> = t.groups.iter().map(|(g, _)| g.name()).collect();
        assert_eq!(on, ["send", "secrets", "policy"]);
    }

    fn network(args: &[&str]) -> Arc<Network> {
        use clap::Parser;
        #[derive(Parser)]
        struct A {
            #[arg(long)]
            direct: bool,
            #[command(flatten)]
            vpn: cloak_reqwest::cli::VpnArgs,
            #[command(flatten)]
            tor: cloak_reqwest::cli::TorArgs,
        }
        let mut all = vec!["x"];
        all.extend(args);
        let a = A::try_parse_from(all).unwrap();
        Network::new(a.direct, a.vpn, a.tor)
    }

    #[tokio::test]
    async fn the_web_tools_leave_the_sessions_way() {
        // The command line's route is the web tools' own.
        let n = network(&["--tor"]);
        assert_eq!(SessionWebs::new(n).own(), Some(Route::Tor));
        let n = network(&["--direct", "--country", "se"]);
        let webs = SessionWebs::new(n.clone());
        assert_eq!(webs.own(), Some(Route::Direct));
        assert_eq!(webs.others.vpn_args().unwrap().country, ["se"]);
        // Over the session's connector: here, none (direct, as asked).
        let web = webs.web(&Route::Direct).await.unwrap();
        assert_eq!(web.network().name(), "direct");
        // Offline: no web by any route.
        n.set_offline(true);
        let e = webs.web(&Route::Direct).await.err().unwrap();
        assert!(e.contains("offline"), "{e}");
        n.set_offline(false);
        // Switched to Tor (`/route`): the own route follows.
        #[cfg(feature = "tor")]
        {
            n.adopt(&n.route_to(&CloudPlan::Tor).unwrap());
            assert_eq!(webs.own(), Some(Route::Tor));
        }
    }

    #[test]
    fn retention_and_profile_come_from_the_settings() {
        use cloak_agents::audit::Retention;
        let dir = tempfile::tempdir().unwrap();
        // No profile for `code`: its own default.
        let e = egress(dir.path(), None, false).unwrap();
        assert_eq!(e.profile().max_requests, Some(5_000));
        assert_eq!(e.retention(), Retention::default());
        let keep = Retention { days: 3, max: 10 };
        Profiles::update(dir.path(), |p| {
            p.log = keep;
            Ok(())
        })
        .unwrap();
        assert_eq!(egress(dir.path(), None, false).unwrap().retention(), keep);
    }
}
