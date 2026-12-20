//! The session's MCP servers: yours from code.toml, and a project's from
//! its `.mcp.json` once you approve them. Each has a status (connected,
//! failed, waiting for approval, turned off), and its tools, resources
//! and prompts, read again when the server says they changed. `/mcp`
//! shows them and reconnects, turns off or on, and approves; the tool
//! registry reads the tools from here ([`Hub::tools`]), so a change shows
//! up at the model's next request.
//!
//! A project's server never runs before you approve it (the approval is
//! kept sealed in the vault, for that exact definition: a change asks
//! again), and never with a looser sandbox than the default.
//!
//! A server at a URL that wants a sign-in shows "needs sign-in";
//! [`Hub::login`] starts one ([`super::oauth`]), [`Hub::finish_login`]
//! ends it and connects, [`Hub::logout`] forgets the tokens. Never for a
//! project's server that isn't approved.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use cloak_agents::egress::Egress;
use cloak_reqwest::vault::Zeroizing;
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel};

use super::http;
use super::import::ProjectServer;
use super::oauth;
use super::{Prompt, Resource, Server, Setup, TIMEOUT, launch};
use crate::config::McpServer;
use crate::net::{Network, Tone};
use crate::proxy::AuditLog;
use crate::sandbox::{Net, Sandbox};
use crate::secrets::Secrets;
use crate::slash::Trust;
use crate::tools::Tool;

/// Where a server is set up.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Origin {
    /// Your code.toml.
    User,
    /// A project's `.mcp.json` (this file).
    Project(PathBuf),
}

/// How a server is doing.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum Status {
    /// Starting.
    #[default]
    Starting,
    /// Up, its lists read.
    Connected,
    /// It couldn't be started or reached: why.
    Failed(String),
    /// A project's, waiting for your approval: it doesn't run.
    Pending,
    /// Turned off for this session.
    Disabled,
    /// At a URL, it wants a sign-in (`/mcp login NAME`).
    SignIn,
}

impl Status {
    /// "connected", "failed"...
    pub fn word(&self) -> &'static str {
        match self {
            Status::Starting => "starting",
            Status::Connected => "connected",
            Status::Failed(_) => "failed",
            Status::Pending => "waiting for approval",
            Status::Disabled => "off",
            Status::SignIn => "needs sign-in",
        }
    }
}

/// What a session gives its servers.
pub struct Env {
    /// The project.
    pub root: PathBuf,
    /// The session's sandbox (programs run at its level).
    pub sandbox: Arc<Sandbox>,
    /// The session's private folder.
    pub runtime: PathBuf,
    /// The vault.
    pub secrets: Arc<Secrets>,
    /// cloak-code itself (the sandbox's helper).
    pub exe: PathBuf,
    /// How cloud connections go.
    pub network: Arc<Network>,
    /// cloak-agents' egress policy and audit log.
    pub egress: Egress,
    /// The sandbox proxies' connections, for `/audit`.
    pub log: Arc<AuditLog>,
    /// The project servers you approved.
    pub trust: Trust,
    /// The cap on one tool answer, in characters.
    pub cap: usize,
    /// A server whose network nothing holds to cloak's proxy may start
    /// anyway: the system VPN covers it, or you allowed direct connections
    /// for commands (`--direct-commands`, `--direct`).
    pub covered: bool,
    /// `--ephemeral`: sign-ins are kept in memory only.
    pub ephemeral: bool,
}

#[derive(Default)]
struct State {
    status: Status,
    server: Option<Arc<Server>>,
    tools: Vec<Arc<dyn Tool>>,
    resources: Vec<Resource>,
    prompts: Vec<Prompt>,
    /// How it's reached ("VPN", "local"... for a URL; the proxy's for a
    /// program), and the colour.
    route: Option<(String, Tone)>,
    /// How it runs ("sandboxed (full)"... or "elsewhere").
    sandbox: String,
    /// The proxy a program's network goes through, kept across restarts.
    net: Option<Net>,
    /// Which connection is current (older ones' notifications are
    /// dropped).
    run: u64,
    /// A sign-in waiting for the browser.
    login: Option<Arc<oauth::Pending>>,
}

/// One server.
pub struct Entry {
    /// Its name.
    pub name: String,
    /// Where it's set up.
    pub origin: Origin,
    /// Its settings.
    pub server: McpServer,
    /// A project's definition as written (what's approved).
    raw: String,
    /// A project's: the vault secrets you gave it, by name (approved one
    /// by one, kept with the approval). Any other secret it names is
    /// never read for it.
    granted: Mutex<BTreeSet<String>>,
    st: Mutex<State>,
}

impl Entry {
    /// The program and its arguments, or the URL.
    pub fn what(&self) -> String {
        match (&self.server.url, &self.server.command) {
            (Some(u), _) => u.clone(),
            (None, Some(c)) => std::iter::once(c.clone())
                .chain(self.server.args.iter().cloned())
                .collect::<Vec<_>>()
                .join(" "),
            (None, None) => String::new(),
        }
    }

    fn trust_key(&self) -> Option<PathBuf> {
        match &self.origin {
            Origin::Project(f) => Some(PathBuf::from(format!("{}#{}", f.display(), self.name))),
            Origin::User => None,
        }
    }

    /// Where a grant of `secret` to this project server is kept (with
    /// the definition's text, so a change to it asks again).
    fn grant_key(&self, secret: &str) -> Option<PathBuf> {
        self.trust_key()
            .map(|k| PathBuf::from(format!("{}#secret:{secret}", k.display())))
    }

    /// Its settings as started: a project's without the secrets you
    /// didn't give it; yours as they are.
    pub fn effective(&self) -> McpServer {
        match self.origin {
            Origin::User => self.server.clone(),
            Origin::Project(_) => self.server.granted_only(&self.granted.lock().unwrap()),
        }
    }

    /// Everything it would be given, a line each, in full: the program
    /// and its arguments or the URL, each plain value from the file, and
    /// each vault secret it asks for (and whether you gave it).
    pub fn describe(&self) -> Vec<String> {
        let mut out = vec![match (&self.server.url, &self.server.command) {
            (Some(u), _) => format!("reaches {u}"),
            _ => format!("runs {}", self.what()),
        }];
        for (var, val) in &self.server.literal_env {
            out.push(format!("env {var} = {val:?} (from the file)"));
        }
        for (h, val) in &self.server.literal_headers {
            out.push(format!("header {h}: {val:?} (from the file)"));
        }
        let granted = self.granted.lock().unwrap();
        for (how, secret) in self.server.secrets_asked() {
            let state = match self.origin {
                Origin::User => "",
                Origin::Project(_) if granted.contains(&secret) => " (given)",
                Origin::Project(_) => " (not given: it asks)",
            };
            out.push(format!("{how} = your secret {secret}{state}"));
        }
        if let Some(w) = self.pin_warning() {
            out.push(w);
        }
        out
    }

    /// For a program started by a package launcher (`npx`, `uvx`...)
    /// without one exact version: what to say about it.
    pub fn pin_warning(&self) -> Option<String> {
        let c = self.server.command.as_deref()?;
        crate::pins::launch(c, &self.server.args)?.warning()
    }
}

/// Vault secrets a server asks for: (how it gets each, the secret).
pub type Asked = Vec<(String, String)>;

/// A server as `/mcp` shows it.
#[derive(Clone, Debug)]
pub struct View {
    /// Its name.
    pub name: String,
    /// Where it's set up.
    pub origin: Origin,
    /// "stdio", "http", "sse".
    pub transport: &'static str,
    /// The program or URL.
    pub what: String,
    /// How it's doing.
    pub status: Status,
    /// How many tools, resources, prompts it gives.
    pub tools: usize,
    /// Resources.
    pub resources: usize,
    /// Prompts.
    pub prompts: usize,
    /// How it's reached, and the colour (none until it's started).
    pub route: Option<(String, Tone)>,
    /// How it runs.
    pub sandbox: String,
    /// For a server that signs in (`/mcp login`): whether it is.
    pub signed_in: Option<bool>,
}

/// The session's MCP servers.
pub struct Hub {
    env: Env,
    entries: Vec<Arc<Entry>>,
    /// Where sign-ins are kept.
    store: Arc<oauth::Store>,
}

impl Hub {
    /// The servers in `user` (code.toml) and `project` (`.mcp.json`, not
    /// started until approved, unless approved before). Nothing starts
    /// until [`Hub::start_all`].
    pub fn new(
        env: Env,
        user: &BTreeMap<String, McpServer>,
        project: Vec<ProjectServer>,
    ) -> Arc<Hub> {
        let mut entries = Vec::new();
        for (name, server) in user {
            entries.push(Arc::new(Entry {
                name: name.clone(),
                origin: Origin::User,
                server: server.clone(),
                raw: String::new(),
                granted: Mutex::default(),
                st: Mutex::default(),
            }));
        }
        for p in project {
            let e = Entry {
                name: p.name,
                origin: Origin::Project(p.file),
                server: p.server,
                raw: p.raw,
                granted: Mutex::default(),
                st: Mutex::default(),
            };
            let approved = e.trust_key().is_some_and(|k| env.trust.trusted(&k, &e.raw));
            if approved {
                // Only the secrets given one by one, for this definition.
                let given: BTreeSet<String> = e
                    .server
                    .secrets_asked()
                    .into_iter()
                    .map(|(_, s)| s)
                    .filter(|s| {
                        e.grant_key(s)
                            .is_some_and(|k| env.trust.trusted(&k, &e.raw))
                    })
                    .collect();
                *e.granted.lock().unwrap() = given;
            } else {
                e.st.lock().unwrap().status = Status::Pending;
            }
            entries.push(Arc::new(e));
        }
        let store = oauth::Store::new(env.secrets.clone(), env.ephemeral);
        Arc::new(Hub {
            env,
            entries,
            store,
        })
    }

    /// Starts every server that may run, side by side. Returns what to
    /// tell the user (failures, a server without a sandbox).
    pub async fn start_all(self: &Arc<Self>) -> Vec<String> {
        let due: Vec<Arc<Entry>> = self
            .entries
            .iter()
            .filter(|e| e.st.lock().unwrap().status == Status::Starting)
            .cloned()
            .collect();
        let results = futures_util::future::join_all(due.iter().map(|e| self.connect(e))).await;
        let mut warnings = Vec::new();
        for (r, e) in results.into_iter().zip(&due) {
            match r {
                Ok(Some(w)) => warnings.push(w),
                Ok(None) => {}
                Err(_) if e.st.lock().unwrap().status == Status::SignIn => warnings.push(format!(
                    "MCP server {0} needs a sign-in: /mcp login {0} (or, with a token of \
                         your own, set `bearer` for it)",
                    e.name
                )),
                Err(err) if err.starts_with(&format!("MCP server {}", e.name)) => {
                    warnings.push(err)
                }
                Err(err) => warnings.push(format!("MCP server {}: {err}", e.name)),
            }
        }
        warnings
    }

    fn entry(&self, name: &str) -> Result<&Arc<Entry>, String> {
        self.entries
            .iter()
            .find(|e| e.name == name)
            .ok_or_else(|| format!("there's no MCP server called {name}: /mcp lists them"))
    }

    /// Starts (or starts again) one server and reads its lists. Ok: a
    /// warning to show, if any.
    async fn connect(self: &Arc<Self>, e: &Arc<Entry>) -> Result<Option<String>, String> {
        let run = {
            let mut st = e.st.lock().unwrap();
            st.status = Status::Starting;
            st.server = None;
            st.tools.clear();
            st.resources.clear();
            st.prompts.clear();
            st.run += 1;
            st.run
        };
        let (tx, rx) = unbounded_channel();
        let unauthorized = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let started = self.start(e, tx, &unauthorized).await;
        let sign_in = http::uses_sign_in(&e.server);
        let fail = |why: String| {
            let mut st = e.st.lock().unwrap();
            if st.run == run {
                st.status = if sign_in && unauthorized.load(std::sync::atomic::Ordering::SeqCst) {
                    Status::SignIn
                } else {
                    Status::Failed(why.clone())
                };
            }
            Err(why)
        };
        let (server, warning) = match started {
            Ok(s) => s,
            Err(why) => return fail(why),
        };
        let info = server.info().await;
        let caps = &info["capabilities"];
        let tools = if caps.get("tools").is_some() || !caps.is_object() {
            match server.tools(self.env.cap).await {
                Ok(t) => t,
                Err(why) => return fail(why),
            }
        } else {
            Vec::new()
        };
        let resources = if caps.get("resources").is_some() {
            server.resources().await.unwrap_or_default()
        } else {
            Vec::new()
        };
        let prompts = if caps.get("prompts").is_some() {
            server.prompts().await.unwrap_or_default()
        } else {
            Vec::new()
        };
        {
            let mut st = e.st.lock().unwrap();
            if st.run != run {
                // Turned off (or started again) meanwhile.
                return Ok(None);
            }
            st.status = Status::Connected;
            st.server = Some(server);
            st.tools = tools;
            st.resources = resources;
            st.prompts = prompts;
        }
        tokio::spawn(listen(Arc::downgrade(self), e.clone(), run, rx));
        Ok(warning)
    }

    /// Starts its program, or reaches its URL.
    async fn start(
        &self,
        e: &Arc<Entry>,
        notes: UnboundedSender<String>,
        unauthorized: &Arc<std::sync::atomic::AtomicBool>,
    ) -> Result<(Arc<Server>, Option<String>), String> {
        let env = &self.env;
        let timeout = e.server.timeout.map(Duration::from_secs).unwrap_or(TIMEOUT);
        // A project's server: only the secrets you gave it.
        let settings = e.effective();
        if e.server.url.is_some() {
            let way = http::way(&e.name, &e.server, &env.network, &env.egress).await?;
            {
                let mut st = e.st.lock().unwrap();
                st.route = Some((way.label.clone(), way.tone));
                st.sandbox = "runs elsewhere (not on this machine's sandbox)".into();
            }
            let mut remote = http::Remote::new(&e.name, &settings, &way, env.secrets.clone());
            remote.unauthorized = unauthorized.clone();
            if http::uses_sign_in(&e.server) {
                let url = e.server.url.clone().unwrap_or_default();
                remote = remote.with_auth(oauth::Auth::new(
                    &e.name,
                    &url,
                    self.store.clone(),
                    self.reach(e),
                ));
            }
            let server = Server::start(&e.name, Box::new(remote), timeout, notes).await?;
            return Ok((server, None));
        }
        // A program: its own proxy (its socket outside anything it can
        // write), so its connections are decided and logged as mcp:NAME.
        let kept = e.st.lock().unwrap().net.clone();
        let net = match kept {
            Some(n) => n,
            None => {
                let n = crate::external::proxy_for(
                    env.network.clone(),
                    env.egress.clone(),
                    &format!("mcp:{}", e.name),
                    env.log.clone(),
                    &env.runtime
                        .join(format!("proxy-mcp-{:08x}", rand::random::<u32>())),
                )
                .await?;
                e.st.lock().unwrap().net = Some(n.clone());
                n
            }
        };
        let (launch, warning) = launch(
            &e.name,
            &settings,
            net,
            &Setup {
                root: &env.root,
                sandbox: &env.sandbox,
                runtime: &env.runtime,
                secrets: &env.secrets,
                exe: env.exe.clone(),
            },
        )?;
        // Offline: a program whose network nothing enforces isn't started.
        if env.network.is_offline() && !launch.sandbox.network_enforced() {
            return Err(format!(
                "not started in offline mode: where it would run ({}), nothing keeps it off \
                 the network",
                launch.sandbox.label()
            ));
        }
        // Nor, unless that's covered, one that could connect directly.
        if !env.covered && !launch.sandbox.network_enforced() {
            return Err(format!(
                "not started: where it would run ({}), nothing keeps its network to cloak's \
                 proxy. To start it, {}",
                launch.sandbox.label(),
                crate::sandbox::unenforced_fix()
            ));
        }
        {
            let route = match env.network.plan() {
                Ok(p) => format!("cloak's proxy, {}", crate::net::plan_label(&p)),
                Err(_) => "cloak's proxy (no route out)".into(),
            };
            let tone = if env.network.is_direct() {
                Tone::Warning
            } else {
                Tone::Normal
            };
            let mut st = e.st.lock().unwrap();
            st.route = Some((route, tone));
            st.sandbox = launch.sandbox.label();
        }
        let server = Server::start(&e.name, Box::new(launch), timeout, notes).await?;
        Ok((server, warning))
    }

    /// Reads one of a server's lists again, as its notification says.
    async fn refresh(&self, e: &Entry, run: u64, method: &str) {
        let server = {
            let st = e.st.lock().unwrap();
            if st.run != run {
                return;
            }
            match &st.server {
                Some(s) => s.clone(),
                None => return,
            }
        };
        match method {
            "notifications/tools/list_changed" => {
                if let Ok(t) = server.tools(self.env.cap).await {
                    let mut st = e.st.lock().unwrap();
                    if st.run == run {
                        st.tools = t;
                    }
                }
            }
            "notifications/resources/list_changed" => {
                if let Ok(r) = server.resources().await {
                    let mut st = e.st.lock().unwrap();
                    if st.run == run {
                        st.resources = r;
                    }
                }
            }
            "notifications/prompts/list_changed" => {
                if let Ok(p) = server.prompts().await {
                    let mut st = e.st.lock().unwrap();
                    if st.run == run {
                        st.prompts = p;
                    }
                }
            }
            _ => {}
        }
    }

    /// Whether server `name` is reached at a URL (what it says comes from
    /// elsewhere), not a program here (which may read this machine's
    /// files).
    pub fn remote(&self, name: &str) -> bool {
        self.entries
            .iter()
            .any(|e| e.name == name && e.server.url.is_some())
    }

    /// Tells the exfiltration guard about text a server gave: a remote
    /// server's is public content read from outside (`sent`: what was
    /// asked, which it doesn't vouch for); a program's may be this
    /// machine's, so its distinctive words stay guarded.
    pub fn note(&self, session: &cloak_agents::Session, server: &str, text: &str, sent: &str) {
        if self.remote(server) {
            session.note_read(text, sent);
        } else {
            session.note_local(text);
        }
    }

    /// The running servers whose network nothing keeps to cloak's
    /// routing (off in offline mode).
    pub fn unenforced(&self) -> Vec<String> {
        self.entries
            .iter()
            .filter(|e| {
                let st = e.st.lock().unwrap();
                matches!(st.status, Status::Connected)
                    && st.server.as_ref().is_some_and(|s| !s.network_enforced())
            })
            .map(|e| e.name.clone())
            .collect()
    }

    /// The servers' names.
    pub fn names(&self) -> Vec<String> {
        self.entries.iter().map(|e| e.name.clone()).collect()
    }

    /// Every server, as `/mcp` shows it.
    pub fn views(&self) -> Vec<View> {
        self.entries
            .iter()
            .map(|e| {
                let signed_in = self.signed_in(e);
                let st = e.st.lock().unwrap();
                View {
                    name: e.name.clone(),
                    origin: e.origin.clone(),
                    transport: e.server.transport_name(),
                    what: e.what(),
                    status: st.status.clone(),
                    tools: st.tools.len(),
                    resources: st.resources.len(),
                    prompts: st.prompts.len(),
                    route: st.route.clone(),
                    sandbox: st.sandbox.clone(),
                    signed_in,
                }
            })
            .collect()
    }

    fn signed_in(&self, e: &Entry) -> Option<bool> {
        if !http::uses_sign_in(&e.server) {
            return None;
        }
        let url = e.server.url.as_deref().unwrap_or("");
        let saved = self.store.signed_in(&e.name, url);
        let st = e.st.lock().unwrap();
        // Shown for servers that asked for one, or have one.
        (saved || st.status == Status::SignIn || st.login.is_some()).then_some(saved)
    }

    fn reach(&self, e: &Entry) -> oauth::Reach {
        oauth::Reach {
            name: e.name.clone(),
            server: e.server.clone(),
            network: self.env.network.clone(),
            egress: self.env.egress.clone(),
        }
    }

    /// The server `name`, if it can sign in now.
    fn can_sign_in(&self, name: &str) -> Result<Arc<Entry>, String> {
        let e = self.entry(name)?.clone();
        if e.server.url.is_none() {
            return Err(format!(
                "MCP server {name} is a program here: there's nothing to sign in to"
            ));
        }
        if !http::uses_sign_in(&e.server) {
            return Err(format!(
                "MCP server {name} has its token set in code.toml (`bearer` or an \
                 Authorization header): remove that to sign in instead"
            ));
        }
        let status = e.st.lock().unwrap().status.clone();
        match status {
            Status::Pending => Err(format!(
                "MCP server {name} is waiting for your approval: /mcp approve {name} first"
            )),
            Status::Disabled => Err(format!(
                "MCP server {name} is off for this session: /mcp enable {name} first"
            )),
            _ => Ok(e),
        }
    }

    /// Starts signing in to server `name`: finds its sign-in server,
    /// registers, and listens for the browser on 127.0.0.1. Show
    /// [`oauth::Pending::url`] for the user to open; then
    /// [`Hub::finish_login`].
    pub async fn login(&self, name: &str) -> Result<Arc<oauth::Pending>, String> {
        let e = self.can_sign_in(name)?;
        let url = e.server.url.clone().unwrap_or_default();
        let p = Arc::new(oauth::begin(&self.reach(&e), &url).await?);
        e.st.lock().unwrap().login = Some(p.clone());
        Ok(p)
    }

    /// The sign-in to `name` that's waiting, if any.
    pub fn pending_login(&self, name: &str) -> Option<Arc<oauth::Pending>> {
        self.entry(name).ok()?.st.lock().unwrap().login.clone()
    }

    /// Ends the sign-in to `name`: the code from the browser's redirect
    /// (`pasted`: the address it ended on, else waits for it), traded for
    /// tokens, kept; then connects. Ok: a warning to show, if any.
    pub async fn finish_login(
        self: &Arc<Self>,
        name: &str,
        pasted: Option<&str>,
    ) -> Result<Option<String>, String> {
        let e = self.can_sign_in(name)?;
        let p =
            e.st.lock()
                .unwrap()
                .login
                .clone()
                .ok_or_else(|| format!("no sign-in to {name} is waiting: /mcp login {name}"))?;
        let code = match pasted {
            Some(t) => p.pasted(t),
            None => p.wait(oauth::LOGIN_TIMEOUT).await,
        };
        let code = match code {
            Ok(c) => Zeroizing::new(c),
            Err(why) => {
                // A wrong paste leaves the sign-in waiting; anything else
                // ends it.
                if pasted.is_none() {
                    e.st.lock().unwrap().login = None;
                }
                return Err(why);
            }
        };
        e.st.lock().unwrap().login = None;
        let saved = oauth::exchange(&self.reach(&e), &p, &code).await?;
        self.store.save(name, &saved)?;
        self.connect(&e).await
    }

    /// Forgets the sign-in to `name` (and any waiting) and disconnects
    /// it. Whether there was one.
    pub fn logout(&self, name: &str) -> Result<bool, String> {
        let e = self.entry(name)?;
        if !http::uses_sign_in(&e.server) {
            return Err(format!("MCP server {name} doesn't sign in"));
        }
        let had = self.store.remove(name);
        let mut st = e.st.lock().unwrap();
        st.login = None;
        if !matches!(st.status, Status::Pending | Status::Disabled) {
            st.status = Status::SignIn;
            st.server = None;
            st.tools.clear();
            st.resources.clear();
            st.prompts.clear();
            st.run += 1;
        }
        Ok(had)
    }

    /// The project's servers waiting for approval: name, program or URL,
    /// and whether an earlier version was approved (it changed since).
    pub fn pending(&self) -> Vec<(String, String, bool)> {
        self.entries
            .iter()
            .filter(|e| e.st.lock().unwrap().status == Status::Pending)
            .map(|e| {
                let seen = e.trust_key().is_some_and(|k| self.env.trust.seen(&k));
                (e.name.clone(), e.what(), seen)
            })
            .collect()
    }

    /// Server `name`'s description in full ([`Entry::describe`]), and the
    /// vault secrets it asks for that it hasn't been given: (how it gets
    /// it, the secret).
    pub fn asks(&self, name: &str) -> Result<(Vec<String>, Asked), String> {
        let e = self.entry(name)?;
        let granted = e.granted.lock().unwrap().clone();
        let missing = match e.origin {
            Origin::User => Vec::new(),
            Origin::Project(_) => e
                .server
                .secrets_asked()
                .into_iter()
                .filter(|(_, s)| !granted.contains(s))
                .collect(),
        };
        Ok((e.describe(), missing))
    }

    /// Approves a project's server (remembered, for this definition) and
    /// starts it, with the vault secrets in `grants` (each remembered
    /// with it; any other it names is never read). A server that's
    /// approved already may be approved again to give it more. Ok: a
    /// warning to show, if any.
    pub async fn approve(
        self: &Arc<Self>,
        name: &str,
        grants: &[String],
    ) -> Result<Option<String>, String> {
        let e = self.entry(name)?.clone();
        let pending = e.st.lock().unwrap().status == Status::Pending;
        let (_, missing) = self.asks(name)?;
        if !pending && (missing.is_empty() || e.trust_key().is_none()) {
            return Err(format!("MCP server {name} isn't waiting for approval"));
        }
        let asked: BTreeSet<String> = e
            .server
            .secrets_asked()
            .into_iter()
            .map(|(_, s)| s)
            .collect();
        if let Some(k) = e.trust_key() {
            self.env.trust.trust(&k, &e.raw)?;
            let mut granted = e.granted.lock().unwrap().clone();
            for g in grants.iter().filter(|g| asked.contains(*g)) {
                if let Some(gk) = e.grant_key(g) {
                    self.env.trust.trust(&gk, &e.raw)?;
                }
                granted.insert(g.clone());
            }
            *e.granted.lock().unwrap() = granted;
        }
        self.connect(&e).await
    }

    /// Starts a server again (its crash count starts over).
    pub async fn reconnect(self: &Arc<Self>, name: &str) -> Result<Option<String>, String> {
        let e = self.entry(name)?.clone();
        if e.st.lock().unwrap().status == Status::Pending {
            return Err(format!(
                "MCP server {name} is waiting for your approval: /mcp approve {name}"
            ));
        }
        self.connect(&e).await
    }

    /// Turns a server on again for this session.
    pub async fn enable(self: &Arc<Self>, name: &str) -> Result<Option<String>, String> {
        let e = self.entry(name)?.clone();
        match e.st.lock().unwrap().status {
            Status::Disabled => {}
            Status::Pending => {
                return Err(format!(
                    "MCP server {name} is waiting for your approval: /mcp approve {name}"
                ));
            }
            _ => return Err(format!("MCP server {name} is on")),
        }
        self.connect(&e).await
    }

    /// Turns a server off for this session: it stops, its tools go.
    pub fn disable(&self, name: &str) -> Result<(), String> {
        let e = self.entry(name)?;
        let mut st = e.st.lock().unwrap();
        match st.status {
            Status::Disabled => return Err(format!("MCP server {name} is off already")),
            Status::Pending => {
                return Err(format!(
                    "MCP server {name} doesn't run: it's waiting for your approval"
                ));
            }
            _ => {}
        }
        st.status = Status::Disabled;
        st.server = None;
        st.tools.clear();
        st.resources.clear();
        st.prompts.clear();
        st.run += 1;
        Ok(())
    }

    /// The tools of the servers that are up.
    pub fn tools(&self) -> Vec<Arc<dyn Tool>> {
        self.entries
            .iter()
            .flat_map(|e| e.st.lock().unwrap().tools.clone())
            .collect()
    }

    /// The resources of the servers that are up: (server, resource).
    pub fn resources(&self) -> Vec<(String, Resource)> {
        self.entries
            .iter()
            .flat_map(|e| {
                let st = e.st.lock().unwrap();
                st.resources
                    .iter()
                    .map(|r| (e.name.clone(), r.clone()))
                    .collect::<Vec<_>>()
            })
            .collect()
    }

    /// The prompts of the servers that are up: (server, prompt).
    pub fn prompts(&self) -> Vec<(String, Prompt)> {
        self.entries
            .iter()
            .flat_map(|e| {
                let st = e.st.lock().unwrap();
                st.prompts
                    .iter()
                    .map(|p| (e.name.clone(), p.clone()))
                    .collect::<Vec<_>>()
            })
            .collect()
    }

    /// The prompt a command names (`mcp__SERVER__PROMPT`).
    pub fn find_prompt(&self, command: &str) -> Option<(String, Prompt)> {
        let rest = command.strip_prefix("mcp__")?;
        let (server, prompt) = rest.split_once("__")?;
        self.prompts()
            .into_iter()
            .find(|(s, p)| s == server && p.name == prompt)
    }

    fn server(&self, name: &str) -> Result<Arc<Server>, String> {
        let e = self.entry(name)?;
        let st = e.st.lock().unwrap();
        match (&st.status, &st.server) {
            (Status::Connected, Some(s)) => Ok(s.clone()),
            (s, _) => Err(format!("MCP server {name} is {}", s.word())),
        }
    }

    /// A resource's text.
    pub async fn read(&self, server: &str, uri: &str) -> Result<String, String> {
        self.server(server)?.read_resource(uri).await
    }

    /// A prompt, filled in.
    pub async fn prompt(
        &self,
        server: &str,
        name: &str,
        arguments: &serde_json::Map<String, serde_json::Value>,
    ) -> Result<String, String> {
        self.server(server)?.get_prompt(name, arguments).await
    }
}

/// Reads the server's notifications for as long as this connection is
/// the current one.
async fn listen(hub: Weak<Hub>, e: Arc<Entry>, run: u64, mut rx: UnboundedReceiver<String>) {
    while let Some(method) = rx.recv().await {
        let Some(h) = hub.upgrade() else { break };
        if e.st.lock().unwrap().run != run {
            break;
        }
        h.refresh(&e, run, &method).await;
    }
}
