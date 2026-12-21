//! The browser tools' browser: a Chrome, Chromium, Edge or Brave you
//! already have, started headless with a throwaway profile, driven over
//! the DevTools protocol ([`cdp`]). Off unless you turn it on
//! (`[browser] enabled = true`); nothing extra is needed to build cloak
//! code, and it never opens anything in your own browser.
//!
//! What keeps it private:
//!
//! - **Its own profile**, in a temporary folder only you can open,
//!   deleted when the browser closes (`browser_close`, or the session
//!   ending). No cookies, history or logins of yours.
//! - **Every connection through cloak code's proxy** ([`crate::proxy`]),
//!   so through the session's route (the VPN or Tor), decided by the
//!   `code` egress profile and in the audit log (`browser`). Names are
//!   looked up only at the far end; QUIC, WebRTC's UDP and prefetching
//!   are off ([`launch::args`]). This machine is reachable only on the
//!   ports you name (`[browser] local_ports`, a dev server).
//! - **Each site isolated**, as cloak-web isolates fetches: a site
//!   (`example.com` and its subdomains) gets a browser context of its own
//!   (cookies, storage, cache) and a proxy credential of its own, so its
//!   connections leave on a Tor circuit or VPN stream of their own. A link
//!   or form that leads to another site is stopped: the model opens it
//!   with `browser_navigate`, in a fresh context.
//! - **The exfiltration guard sees it**: every top-level navigation and
//!   every request with a body (a form post) is checked like `web_fetch`'s
//!   requests, and what the model types into a page is checked before
//!   it's typed. What a page says marks the session as having read
//!   untrusted content.
//! - **Sandboxed** where the system allows (cloak code's sandbox, with
//!   the profile as the only writable folder and the network only to the
//!   proxy). Where its network can't be held to the proxy (no sandbox,
//!   Windows), the same rule as for commands holds
//!   ([`crate::sandbox::unenforced`], decided at the start of the
//!   session): it doesn't start unless cloak's system-wide VPN is up with
//!   the kill switch, or you allowed direct connections
//!   (`--direct-commands`, `--direct`).
//! - **Looks like cloak-web**: the same Chrome-on-Windows User-Agent and
//!   client hints as cloak-web's requests, and the session's `[identity]`
//!   languages and time zone (English and UTC by default).

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use cloak_agents::egress::{Egress as Policy, Request};
use cloak_agents::tool::{Confirm, Refuse};
use serde_json::{Value, json};
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender};
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;

use crate::agent::UiEvent;
use crate::external::Proc;
use crate::net::Network;
use crate::proxy::{self, AuditLog, Done, Record, Route};
use crate::sandbox::{Level, Net, Policy as SandboxPolicy, Sandbox, Unenforced};
use crate::tools::Context;

pub mod cdp;
pub mod launch;
pub mod snapshot;
#[doc(hidden)]
pub mod testing;

use cdp::{Cdp, Event, Wire};

/// What `[browser]` in code.toml says, checked.
#[derive(Clone, Debug)]
pub struct Settings {
    /// The browser's path (else `CLOAK_CODE_BROWSER`, else the first one
    /// found).
    pub path: Option<PathBuf>,
    /// Ports on this machine pages may reach (a dev server).
    pub local_ports: Vec<u16>,
    /// How long a page may take to load, and the browser to answer.
    pub timeout: Duration,
    /// The pages' size in pixels, exactly (computer use's display size);
    /// unset: the window's.
    pub viewport: Option<(u32, u32)>,
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            path: None,
            local_ports: Vec::new(),
            timeout: Duration::from_secs(30),
            viewport: None,
        }
    }
}

/// What starting a browser takes.
pub struct Spec {
    /// The program.
    pub program: PathBuf,
    /// Its arguments ([`launch::args`]).
    pub args: Vec<String>,
    /// Its profile folder (where it runs, and the only one it may write).
    pub profile: PathBuf,
    /// The sandbox it runs in.
    pub sandbox: Arc<Sandbox>,
}

/// A started browser.
pub struct Started {
    /// Its DevTools messages.
    pub wire: Wire,
    /// Its process (stopped with everything it started when dropped);
    /// none for a fake.
    pub proc: Option<Proc>,
}

/// Finds and starts browsers: [`launch::Real`], or the tests' fake.
#[async_trait::async_trait]
pub trait Launcher: Send + Sync {
    /// The program to start (`configured`: the settings' path).
    fn find(&self, configured: Option<&Path>) -> Result<PathBuf, String>;
    /// Starts it.
    async fn launch(&self, spec: &Spec) -> Result<Started, String>;
}

/// The site a host belongs to, for isolation: the host's last two labels
/// (three under a two-letter country's `co.`, `com.`, `org.`...), an
/// address as it is. An approximation of the public suffix list that
/// errs toward keeping things apart.
pub fn site_of(host: &str) -> String {
    let h = host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if h.parse::<std::net::IpAddr>().is_ok() {
        return h;
    }
    let labels: Vec<&str> = h.split('.').collect();
    let n = labels.len();
    if n <= 2 {
        return h;
    }
    let second = labels[n - 2];
    let take = if labels[n - 1].len() == 2
        && matches!(
            second,
            "co" | "com" | "net" | "org" | "gov" | "ac" | "edu" | "or" | "ne" | "go" | "gob"
        ) {
        3
    } else {
        2
    };
    labels[n - take..].join(".")
}

/// Whether `url` is this machine at one of `ports`.
pub fn is_local(url: &str, ports: &[u16]) -> bool {
    let host = crate::permissions::url_host(url);
    let this = host == "localhost"
        || host.ends_with(".localhost")
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback());
    this && crate::net::host_port(url).is_ok_and(|(_, p)| ports.contains(&p))
}

/// Why the browser doesn't start in this sandbox (`sandbox`, its label):
/// its network can't be held to cloak's proxy, and neither the
/// system-wide VPN nor your opt-in covers it ([`crate::sandbox::unenforced`]).
pub fn unenforced_refusal(sandbox: &str) -> String {
    format!(
        "the browser doesn't start: this sandbox ({sandbox}) can't keep its network to cloak's \
         proxy, so it could connect directly, from your IP address. To use it, {}",
        crate::sandbox::unenforced_fix()
    )
}

/// Where a tab's pages asked to connect (`host`, port): the proxy lets
/// only those through, so nothing the browser does on its own
/// (preconnecting, background requests) leaves under a site's name.
type Expected = Arc<Mutex<std::collections::HashSet<(String, u16)>>>;

fn expect_key(host: &str, port: u16) -> (String, u16) {
    (
        host.trim_start_matches('[')
            .trim_end_matches(']')
            .trim_end_matches('.')
            .to_ascii_lowercase(),
        port,
    )
}

/// The tab the event handler works for.
#[derive(Clone)]
struct TabInfo {
    expected: Expected,
    session: String,
    site: String,
    frame: String,
    user: String,
    pass: String,
    egress: Policy,
    local: bool,
}

/// What the browser's event handler shares with the tools.
struct Shared {
    network: Arc<Network>,
    local_ports: Vec<u16>,
    /// The running tool call's way to ask (none between calls: refused).
    call: Mutex<Option<(UnboundedSender<UiEvent>, CancellationToken)>>,
    tab: Mutex<Option<TabInfo>>,
    /// What was stopped since the last result, for the model.
    notes: Mutex<Vec<String>>,
    /// Loads of the main frame finished, and navigations started.
    loads: watch::Sender<u64>,
    navs: watch::Sender<u64>,
    /// Navigations of the main frame stopped here.
    stopped: std::sync::atomic::AtomicU64,
}

impl Shared {
    fn note(&self, n: String) {
        let mut v = self.notes.lock().unwrap();
        if v.len() < 20 && !v.contains(&n) {
            v.push(n);
        }
    }

    fn confirm(&self) -> Box<dyn Confirm> {
        match self.call.lock().unwrap().clone() {
            Some((events, cancel)) => Box::new(crate::agents::Asker {
                tool: "browser".into(),
                events,
                cancel,
            }),
            None => Box::new(Refuse),
        }
    }
}

/// The proxy policy of one site's context: the egress policy, logged as
/// `browser`, under the site's own isolation key.
struct SiteEgress {
    expected: Expected,
    egress: Policy,
    log: Arc<AuditLog>,
    asked: crate::agents::Asked,
    key: String,
    site: String,
}

impl proxy::Egress for SiteEgress {
    fn open(&self, host: &str, port: u16, route: &Route) -> Result<Done, String> {
        self.asked.ask(host, port);
        let ip = host.parse().ok();
        let name = if ip.is_some() { None } else { Some(host) };
        let permit = self
            .egress
            .connection_by("browser", name, ip, port, route)
            .map_err(|e| format!("browser: {e}"))?;
        Ok(Box::new(move |bytes, failed| match failed {
            None => permit.finish(bytes),
            Some(why) => permit.fail(bytes, why),
        }))
    }

    fn record(&self, mut record: Record) {
        crate::agents::log_refusal(&self.egress, &self.asked, "browser", &record);
        record.note = format!("browser ({}): {}", self.site, record.note);
        proxy::Egress::record(&*self.log, record);
    }

    fn who(&self) -> String {
        "browser".into()
    }

    fn isolation(&self) -> Option<String> {
        Some(self.key.clone())
    }

    fn admit(&self, host: &str, port: u16) -> Result<(), String> {
        if self
            .expected
            .lock()
            .unwrap()
            .contains(&expect_key(host, port))
        {
            Ok(())
        } else {
            Err(format!(
                "{host}:{port}: not for a request a page made (the browser connecting on its \
                 own), refused"
            ))
        }
    }
}

/// The default credential's policy: nothing (only sites' credentials
/// are given to the browser).
struct Nothing(Arc<AuditLog>);

impl proxy::Egress for Nothing {
    fn open(&self, _: &str, _: u16, _: &Route) -> Result<Done, String> {
        Err("the browser's connections go out per site only".into())
    }
    fn record(&self, record: Record) {
        proxy::Egress::record(&*self.0, record);
    }
    fn who(&self) -> String {
        "browser".into()
    }
}

/// A temporary profile folder, deleted when dropped.
struct Profile(PathBuf);

impl Profile {
    fn new() -> Result<Profile, String> {
        // Where the temporary folder really is (on macOS `/var` is a
        // link to `/private/var`): its settings are written without
        // following links.
        let tmp = std::env::temp_dir();
        let tmp = tmp.canonicalize().unwrap_or(tmp);
        let dir = tmp.join(format!("cloak-code-browser-{:016x}", rand::random::<u64>()));
        crate::external::private_dir(&dir)?;
        Ok(Profile(dir))
    }
}

impl Drop for Profile {
    fn drop(&mut self) {
        let p = self.0.clone();
        // The browser (stopped just before) may hold files a moment:
        // tried here first, so it's gone before the program exits, then
        // again in the background.
        for _ in 0..5 {
            if std::fs::remove_dir_all(&p).is_ok() || !p.exists() {
                return;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        std::thread::spawn(move || {
            for _ in 0..20 {
                if std::fs::remove_dir_all(&p).is_ok() || !p.exists() {
                    return;
                }
                std::thread::sleep(Duration::from_millis(150));
            }
        });
    }
}

/// One site's tab.
struct Tab {
    context: String,
    session: String,
    auth: String,
    site: String,
    local: bool,
}

/// A running browser.
struct Live {
    cdp: Arc<Cdp>,
    tab: Option<Tab>,
    refs: HashMap<String, i64>,
    /// What it is and how it's held: for results.
    about: String,
    task: tokio::task::JoinHandle<()>,
    // Dropped after the rest: the process, then its profile.
    _proc: Option<Proc>,
    _profile: Profile,
}

impl Drop for Live {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// A page as read.
#[derive(Debug, Default, Clone)]
pub struct Page {
    /// Its title.
    pub title: String,
    /// Where it is now.
    pub url: String,
    /// Its text (`innerText`), cut.
    pub text: String,
    /// Its accessibility snapshot, with references.
    pub snapshot: String,
}

/// Run on an element: empty if text can be typed into it, else what it
/// is (`a button`, ...).
const TEXT_FIELD: &str = "function() { /* text-field */ \
    if (this.isContentEditable || this.tagName === 'TEXTAREA') return ''; \
    if (this.tagName === 'INPUT' && !['button', 'submit', 'reset', 'checkbox', 'radio', \
        'file', 'image', 'hidden', 'range', 'color'].includes(this.type)) return ''; \
    const kind = this.tagName === 'INPUT' ? this.type + ' input' : this.tagName.toLowerCase(); \
    return 'a ' + kind; }";

/// Most characters of a page's text given to the model.
pub const MAX_TEXT: usize = 20_000;
/// Most lines of a snapshot.
pub const MAX_LINES: usize = 400;

/// The session's browser: started when first used, one tab at a time.
pub struct Browser {
    settings: Settings,
    log: Arc<AuditLog>,
    runtime: PathBuf,
    launcher: Arc<dyn Launcher>,
    shared: Arc<Shared>,
    proxy: tokio::sync::Mutex<Option<Arc<proxy::Proxy>>>,
    live: tokio::sync::Mutex<Option<Live>>,
}

/// Clears the running call's way to ask when the call ends.
struct CallGuard<'a>(&'a Shared);

impl Drop for CallGuard<'_> {
    fn drop(&mut self) {
        *self.0.call.lock().unwrap() = None;
    }
}

impl Browser {
    /// A browser going out over `network`, its connections logged in
    /// `log`, its proxy's socket under `runtime`.
    pub fn new(
        settings: Settings,
        network: Arc<Network>,
        log: Arc<AuditLog>,
        runtime: PathBuf,
    ) -> Arc<Browser> {
        Browser::with_launcher(settings, network, log, runtime, Arc::new(launch::Real))
    }

    /// The same with another launcher (tests: a fake browser).
    pub fn with_launcher(
        settings: Settings,
        network: Arc<Network>,
        log: Arc<AuditLog>,
        runtime: PathBuf,
        launcher: Arc<dyn Launcher>,
    ) -> Arc<Browser> {
        let shared = Arc::new(Shared {
            network,
            local_ports: settings.local_ports.clone(),
            call: Mutex::default(),
            tab: Mutex::default(),
            notes: Mutex::default(),
            loads: watch::Sender::new(0),
            navs: watch::Sender::new(0),
            stopped: Default::default(),
        });
        Arc::new(Browser {
            settings,
            log,
            runtime,
            launcher,
            shared,
            proxy: tokio::sync::Mutex::default(),
            live: tokio::sync::Mutex::default(),
        })
    }

    /// The settings.
    pub fn settings(&self) -> &Settings {
        &self.settings
    }

    /// The site of the page open now, if any.
    pub fn current_site(&self) -> Option<String> {
        self.shared
            .tab
            .lock()
            .unwrap()
            .as_ref()
            .map(|t| t.site.clone())
    }

    /// Whether the page open now is on this machine (a port you named).
    pub fn current_is_local(&self) -> bool {
        self.shared
            .tab
            .lock()
            .unwrap()
            .as_ref()
            .is_some_and(|t| t.local)
    }

    /// The proxy the browser's contexts use (started once).
    pub async fn proxy(&self) -> Result<Arc<proxy::Proxy>, String> {
        let mut p = self.proxy.lock().await;
        if let Some(p) = p.as_ref() {
            return Ok(p.clone());
        }
        let started = proxy::start(
            self.shared.network.clone(),
            Arc::new(Nothing(self.log.clone())),
            &self.runtime.join("browser"),
        )
        .await
        .map_err(|e| format!("starting the browser's proxy: {e}"))?;
        for port in &self.settings.local_ports {
            started.allow_local_port(*port)?;
        }
        let started = Arc::new(started);
        *p = Some(started.clone());
        Ok(started)
    }

    fn enter(&self, ctx: &Context) -> CallGuard<'_> {
        *self.shared.call.lock().unwrap() = ctx.events.clone().map(|e| (e, ctx.cancel.clone()));
        self.shared.notes.lock().unwrap().clear();
        CallGuard(&self.shared)
    }

    /// The notes since the call started, as lines.
    fn take_notes(&self) -> Vec<String> {
        std::mem::take(&mut *self.shared.notes.lock().unwrap())
    }

    /// The sandbox for the browser: the session's kind, with the profile
    /// the only writable folder and the network only to the proxy.
    /// Whether it holds the browser (then Chrome's own sandbox is off).
    fn sandbox_for(
        &self,
        ctx: &Context,
        proxy: &proxy::Proxy,
        profile: &Path,
        program: &Path,
    ) -> (Sandbox, bool) {
        let level = ctx.sandbox.level().clone();
        // What holds where the network isn't enforced: as for commands.
        let unenforced = ctx.sandbox.unenforced().cloned();
        if let Level::Off(why) = &level {
            return (Sandbox::off(why), false);
        }
        let mut policy = SandboxPolicy::new(
            profile,
            Vec::new(),
            Net::Proxy {
                port: proxy.port,
                socket: proxy.socket.clone(),
                auth: proxy.auth.clone(),
            },
        );
        policy
            .home_readable
            .extend(crate::external::program_dirs(program));
        if let Ok(real) = std::fs::canonicalize(program)
            && let Some(dir) = real.parent().and_then(Path::parent)
        {
            // Chrome's own files sit next to it (`/opt/google/chrome`).
            policy.home_readable.push(dir.to_path_buf());
        }
        let holds = !matches!(level, Level::Job);
        let mut sandbox = ctx.sandbox.for_policy(policy);
        sandbox.set_unenforced(unenforced);
        (sandbox, holds)
    }

    /// Starts the browser if it isn't running.
    async fn ensure(&self, live: &mut Option<Live>, ctx: &Context) -> Result<(), String> {
        if live.as_ref().is_some_and(|l| l.cdp.alive()) {
            return Ok(());
        }
        *live = None;
        *self.shared.tab.lock().unwrap() = None;
        let program = self.launcher.find(self.settings.path.as_deref())?;
        let proxy = self.proxy().await?;
        let profile = Profile::new()?;
        launch::prepare_profile(&profile.0)?;
        let (sandbox, holds) = self.sandbox_for(ctx, &proxy, &profile.0, &program);
        // Never in the clear automatically: where the network isn't held,
        // the session's decision for commands ([`crate::sandbox::unenforced`],
        // which `command_argv` checks too); nothing decided is a no.
        let held = if sandbox.network_enforced() {
            sandbox.label()
        } else {
            match ctx.sandbox.unenforced() {
                Some(Unenforced::SystemVpn) => {
                    format!("{}, held by the system-wide VPN", sandbox.label())
                }
                Some(Unenforced::Allowed) => {
                    format!(
                        "{}, not held (you allowed direct connections)",
                        sandbox.label()
                    )
                }
                _ => return Err(unenforced_refusal(&sandbox.label())),
            }
        };
        let spec = Spec {
            args: {
                let mut a = launch::args(&profile.0, proxy.port, holds, cfg!(unix));
                a.extend(cloak_agents::web::fingerprint::chromium_args(
                    &crate::sandbox::presented(),
                ));
                a
            },
            program: program.clone(),
            profile: profile.0.clone(),
            sandbox: Arc::new(sandbox),
        };
        let started = self.launcher.launch(&spec).await?;
        let (cdp, events) = Cdp::start(started.wire, self.settings.timeout);
        let task = tokio::spawn(event_loop(self.shared.clone(), cdp.clone(), events));
        let mut l = Live {
            cdp: cdp.clone(),
            tab: None,
            refs: HashMap::new(),
            about: String::new(),
            task,
            _proc: started.proc,
            _profile: profile,
        };
        let version = cdp
            .call("Browser.getVersion", json!({}), None)
            .await
            .map_err(|e| format!("the browser didn't start ({}): {e}", program.display()))?;
        let product = version["product"].as_str().unwrap_or("a browser");
        l.about = format!("{product}, {held}");
        cdp.call("Target.setDiscoverTargets", json!({"discover": true}), None)
            .await?;
        // Downloads go nowhere.
        let _ = cdp
            .call(
                "Browser.setDownloadBehavior",
                json!({"behavior": "deny"}),
                None,
            )
            .await;
        *live = Some(l);
        Ok(())
    }

    /// Opens a context for `site`, with its own credential and egress.
    async fn open_tab(
        &self,
        live: &mut Live,
        site: &str,
        egress: Policy,
        local: bool,
    ) -> Result<(), String> {
        self.close_tab(live).await;
        let proxy = self.proxy().await?;
        let key = format!("cloak-code browser {site} {:016x}", rand::random::<u64>());
        let expected: Expected = Arc::default();
        let auth = proxy.credential(Arc::new(SiteEgress {
            expected: expected.clone(),
            egress: egress.clone(),
            log: self.log.clone(),
            asked: Default::default(),
            key,
            site: site.to_string(),
        }));
        let (user, pass) = auth.split_once(':').unwrap_or((&auth, ""));
        let (user, pass) = (user.to_string(), pass.to_string());
        let cdp = live.cdp.clone();
        let made = async {
            let c = cdp
                .call(
                    "Target.createBrowserContext",
                    json!({
                        "disposeOnDetach": true,
                        "proxyServer": format!("http://127.0.0.1:{}", proxy.port),
                        "proxyBypassList": "<-loopback>",
                    }),
                    None,
                )
                .await?;
            let context = c["browserContextId"]
                .as_str()
                .ok_or("the browser made no context")?
                .to_string();
            let t = cdp
                .call(
                    "Target.createTarget",
                    json!({"url": "about:blank", "browserContextId": context}),
                    None,
                )
                .await?;
            let target = t["targetId"].as_str().ok_or("the browser made no tab")?;
            let a = cdp
                .call(
                    "Target.attachToTarget",
                    json!({"targetId": target, "flatten": true}),
                    None,
                )
                .await?;
            let session = a["sessionId"]
                .as_str()
                .ok_or("the browser gave no session")?
                .to_string();
            Ok::<_, String>((context, session))
        };
        let (context, session) = match made.await {
            Ok(x) => x,
            Err(e) => {
                proxy.revoke(&auth);
                return Err(e);
            }
        };
        live.tab = Some(Tab {
            context,
            session: session.clone(),
            auth,
            site: site.to_string(),
            local,
        });
        let s = Some(session.as_str());
        let tree = cdp.call("Page.getFrameTree", json!({}), s).await?;
        let frame = tree["frameTree"]["frame"]["id"]
            .as_str()
            .unwrap_or("")
            .to_string();
        *self.shared.tab.lock().unwrap() = Some(TabInfo {
            expected,
            session: session.clone(),
            site: site.to_string(),
            frame,
            user,
            pass,
            egress,
            local,
        });
        cdp.call("Page.enable", json!({}), s).await?;
        if let Some((w, h)) = self.settings.viewport {
            cdp.call(
                "Emulation.setDeviceMetricsOverride",
                json!({"width": w, "height": h, "deviceScaleFactor": 1, "mobile": false}),
                s,
            )
            .await?;
        }
        // Every request stops here first (and the proxy's login is
        // answered here, never by a person).
        cdp.call(
            "Fetch.enable",
            json!({"handleAuthRequests": true, "patterns": [{"urlPattern": "*"}]}),
            s,
        )
        .await?;
        for (m, p) in fingerprint() {
            // Older browsers lack some: not worth failing over.
            if let Err(e) = cdp.call(m, p, s).await {
                tracing::debug!("{m}: {e}");
            }
        }
        Ok(())
    }

    async fn close_tab(&self, live: &mut Live) {
        live.refs.clear();
        let Some(t) = live.tab.take() else { return };
        *self.shared.tab.lock().unwrap() = None;
        let _ = live
            .cdp
            .call(
                "Target.disposeBrowserContext",
                json!({"browserContextId": t.context}),
                None,
            )
            .await;
        if let Some(p) = self.proxy.lock().await.as_ref() {
            p.revoke(&t.auth);
        }
    }

    /// Waits for the main frame to finish loading after `since` loads, at
    /// most the timeout. Whether it did.
    async fn wait_load(&self, since: u64) -> bool {
        let mut rx = self.shared.loads.subscribe();
        let done = async {
            loop {
                if *rx.borrow_and_update() > since {
                    return;
                }
                if rx.changed().await.is_err() {
                    return;
                }
            }
        };
        tokio::time::timeout(self.settings.timeout, done)
            .await
            .is_ok()
    }

    /// Opens `url` (in its site's own context, made fresh when the site
    /// changes) and reads it. `egress`: the policy for the site (with the
    /// host let through if the user said so).
    pub async fn navigate(
        &self,
        url: &str,
        egress: Policy,
        ctx: &Context,
    ) -> Result<(Page, Vec<String>), String> {
        let _call = self.enter(ctx);
        let local = is_local(url, &self.settings.local_ports);
        let host = crate::permissions::url_host(url);
        let site = if local {
            format!("{host} (this machine)")
        } else {
            site_of(&host)
        };
        let mut guard = self.live.lock().await;
        self.ensure(&mut guard, ctx).await?;
        let live = guard.as_mut().ok_or("the browser isn't running")?;
        if live.tab.as_ref().map(|t| t.site.as_str()) != Some(site.as_str()) {
            self.open_tab(live, &site, egress, local).await?;
        } else if let Some(t) = self.shared.tab.lock().unwrap().as_mut() {
            t.egress = egress;
        }
        let session = live.tab.as_ref().map(|t| t.session.clone());
        let since = *self.shared.loads.borrow();
        let r = live
            .cdp
            .call("Page.navigate", json!({"url": url}), session.as_deref())
            .await?;
        if let Some(e) = r["errorText"].as_str().filter(|e| !e.is_empty()) {
            let notes = self.take_notes();
            return Err(if notes.is_empty() {
                format!("{url} didn't load: {e}")
            } else {
                format!("{url} didn't load: {}", notes.join("; "))
            });
        }
        let mut notes = Vec::new();
        if !self.wait_load(since).await {
            notes.push(format!(
                "it was still loading after {}s",
                self.settings.timeout.as_secs()
            ));
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
        let page = self.read_live(live).await?;
        notes.extend(self.take_notes());
        Ok((page, notes))
    }

    async fn read_live(&self, live: &mut Live) -> Result<Page, String> {
        let session = live
            .tab
            .as_ref()
            .map(|t| t.session.clone())
            .ok_or("no page is open: open one with browser_navigate")?;
        let s = Some(session.as_str());
        let v = live
            .cdp
            .call(
                "Runtime.evaluate",
                json!({
                    "expression": "JSON.stringify({t: document.title, u: location.href, \
                        x: document.body ? document.body.innerText : ''})",
                    "returnByValue": true,
                }),
                s,
            )
            .await?;
        let parsed: Value = v["result"]["value"]
            .as_str()
            .and_then(|t| serde_json::from_str(t).ok())
            .unwrap_or(Value::Null);
        let mut text = parsed["x"].as_str().unwrap_or("").to_string();
        if text.chars().count() > MAX_TEXT {
            text = text.chars().take(MAX_TEXT).collect::<String>()
                + "\n[... the rest of the page's text isn't shown ...]";
        }
        let tree = live
            .cdp
            .call("Accessibility.getFullAXTree", json!({}), s)
            .await
            .unwrap_or(Value::Null);
        let nodes = tree["nodes"].as_array().cloned().unwrap_or_default();
        let snap = snapshot::build(&nodes, MAX_LINES);
        live.refs = snap.refs;
        Ok(Page {
            title: parsed["t"].as_str().unwrap_or("").to_string(),
            url: parsed["u"].as_str().unwrap_or("").to_string(),
            text,
            snapshot: snap.text,
        })
    }

    /// Reads the open page again.
    pub async fn read(&self, ctx: &Context) -> Result<(Page, Vec<String>), String> {
        let _call = self.enter(ctx);
        let mut guard = self.live.lock().await;
        let live = guard
            .as_mut()
            .ok_or("no page is open: open one with browser_navigate")?;
        let page = self.read_live(live).await?;
        Ok((page, self.take_notes()))
    }

    /// The tab's session and the backend node `reference` points at.
    fn node(live: &Live, reference: &str) -> Result<(String, i64), String> {
        let session = live
            .tab
            .as_ref()
            .map(|t| t.session.clone())
            .ok_or("no page is open: open one with browser_navigate")?;
        let id = live.refs.get(reference.trim()).copied().ok_or_else(|| {
            format!(
                "there's no element {reference} on the page as last read: read it again \
                 (browser_read) for the current references"
            )
        })?;
        Ok((session, id))
    }

    /// Navigations started, loads finished, navigations stopped: before
    /// an action, for [`Browser::settle`].
    fn marks(&self) -> (u64, u64, u64) {
        (
            *self.shared.navs.borrow(),
            *self.shared.loads.borrow(),
            self.shared.stopped.load(Ordering::Relaxed),
        )
    }

    /// After a click or a key: if a navigation started, wait for it.
    async fn settle(&self, (navs, loads, stopped): (u64, u64, u64)) -> Vec<String> {
        tokio::time::sleep(Duration::from_millis(400)).await;
        let mut notes = Vec::new();
        // (A navigation stopped here loads nothing worth waiting for.)
        let stopped = self.shared.stopped.load(Ordering::Relaxed) > stopped;
        if *self.shared.navs.borrow() > navs && !stopped && !self.wait_load(loads).await {
            notes.push(format!(
                "the page was still loading after {}s",
                self.settings.timeout.as_secs()
            ));
        }
        notes
    }

    /// After a navigation the handler stopped, the browser shows its own
    /// error page: back to the page before it.
    async fn back_from_error(&self, live: &Live) {
        let Some(session) = live.tab.as_ref().map(|t| t.session.clone()) else {
            return;
        };
        let s = Some(session.as_str());
        let Ok(h) = live
            .cdp
            .call("Page.getNavigationHistory", json!({}), s)
            .await
        else {
            return;
        };
        let i = h["currentIndex"].as_u64().unwrap_or(0) as usize;
        let entries = h["entries"].as_array().cloned().unwrap_or_default();
        // (The entry has the address it tried; the page is the error's.)
        let on_error = || async {
            live.cdp
                .call(
                    "Runtime.evaluate",
                    json!({"expression": "location.href", "returnByValue": true}),
                    s,
                )
                .await
                .ok()
                .and_then(|v| v["result"]["value"].as_str().map(str::to_string))
                .is_some_and(|u| u.starts_with("chrome-error:"))
        };
        if i == 0 || !on_error().await {
            return;
        }
        let Some(id) = entries[i - 1]["id"].as_i64() else {
            return;
        };
        if live
            .cdp
            .call("Page.navigateToHistoryEntry", json!({"entryId": id}), s)
            .await
            .is_err()
        {
            return;
        }
        // From the back-forward cache there's no load event: until the
        // error page is gone, a few seconds at most.
        for _ in 0..50 {
            tokio::time::sleep(Duration::from_millis(100)).await;
            if !on_error().await {
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }

    /// Clicks the element `reference` and reads the page after.
    pub async fn click(
        &self,
        reference: &str,
        ctx: &Context,
    ) -> Result<(Page, Vec<String>), String> {
        let _call = self.enter(ctx);
        let mut guard = self.live.lock().await;
        let live = guard
            .as_mut()
            .ok_or("no page is open: open one with browser_navigate")?;
        let (session, id) = Self::node(live, reference)?;
        let s = Some(session.as_str());
        let cdp = live.cdp.clone();
        let _ = cdp
            .call(
                "DOM.scrollIntoViewIfNeeded",
                json!({"backendNodeId": id}),
                s,
            )
            .await;
        let b = cdp
            .call("DOM.getBoxModel", json!({"backendNodeId": id}), s)
            .await
            .map_err(|e| format!("{reference} can't be clicked (not shown?): {e}"))?;
        let q: Vec<f64> = b["model"]["content"]
            .as_array()
            .map(|a| a.iter().filter_map(Value::as_f64).collect())
            .unwrap_or_default();
        if q.len() < 8 {
            return Err(format!("{reference} has no place on the page to click"));
        }
        let x = (q[0] + q[2] + q[4] + q[6]) / 4.0;
        let y = (q[1] + q[3] + q[5] + q[7]) / 4.0;
        let marks = self.marks();
        for (kind, extra) in [
            ("mouseMoved", json!({})),
            ("mousePressed", json!({"button": "left", "clickCount": 1})),
            ("mouseReleased", json!({"button": "left", "clickCount": 1})),
        ] {
            let mut p = json!({"type": kind, "x": x, "y": y});
            if let (Some(o), Some(e)) = (p.as_object_mut(), extra.as_object()) {
                o.extend(e.clone());
            }
            cdp.call("Input.dispatchMouseEvent", p, s).await?;
        }
        let before = marks.2;
        let mut notes = self.settle(marks).await;
        if self.shared.stopped.load(Ordering::Relaxed) > before {
            self.back_from_error(live).await;
        }
        let page = self.read_live(live).await?;
        notes.extend(self.take_notes());
        Ok((page, notes))
    }

    /// Types `text` into the element `reference` (after emptying it, with
    /// `clear`), then presses Enter with `submit`. What's typed goes to
    /// the page's site: the guard checks it first.
    pub async fn type_text(
        &self,
        reference: &str,
        text: &str,
        clear: bool,
        submit: bool,
        ctx: &Context,
    ) -> Result<(Page, Vec<String>), String> {
        let _call = self.enter(ctx);
        let mut guard = self.live.lock().await;
        let live = guard
            .as_mut()
            .ok_or("no page is open: open one with browser_navigate")?;
        let (session, id) = Self::node(live, reference)?;
        let s = Some(session.as_str());
        let cdp = live.cdp.clone();
        // Only a text field: typing "into" a button and pressing Enter
        // would send the form without the text.
        let o = cdp
            .call("DOM.resolveNode", json!({"backendNodeId": id}), s)
            .await
            .map_err(|e| format!("{reference} isn't on the page any more: {e}"))?;
        let obj = o["object"]["objectId"]
            .as_str()
            .ok_or_else(|| format!("{reference} isn't on the page any more"))?
            .to_string();
        let what = cdp
            .call(
                "Runtime.callFunctionOn",
                json!({"objectId": obj, "functionDeclaration": TEXT_FIELD, "returnByValue": true}),
                s,
            )
            .await?;
        if let Some(other) = what["result"]["value"].as_str().filter(|v| !v.is_empty()) {
            return Err(format!(
                "{reference} isn't a text field (it's {}): pick a textbox's ref from the \
                 elements list",
                cloak_reqwest::safe::line(other)
            ));
        }
        let tab = self.shared.tab.lock().unwrap().clone();
        let local = live.tab.as_ref().is_some_and(|t| t.local);
        if let Some(tab) = tab
            && !local
        {
            let (_, route) = proxy::route(&self.shared.network).await?;
            let confirm = self.shared.confirm();
            let permit = tab
                .egress
                .authorize_other("browser_type", "TYPE", &tab.site, &route, text, &*confirm)
                .await
                .map_err(|e| e.to_string())?;
            permit.finish(text.len() as u64);
        }
        cdp.call("DOM.focus", json!({"backendNodeId": id}), s)
            .await
            .map_err(|e| format!("{reference} can't be typed into: {e}"))?;
        if clear {
            cdp.call(
                "Runtime.callFunctionOn",
                json!({
                    "objectId": obj,
                    "functionDeclaration": "function() { if ('value' in this) { \
                        this.value = ''; this.dispatchEvent(new Event('input', \
                        {bubbles: true})); } else { this.textContent = ''; } }",
                }),
                s,
            )
            .await?;
        }
        cdp.call("Input.insertText", json!({"text": text}), s)
            .await?;
        let marks = self.marks();
        if submit {
            for kind in ["keyDown", "keyUp"] {
                let mut p = json!({
                    "type": kind, "key": "Enter", "code": "Enter",
                    "windowsVirtualKeyCode": 13, "nativeVirtualKeyCode": 13,
                });
                if kind == "keyDown" {
                    p["text"] = json!("\r");
                }
                cdp.call("Input.dispatchKeyEvent", p, s).await?;
            }
        }
        let before = marks.2;
        let mut notes = self.settle(marks).await;
        if self.shared.stopped.load(Ordering::Relaxed) > before {
            self.back_from_error(live).await;
        }
        let page = self.read_live(live).await?;
        notes.extend(self.take_notes());
        Ok((page, notes))
    }

    /// Sends input to the open page as it is (computer use): DevTools
    /// `Input.*` commands, in order. With `wait`, then waits for a
    /// navigation they started, as a click does. Returns the notes (a
    /// link to another site stopped, say).
    pub async fn input(
        &self,
        calls: Vec<(&'static str, Value)>,
        wait: bool,
        ctx: &Context,
    ) -> Result<Vec<String>, String> {
        let _call = self.enter(ctx);
        let mut guard = self.live.lock().await;
        let live = guard
            .as_mut()
            .ok_or("no page is open: open one with browser_navigate")?;
        let session = live
            .tab
            .as_ref()
            .map(|t| t.session.clone())
            .ok_or("no page is open: open one with browser_navigate")?;
        let s = Some(session.as_str());
        let (navs, loads, stopped) = self.marks();
        for (method, params) in calls {
            live.cdp.call(method, params, s).await?;
        }
        let mut notes = Vec::new();
        if wait {
            tokio::time::sleep(Duration::from_millis(60)).await;
            let was_stopped = self.shared.stopped.load(Ordering::Relaxed) > stopped;
            if *self.shared.navs.borrow() > navs && !was_stopped && !self.wait_load(loads).await {
                notes.push(format!(
                    "the page was still loading after {}s",
                    self.settings.timeout.as_secs()
                ));
            }
            if self.shared.stopped.load(Ordering::Relaxed) > stopped {
                self.back_from_error(live).await;
            }
            live.refs.clear();
        }
        notes.extend(self.take_notes());
        Ok(notes)
    }

    /// Whether a page is open.
    pub async fn has_page(&self) -> bool {
        self.live
            .lock()
            .await
            .as_ref()
            .is_some_and(|l| l.tab.is_some() && l.cdp.alive())
    }

    /// A screenshot of the open page (the part shown, or all of it), as
    /// a PNG straight from the browser.
    pub async fn screenshot(&self, full: bool, ctx: &Context) -> Result<(Vec<u8>, String), String> {
        let _call = self.enter(ctx);
        let mut guard = self.live.lock().await;
        let live = guard
            .as_mut()
            .ok_or("no page is open: open one with browser_navigate")?;
        let session = live
            .tab
            .as_ref()
            .map(|t| t.session.clone())
            .ok_or("no page is open: open one with browser_navigate")?;
        let s = Some(session.as_str());
        let r = live
            .cdp
            .call(
                "Page.captureScreenshot",
                json!({"format": "png", "captureBeyondViewport": full}),
                s,
            )
            .await?;
        let data = r["data"].as_str().ok_or("the browser sent no picture")?;
        use base64::Engine;
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(data)
            .map_err(|e| format!("the browser's picture: {e}"))?;
        let url = live
            .cdp
            .call(
                "Runtime.evaluate",
                json!({"expression": "location.href", "returnByValue": true}),
                s,
            )
            .await
            .ok()
            .and_then(|v| v["result"]["value"].as_str().map(str::to_string))
            .unwrap_or_default();
        Ok((bytes, url))
    }

    /// Closes the browser: the process stopped, its profile deleted, its
    /// credentials taken back. Whether one was running.
    pub async fn close(&self) -> bool {
        let mut guard = self.live.lock().await;
        let Some(mut live) = guard.take() else {
            return false;
        };
        self.close_tab(&mut live).await;
        let _ = live.cdp.call("Browser.close", json!({}), None).await;
        drop(live);
        true
    }

    /// What's running, for results: the browser and how it's held.
    pub async fn about(&self) -> Option<String> {
        self.live.lock().await.as_ref().map(|l| l.about.clone())
    }
}

/// The settings that make the browser look like cloak-web's requests:
/// the same User-Agent and client hints (Chrome on Windows), the session's
/// persona's languages and time zone (English and UTC by default), a
/// common window size.
fn fingerprint() -> Vec<(&'static str, Value)> {
    cloak_agents::web::fingerprint::cdp_overrides(&crate::sandbox::presented())
}

/// A request's body, as text (form posts are small; others are cut).
fn body_of(request: &Value) -> Option<String> {
    if let Some(b) = request["postData"].as_str() {
        return Some(b.to_string());
    }
    let entries = request["postDataEntries"].as_array()?;
    use base64::Engine;
    let mut out = Vec::new();
    for e in entries {
        if let Some(b) = e["bytes"].as_str()
            && let Ok(d) = base64::engine::general_purpose::STANDARD.decode(b)
        {
            out.extend(d);
        }
    }
    Some(String::from_utf8_lossy(&out).into_owned())
}

/// Whether a request may go on (Err: why not, for the model).
async fn decide(shared: &Shared, tab: &TabInfo, p: &Value) -> Result<(), String> {
    let req = &p["request"];
    let url = req["url"].as_str().unwrap_or("");
    let method = req["method"].as_str().unwrap_or("GET");
    let scheme = url.split(':').next().unwrap_or("").to_ascii_lowercase();
    if !matches!(scheme.as_str(), "http" | "https" | "ws" | "wss") {
        // data:, blob:, about:: nothing leaves.
        return Ok(());
    }
    let nav = p["resourceType"].as_str() == Some("Document")
        && p["frameId"].as_str() == Some(tab.frame.as_str());
    let body = body_of(req).filter(|b| !b.is_empty());
    let host = crate::permissions::url_host(url);
    let local = is_local(url, &shared.local_ports);
    let site = if local {
        format!("{host} (this machine)")
    } else {
        site_of(&host)
    };
    if nav && site != tab.site {
        return Err(format!(
            "{} leads to another site ({site}): open it with browser_navigate, in a context of \
             its own (so this site's connection doesn't carry it)",
            short(url)
        ));
    }
    if !nav && body.is_none() {
        return Ok(());
    }
    if local {
        tab.egress
            .local_request("browser", method, url, "local")
            .finish(0);
        return Ok(());
    }
    let (_, route) = proxy::route(&shared.network).await?;
    let confirm = shared.confirm();
    let permit = tab
        .egress
        .authorize(
            &Request::new("browser", method, url, route.clone()),
            &*confirm,
        )
        .await
        .map_err(|e| format!("{}: {e}", short(url)))?;
    permit.finish(0);
    if let Some(b) = body {
        let permit = tab
            .egress
            .authorize_other("browser", method, &host, &route, &b, &*confirm)
            .await
            .map_err(|e| format!("what {} would send: {e}", short(url)))?;
        permit.finish(b.len() as u64);
    }
    Ok(())
}

/// A URL for notes: at most 100 characters.
fn short(url: &str) -> String {
    crate::tools::one_line(url, 100)
}

/// Handles what the browser says on its own: requests stopped for a
/// decision, the proxy's login, popups, dialogs, loads.
async fn event_loop(shared: Arc<Shared>, cdp: Arc<Cdp>, mut events: UnboundedReceiver<Event>) {
    while let Some(ev) = events.recv().await {
        let tab = shared.tab.lock().unwrap().clone();
        let ours = tab
            .as_ref()
            .filter(|t| ev.session.as_deref() == Some(t.session.as_str()))
            .cloned();
        match ev.method.as_str() {
            "Fetch.requestPaused" => {
                let (shared, cdp) = (shared.clone(), cdp.clone());
                tokio::spawn(async move {
                    let id = ev.params["requestId"].clone();
                    let verdict = match &ours {
                        Some(t) => decide(&shared, t, &ev.params).await,
                        None => Err("the tab it was for is closed".into()),
                    };
                    let s = ev.session.as_deref();
                    match verdict {
                        Ok(()) => {
                            let url = ev.params["request"]["url"].as_str().unwrap_or("");
                            if let (Some(t), Ok((host, port))) = (&ours, crate::net::host_port(url))
                            {
                                t.expected.lock().unwrap().insert(expect_key(&host, port));
                            }
                            let _ = cdp
                                .call("Fetch.continueRequest", json!({"requestId": id}), s)
                                .await;
                        }
                        Err(why) => {
                            if let Some(t) = &ours
                                && ev.params["resourceType"].as_str() == Some("Document")
                                && ev.params["frameId"].as_str() == Some(t.frame.as_str())
                            {
                                shared.stopped.fetch_add(1, Ordering::Relaxed);
                            }
                            shared.note(why);
                            let _ = cdp
                                .call(
                                    "Fetch.failRequest",
                                    json!({"requestId": id, "errorReason": "BlockedByClient"}),
                                    s,
                                )
                                .await;
                        }
                    }
                });
            }
            "Fetch.authRequired" => {
                let id = ev.params["requestId"].clone();
                let proxy_asks = ev.params["authChallenge"]["source"].as_str() == Some("Proxy");
                let answer = match (&ours, proxy_asks) {
                    (Some(t), true) => json!({
                        "response": "ProvideCredentials",
                        "username": t.user,
                        "password": t.pass,
                    }),
                    // A site's own login: never answered for you.
                    _ => json!({"response": "CancelAuth"}),
                };
                let cdp = cdp.clone();
                let s = ev.session.clone();
                tokio::spawn(async move {
                    let _ = cdp
                        .call(
                            "Fetch.continueWithAuth",
                            json!({"requestId": id, "authChallengeResponse": answer}),
                            s.as_deref(),
                        )
                        .await;
                });
            }
            "Target.targetCreated" => {
                let info = &ev.params["targetInfo"];
                if info["type"].as_str() == Some("page") && info["openerId"].is_string() {
                    shared.note("the page opened a popup, which was closed".into());
                    let cdp = cdp.clone();
                    let id = info["targetId"].clone();
                    tokio::spawn(async move {
                        let _ = cdp
                            .call("Target.closeTarget", json!({"targetId": id}), None)
                            .await;
                    });
                }
            }
            "Page.javascriptDialogOpening" if ours.is_some() => {
                shared.note(format!(
                    "the page showed a dialog, dismissed: {}",
                    crate::tools::one_line(ev.params["message"].as_str().unwrap_or(""), 120)
                ));
                let cdp = cdp.clone();
                let s = ev.session.clone();
                tokio::spawn(async move {
                    let _ = cdp
                        .call(
                            "Page.handleJavaScriptDialog",
                            json!({"accept": false}),
                            s.as_deref(),
                        )
                        .await;
                });
            }
            "Page.frameStartedLoading" | "Page.frameRequestedNavigation" => {
                if let Some(t) = &ours
                    && ev.params["frameId"].as_str() == Some(t.frame.as_str())
                {
                    shared.navs.send_modify(|n| *n += 1);
                }
            }
            "Page.loadEventFired" if ours.is_some() => {
                shared.loads.send_modify(|n| *n += 1);
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod fake_tests;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sites() {
        assert_eq!(site_of("www.Example.com."), "example.com");
        assert_eq!(site_of("a.b.example.co.uk"), "example.co.uk");
        assert_eq!(site_of("docs.rs"), "docs.rs");
        assert_eq!(site_of("api.github.io"), "github.io");
        assert_eq!(site_of("[::1]"), "::1");
        assert_eq!(site_of("10.1.2.3"), "10.1.2.3");
    }

    #[test]
    fn local_only_on_named_ports() {
        assert!(is_local("http://127.0.0.1:3000/x", &[3000]));
        assert!(is_local("http://localhost:3000", &[3000]));
        assert!(!is_local("http://127.0.0.1:3001/", &[3000]));
        assert!(!is_local("http://example.com:3000/", &[3000]));
    }

    #[test]
    fn bodies() {
        assert_eq!(body_of(&json!({"postData": "q=1"})).as_deref(), Some("q=1"));
        assert_eq!(
            body_of(&json!({"postDataEntries": [{"bytes": "cT0y"}]})).as_deref(),
            Some("q=2")
        );
        assert!(body_of(&json!({})).is_none());
    }

    #[test]
    fn refusal_says_how() {
        let r = unenforced_refusal("no sandbox");
        assert!(
            r.contains("cloak up") && r.contains("--direct-commands"),
            "{r}"
        );
    }

    #[test]
    fn looks_like_cloak_web() {
        let f = fingerprint();
        assert_eq!(
            f[0].1["userAgent"].as_str(),
            Some(cloak_agents::web::CHROME_UA)
        );
        assert_eq!(f[0].1["userAgentMetadata"]["platform"], "Windows");
        assert_eq!(f[1].1["timezoneId"], "UTC");
    }
}
