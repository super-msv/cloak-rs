//! Putting a session together: settings, route, provider, sandbox, proxy,
//! tools, prompt. Shared by the terminal UI and `-p`.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use cloak_reqwest::cli::{TorArgs, VpnArgs};

use crate::agent::{Agent, Backend, ToolHost};
use crate::cli_backend::{self, Cli, claude as claude_cli, codex, gemini as gemini_cli};
use crate::config::{self, Config, Kind, ProviderConfig};
use crate::model::anthropic::{Anthropic, Thinking};
use crate::model::bedrock::Bedrock;
use crate::model::fake::Fake;
use crate::model::gemini::{Gemini, Thinking as GeminiThinking};
use crate::model::openai::{Flavor, OpenAi};
use crate::model::{Effort, HttpTransport, Meter, Provider, Transport};
use crate::net::{CloudPlan, Network, Route, Tone};
use crate::permissions::Mode;
use crate::proxy::{self, AuditLog};
use crate::sandbox::{Level, Net, Policy, Sandbox};
use crate::secrets::{self, Secrets};
use crate::session::{Session, Store};
use crate::skills;
use crate::tools::{self, Context, Registry};

/// Which session to start with.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum Resume {
    /// A new one.
    #[default]
    New,
    /// The last one in this folder (`-c`).
    Last,
    /// This one.
    Id(String),
    /// One picked from a list when the terminal UI starts (`-r` with no
    /// id); until then, a new one.
    Pick,
}

/// What the command line asked for.
#[derive(Clone)]
pub struct Options {
    /// `--llm`.
    pub provider: Option<String>,
    /// `--model`.
    pub model: Option<String>,
    /// `--effort`.
    pub effort: Option<Effort>,
    /// `--mode`.
    pub mode: Option<Mode>,
    /// `--direct` or `CLOAK_CODE_DIRECT=1`.
    pub direct: bool,
    /// VPN options.
    pub vpn: VpnArgs,
    /// Tor options.
    pub tor: TorArgs,
    /// `--fake-model`: a scripted model, for tests and demos.
    pub fake_model: Option<String>,
    /// `--no-sandbox`.
    pub no_sandbox: bool,
    /// Where it runs.
    pub cwd: PathBuf,
    /// Someone can answer questions.
    pub interactive: bool,
    /// Which session.
    pub resume: Resume,
    /// How this program runs itself (`["code"]` inside `cloak`).
    pub self_prefix: Vec<String>,
    /// `--fork`: carry on in a copy of the resumed session.
    pub fork: bool,
    /// `--name`: the session's name.
    pub name: Option<String>,
    /// `--ephemeral`: nothing is written to disk (no session, checkpoints,
    /// prompt history or audit records).
    pub ephemeral: bool,
    /// The settings folder (unset: cloak's, see
    /// [`cloak_reqwest::envfile::config_dir`]); for tests.
    pub settings: Option<PathBuf>,
    /// `--add-dir`: more working folders, read and written like the
    /// project.
    pub add_dirs: Vec<PathBuf>,
    /// `--tools`, `--settings`, `--safe-mode` and the other flags that
    /// shape the session (see [`crate::flags`]).
    pub flags: crate::flags::Flags,
}

/// The session's private folder (its sockets, the CLI agents' homes),
/// in `$XDG_RUNTIME_DIR` where there is one: removed at the end, and
/// swept at the next start if the session was killed (see
/// [`crate::leftovers`]).
pub struct RuntimeDir(pub PathBuf);

impl RuntimeDir {
    pub(crate) fn new() -> Result<RuntimeDir, String> {
        crate::leftovers::session_dir().map(RuntimeDir)
    }
}

impl Drop for RuntimeDir {
    fn drop(&mut self) {
        crate::leftovers::forget(&self.0);
    }
}

/// A session, ready to run.
pub struct App {
    /// The agent.
    pub agent: Agent,
    /// What it was built from (to build it again with another provider).
    pub options: Options,
    /// The settings.
    pub config: Config,
    /// The provider's name.
    pub provider: String,
    /// How it's reached ("local", "VPN ch", "Tor", "direct").
    pub route: String,
    /// Its colour.
    pub tone: Tone,
    /// The sandbox for commands.
    pub sandbox: Arc<Sandbox>,
    /// Saved sessions.
    pub store: Store,
    /// Things to tell the user at the start.
    pub warnings: Vec<String>,
    /// MCP servers: yours and the project's, with their status and lists.
    pub mcp: Arc<tools::mcp::hub::Hub>,
    /// The sandbox's connections.
    pub egress: Arc<AuditLog>,
    /// Hosts the user let through though the egress profile doesn't name
    /// them (the egress-approval question, `/audit denied`).
    pub hosts: Arc<crate::agents::HostApprovals>,
    /// The CLI agent (claude-cli, codex-cli), when that's the provider.
    pub cli: Option<Arc<dyn Cli>>,
    /// Show the CLI provider's notice in full (first time it's used).
    pub disclose: bool,
    /// Secrets and keys.
    pub secrets: Arc<Secrets>,
    /// The project.
    pub root: PathBuf,
    /// How cloud connections go.
    pub network: Arc<Network>,
    /// cloak-agents' tool groups that are on, with their tools.
    pub tool_groups: Vec<(cloak_agents::tool::Group, Vec<String>)>,
    /// Nothing is written to disk (`--ephemeral`).
    pub ephemeral: bool,
    /// The settings folder (`~/.config/cloak`).
    pub settings: PathBuf,
    /// `--system-prompt`, `--append-system-prompt` and `--agent`'s
    /// instructions, applied whenever the system prompt is built.
    pub system_flags: crate::flags::Flags,
    /// The plugins (none in safe mode).
    pub plugins: Arc<crate::plugins::Set>,
    /// The output style, when it isn't the default.
    pub output_style: Option<crate::styles::Style>,
    /// Computer use, when it's on (`--computer`, `[computer]`).
    pub computer: Option<Arc<crate::computer::Computers>>,
    _runtime: RuntimeDir,
}

/// The default context window for a provider.
fn default_window(kind: Kind) -> u64 {
    match kind {
        Kind::OpenaiCompatible => 32_768,
        Kind::Openai => 400_000,
        Kind::Anthropic | Kind::Bedrock | Kind::ClaudeCli => 200_000,
        Kind::CodexCli => 400_000,
        Kind::Gemini | Kind::GeminiCli => 1_048_576,
    }
}

/// Builds the provider (with its route label and colour). Its requests go
/// through `egress` and into the audit log.
pub async fn provider(
    name: &str,
    p: &ProviderConfig,
    network: &Arc<Network>,
    secrets: &Secrets,
    egress: &cloak_agents::egress::Egress,
) -> Result<(Arc<dyn Provider>, String, Tone), String> {
    let kind = p
        .kind
        .ok_or_else(|| format!("provider {name} has no `kind` in code.toml"))?;
    let route_for = |url: String| {
        let network = network.clone();
        let name = name.to_string();
        let local = p.local;
        async move { Route::for_url(&url, local, &name, &network).await }
    };
    let http = |route: &Arc<Route>, base: &str| -> Arc<dyn Transport> {
        Arc::new(HttpTransport::new(route.clone()).metered(Meter::new(egress.clone(), name, base)))
    };
    let need_key = |env: Option<&str>| -> Result<_, String> {
        secrets.key(name, env)?.ok_or_else(|| {
            format!(
                "no API key for {name}: run `cloak code login {name}`{}",
                env.map(|e| format!(" (or set {e})")).unwrap_or_default()
            )
        })
    };
    match kind {
        Kind::OpenaiCompatible | Kind::Openai => {
            let base = p
                .base_url
                .clone()
                .ok_or_else(|| format!("provider {name} needs `base_url` in code.toml"))?;
            let route = route_for(base.clone()).await?;
            // Local servers rarely want a key; cloud ones do.
            let key = match (&route, kind) {
                (Route::Cloud(_), _) | (_, Kind::Openai) => Some(need_key(p.key_env.as_deref())?),
                _ => secrets.key(name, p.key_env.as_deref())?,
            };
            let flavor = if kind == Kind::Openai {
                Flavor::OpenAi
            } else {
                Flavor::Compatible
            };
            let route = Arc::new(route);
            let transport = http(&route, &base);
            let mut o = OpenAi::new(name, &base, key, transport, flavor);
            // Only the headers you set: nothing that says the request comes
            // from cloak (no `X-Title`, `HTTP-Referer` or own `User-Agent`).
            for (k, v) in &p.headers {
                o = o.header(k, v);
                // A credential in a header is scrubbed like a saved key.
                if secrets::credential_header_value(k, v) {
                    let label = format!("{name} {k} header");
                    secrets.remember(&label, v);
                    // `Bearer TOKEN`: the token alone too.
                    if let Some((_, token)) = v.trim().rsplit_once(' ') {
                        secrets.remember(&format!("{label} token"), token);
                    }
                }
            }
            if let Some(v) = p.vision {
                o = o.vision(v);
            }
            Ok((Arc::new(o), route.label(), route.tone()))
        }
        Kind::Anthropic => {
            let base = p
                .base_url
                .clone()
                .unwrap_or_else(|| crate::model::anthropic::DEFAULT_BASE.into());
            let route = Arc::new(route_for(base.clone()).await?);
            let key = need_key(p.key_env.as_deref())?;
            let transport = http(&route, &base);
            let mut a = Anthropic::new(&base, key, transport);
            a.thinking = match &p.thinking {
                None => Thinking::Adaptive,
                Some(toml::Value::String(s)) if s == "adaptive" => Thinking::Adaptive,
                Some(toml::Value::String(s)) if s == "default" || s == "off" => Thinking::Default,
                Some(toml::Value::Integer(n)) if *n > 0 => Thinking::Budget(*n as u32),
                Some(other) => {
                    return Err(format!(
                        "providers.{name}.thinking: expected \"adaptive\", \"default\" or a token budget, not {other}"
                    ));
                }
            };
            Ok((Arc::new(a), route.label(), route.tone()))
        }
        Kind::Bedrock => {
            let region = p.region.clone().unwrap_or_else(|| "us-east-1".into());
            let base = p
                .base_url
                .clone()
                .unwrap_or_else(|| format!("https://bedrock-runtime.{region}.amazonaws.com"));
            let route = route_for(base.clone()).await?;
            let creds = secrets::aws_credentials(secrets, p.profile.as_deref())?;
            let route = Arc::new(route);
            let transport = http(&route, &base);
            let b = Bedrock::new(&region, Some(&base), creds, transport);
            Ok((Arc::new(b), route.label(), route.tone()))
        }
        Kind::Gemini => {
            let base = p
                .base_url
                .clone()
                .unwrap_or_else(|| crate::model::gemini::DEFAULT_BASE.into());
            let route = Arc::new(route_for(base.clone()).await?);
            let key = need_key(p.key_env.as_deref())?;
            let transport = http(&route, &base);
            let mut g = Gemini::new(&base, key, transport);
            g.thinking = match &p.thinking {
                None => GeminiThinking::Effort,
                Some(toml::Value::String(s)) if s == "adaptive" || s == "effort" => {
                    GeminiThinking::Effort
                }
                Some(toml::Value::String(s)) if s == "default" || s == "off" => {
                    GeminiThinking::Default
                }
                Some(toml::Value::Integer(n)) if *n > 0 => GeminiThinking::Budget(*n as u32),
                Some(other) => {
                    return Err(format!(
                        "providers.{name}.thinking: expected \"effort\", \"default\" or a token budget, not {other}"
                    ));
                }
            };
            Ok((Arc::new(g), route.label(), route.tone()))
        }
        Kind::ClaudeCli | Kind::CodexCli | Kind::GeminiCli => {
            Err(format!("{name} isn't a model API"))
        }
    }
}

/// What the claude CLI is told about cloak-code's tools.
const CLAUDE_APPEND: &str = "You are running inside cloak-code. Your tools are the `cloak` MCP \
    server's (mcp__cloak__read, mcp__cloak__edit, mcp__cloak__shell and the rest): use them for \
    all file and command work. They run in cloak-code's sandbox, and cloak-code asks the user for \
    permission itself; if a call is refused, ask the user how to proceed. Secrets are used by \
    reference: write $CLOAK_SECRET_NAME in a shell command; their values never appear in results.";

/// Whether the system-wide cloak VPN's kill switch is on (as `cloak
/// status` tells): then no connection from this machine goes out in the
/// clear, whatever a command does. `CLOAK_CODE_SYSTEM_VPN=0` says never
/// to count on it (tests; it can only make things stricter).
async fn system_vpn_on() -> bool {
    if std::env::var("CLOAK_CODE_SYSTEM_VPN").is_ok_and(|v| v == "0") {
        return false;
    }
    // Only when it really covers everything: its default a VPN profile
    // that's up, no rule sending anything around it, not paused.
    tokio::task::spawn_blocking(cloak_vpn::notice::system_vpn_covers)
        .await
        .unwrap_or(false)
}

/// The identity commands, CLI agents and web tools present: `[identity]`,
/// with `CLOAK_IDENTITY_*` over it; `exit` means the one country given to
/// `--country` (with none or several, or Tor, it isn't known).
pub fn persona(
    settings: &cloak_reqwest::persona::Settings,
    network: &Network,
) -> Result<(cloak_reqwest::persona::Persona, Option<String>), String> {
    let settings = cloak_reqwest::persona::Settings::from_env().over(settings.clone());
    let countries = network.vpn_args().country;
    let exit = match countries.as_slice() {
        [one] if !network.is_direct() => Some(one.as_str()),
        _ => None,
    };
    cloak_reqwest::persona::Persona::resolve(&settings, exit).map_err(|e| format!("[identity] {e}"))
}

/// Where `path` shows to a command at this sandbox level: the full Linux
/// sandbox moves what it shows of your home to the neutral one.
fn in_sandbox(path: &Path, level: &Level, shown_at: &[(PathBuf, PathBuf)]) -> PathBuf {
    #[cfg(target_os = "linux")]
    if *level == Level::Full {
        let mut p = Policy::new(Path::new("/nonexistent"), Vec::new(), Net::None);
        p.shown_at = shown_at.to_vec();
        if let Some(r) = crate::sandbox::linux::Remap::new(&p) {
            return r.path(path);
        }
    }
    let _ = (level, shown_at);
    path.to_path_buf()
}

fn expand(paths: &[String]) -> Vec<PathBuf> {
    paths
        .iter()
        .map(|p| PathBuf::from(tools::expand_home(p)))
        .collect()
}

/// Sets everything up.
pub async fn build(o: Options) -> Result<App, String> {
    let options = o.clone();
    let settings = match &o.settings {
        Some(s) => s.clone(),
        None => cloak_reqwest::envfile::config_dir()
            .ok_or("there's no settings folder (is HOME set?)")?,
    };
    let (mut config, mut warnings) =
        crate::flags::load_config(&settings.join("code.toml"), &o.cwd, &o.flags)?;
    if let Some(p) = &o.provider {
        config.provider = Some(p.clone());
    }
    if let Some(m) = &o.model {
        config.model = Some(m.clone());
    }
    if o.effort.is_some() {
        config.effort = o.effort;
    }
    if o.mode.is_some() {
        config.mode = o.mode;
    }
    // Offline mode: `--offline` and `offline = true` (applied by
    // `load_config`), or the mode named.
    if config.mode == Some(Mode::Offline) && !config.offline {
        config.offline = true;
        crate::flags::offline(&mut config);
    }
    if config.offline {
        config.mode = Some(Mode::Offline);
    }
    if config.unattended {
        crate::unattended::set(true);
        config.mode = Some(crate::unattended::start_mode(config.mode));
    }
    let root = config::project_root(&o.cwd);
    // Plugins (none in safe mode): their parts join the session's below,
    // the ones that act waiting for approval like a project's.
    let plugins = Arc::new(crate::plugins::Set::load(
        &settings,
        &o.flags.plugin_dirs,
        config.safe_mode,
    ));
    warnings.extend(plugins.notes.iter().cloned());
    // Subagents' definitions (a project's only outside safe mode), and
    // `--agent`'s: its model and mode, unless the command line said.
    let mut agent_dirs: Vec<(PathBuf, bool)> = crate::agents_def::dirs(&root)
        .into_iter()
        .filter(|(_, project)| !(config.safe_mode && *project))
        .collect();
    agent_dirs.extend(plugins.agent_dirs());
    let extra_defs = o.flags.agent_defs()?;
    let main_def = match &o.flags.agent {
        Some(name) => Some(main_agent(name, &extra_defs, &agent_dirs)?),
        None => None,
    };
    if let Some(d) = &main_def {
        if let crate::agents_def::ModelChoice::Named { provider, model } = &d.model
            && o.provider.is_none()
            && o.model.is_none()
        {
            config.provider = Some(provider.clone());
            config.model = model.clone();
        }
        if let Some(m) = d.mode
            && m.strictness() > config.mode.unwrap_or_default().strictness()
        {
            config.mode = Some(m);
        }
    }
    let direct = o.direct || config.direct;
    let network = Network::new(direct, o.vpn, o.tor);
    network.set_offline(config.offline);
    let secrets_dir = settings.join("code");
    let secrets = Secrets::new(&secrets_dir);
    let mut store = Store::new(&secrets_dir.join("sessions"))
        .with_checkpoints(&secrets_dir.join("checkpoints"));
    if o.ephemeral {
        store = store.read_only();
    }
    // What sessions that were killed left behind goes first.
    crate::leftovers::sweep();
    let runtime = RuntimeDir::new()?;

    let mut name = match &o.fake_model {
        Some(_) => "fake".to_string(),
        None => config.provider.clone().unwrap_or_else(|| "ollama".into()),
    };
    // Offline: a model on this machine, or not at all.
    if config.offline
        && o.fake_model.is_none()
        && !config.provider(&name).is_some_and(|p| is_local(&p))
    {
        let local = local_provider(&config).await.map_err(|why| {
            format!(
                "offline mode needs a model on this machine, and {why}. Start one (`ollama \
                 serve`), or name one with --llm, or drop --offline (and `offline = true`)"
            )
        })?;
        warnings.push(format!(
            "Offline mode: using {local}, the model on this machine, instead of {name}."
        ));
        name = local;
        config.model = None;
    }
    let pconf = if o.fake_model.is_some() {
        ProviderConfig {
            kind: Some(Kind::OpenaiCompatible),
            model: Some("scripted".into()),
            ..Default::default()
        }
    } else {
        config.provider(&name).ok_or_else(|| {
            format!(
                "there's no provider named {name}: pick one of {} or add [providers.{name}] to code.toml",
                config.provider_names().join(", ")
            )
        })?
    };
    let kind = pconf.kind.unwrap_or(Kind::OpenaiCompatible);
    let cli_spec = cli_backend::spec(kind).filter(|_| o.fake_model.is_none());
    if config.offline && o.fake_model.is_none() {
        let here = pconf
            .base_url
            .as_deref()
            .is_some_and(|b| stays_local(b, pconf.local));
        if cli_spec.is_some() || !here {
            return Err(format!(
                "offline: {name} is reached over the internet, and nothing may leave this \
                 machine. Pick a model on it (--llm ollama), or drop --offline (or `offline = \
                 true` in code.toml)"
            ));
        }
    }

    // cloak-agents' egress policy (the agent `code`), for the proxy and
    // the web tools; its routes follow the command line's.
    let mut policy_egress = crate::agents::egress(&settings, network.plan().ok().as_ref(), direct)
        .map_err(|e| format!("cloak-agents' settings for `code`: {e}"))?;
    if o.ephemeral {
        // Its decisions stay in the session (/audit), not on disk.
        policy_egress = policy_egress.without_log();
    }
    // `untrusted = "allow"`: taint is recorded, nothing asks for it.
    policy_egress
        .session()
        .set_trusting(config.untrusted == config::Untrusted::Allow);

    // The proxy and the sandbox.
    let egress = Arc::new(AuditLog::default());
    // (Ephemeral: "always" can't be kept, so it holds for the session.)
    let hosts = Arc::new(crate::agents::HostApprovals::new(
        (!o.ephemeral).then(|| settings.clone()),
    ));
    let sandbox_on = config.sandbox.enabled && !o.no_sandbox;
    let mut decide = None;
    // The proxy runs without the sandbox too: commands still get it (and
    // a clean environment), though nothing then keeps them to it.
    let proxy = if config.sandbox.network == "proxy" {
        let d = Arc::new(crate::agents::ProxyEgress::new(
            policy_egress.clone(),
            egress.clone(),
            hosts.clone(),
        ));
        decide = Some(d.clone());
        Some(Arc::new(
            proxy::start(network.clone(), d, &runtime.0)
                .await
                .map_err(|e| format!("starting the sandbox's proxy: {e}"))?,
        ))
    } else {
        None
    };
    let net = match &proxy {
        Some(p) => Net::Proxy {
            port: p.port,
            socket: p.socket.clone(),
            auth: p.auth.clone(),
        },
        None => Net::None,
    };
    // (The runtime folder, with the proxy's and a CLI agent's sockets,
    // isn't shown to commands: only the CLI agent gets its own, below.)
    let add_dirs: Vec<PathBuf> = o
        .add_dirs
        .iter()
        .map(|d| crate::permissions::normalize(&o.cwd, d))
        .collect();
    for d in &add_dirs {
        if !d.is_dir() {
            return Err(format!("--add-dir {}: not a folder", d.display()));
        }
    }
    let mut writable = expand(&config.sandbox.allow_write);
    writable.extend(add_dirs.iter().cloned());
    let mut policy = Policy::new(&root, writable, net.clone());
    policy.home_readable.extend(add_dirs.iter().cloned());
    // Plugins' hooks and servers run their own scripts: readable.
    policy
        .home_readable
        .extend(plugins.enabled().map(|p| p.root.clone()));
    policy.real_locale = config.sandbox.real_locale;
    // Devices: yours, and the project's once you approved them.
    let (devices, notes) = crate::sandbox::devices::session(
        &config.sandbox,
        &root,
        &crate::sandbox::devices::project_trust(Some(&secrets_dir), o.ephemeral),
        config.safe_mode,
    )?;
    policy.devices = devices;
    warnings.extend(notes);
    let (persona, note) = persona(&config.identity, &network)?;
    if let Some(n) = note {
        warnings.push(format!("[identity] {n}"));
    }
    crate::sandbox::present(persona.clone());
    cli_backend::share_git_identity(config.privacy.cli_git_identity);
    policy.persona = persona;
    let mut sandbox = if sandbox_on {
        Sandbox::detect(policy.clone())
    } else {
        // No sandbox: still the policy's clean environment, with the proxy
        // (and your session, loopback left out of it: Policy::env_unsandboxed).
        Sandbox::with_level(
            policy.clone(),
            std::env::current_exe().unwrap_or_default(),
            Level::Off(
                if o.no_sandbox {
                    "--no-sandbox"
                } else {
                    "turned off in code.toml"
                }
                .into(),
            ),
        )
    };
    // Where the sandbox can't keep commands' network to the proxy: the
    // system VPN covers it, or you allowed it, or they don't run.
    let allow_direct_commands = direct || config.sandbox.direct_commands || o.flags.direct_commands;
    let system_vpn = if sandbox.network_enforced() {
        false
    } else {
        system_vpn_on().await
    };
    let unenforced = crate::sandbox::unenforced(
        sandbox.network_enforced(),
        system_vpn,
        allow_direct_commands,
        &sandbox.label(),
    );
    sandbox.set_unenforced(unenforced.clone());
    policy.unenforced = unenforced;
    // Overlay rewind, when asked for: tried for real, or said why not.
    if config.sandbox.overlay {
        sandbox.enable_overlay(runtime.0.join("overlay"));
        if let crate::sandbox::OverlayState::Unavailable(why) = sandbox.overlay() {
            warnings.push(format!(
                "[sandbox] overlay is on, but commands can't run over an overlay here ({why}): \
                 their changes are found by scanning the project instead, so /rewind may not \
                 undo them fully."
            ));
        }
    }
    let sandbox = Arc::new(sandbox);
    if let Level::Restricted(_) | Level::Off(_) | Level::Job = sandbox.level() {
        warnings.push(sandbox.describe());
    }

    // Tools.
    let mut skill_dirs: Vec<PathBuf> = skills::dirs(&root)
        .into_iter()
        .filter(|d| !(config.safe_mode && d.starts_with(&root)))
        .collect();
    skill_dirs.extend(plugins.skill_dirs());
    let skills = Arc::new(skills::load(&skill_dirs));
    let mut registry = Registry::builtin();
    let agent_tools = crate::agents::tools(
        &config.tools.groups()?,
        Arc::new(crate::agents::SessionWebs::new(network.clone())),
    );
    for t in agent_tools.tools {
        registry.add(t);
    }
    // Computer use: only when you turned it on.
    let computer_settings = config
        .computer
        .settings(o.flags.computer.as_deref(), config.browser.path.as_deref())?;
    let browser_only = computer_settings
        .as_ref()
        .is_some_and(|s| s.mode == crate::computer::Mode::Browser);
    // The browser tools: only when you turned them on, or for the
    // browser-only computer (the browser starts when first used).
    let mut browser = None;
    if config.browser.enabled || browser_only {
        let mut settings = config.browser.settings();
        if let Some(s) = computer_settings.as_ref().filter(|_| browser_only) {
            settings.viewport = Some(s.size);
        }
        let b = crate::browser::Browser::new(
            settings,
            network.clone(),
            egress.clone(),
            runtime.0.clone(),
        );
        for t in tools::browser::tools(b.clone()) {
            registry.add(t);
        }
        browser = Some(b);
    }
    let mut computer_decide = None;
    let computer = computer_settings.map(|s| {
        // The sandboxed desktop's own proxy decides by the session's
        // egress policy, as the commands' does.
        let d = Arc::new(crate::agents::ProxyEgress::new(
            policy_egress.clone(),
            egress.clone(),
            hosts.clone(),
        ));
        computer_decide = Some(d.clone());
        let c = crate::computer::Computers::new(
            s,
            network.clone(),
            d,
            runtime.0.clone(),
            browser.clone(),
        );
        registry.add(Arc::new(crate::computer::ComputerTool(c.clone())));
        c
    });
    let exe_self = std::env::current_exe().map_err(|e| e.to_string())?;
    // MCP servers: yours, and the project's once approved (see
    // `tools::mcp::hub`); their tools follow them through the registry.
    let (user_mcp, mut project_mcp, mcp_warnings) =
        mcp_servers(&config, o.flags.strict_mcp_config, &root);
    warnings.extend(mcp_warnings);
    // Plugins' servers wait for approval like a project's.
    if !o.flags.strict_mcp_config {
        project_mcp.extend(plugins.mcp_servers(&user_mcp, &mut warnings));
    }
    let mcp = tools::mcp::hub::Hub::new(
        tools::mcp::hub::Env {
            root: root.clone(),
            sandbox: sandbox.clone(),
            runtime: runtime.0.clone(),
            secrets: secrets.clone(),
            exe: exe_self.clone(),
            network: network.clone(),
            egress: policy_egress.clone(),
            log: egress.clone(),
            trust: crate::slash::Trust::named(Some(&secrets_dir), "trusted-mcp"),
            cap: tools::mcp::output_cap(config.mcp.max_output_tokens),
            covered: system_vpn || allow_direct_commands,
            ephemeral: o.ephemeral,
        },
        &user_mcp,
        project_mcp,
    );
    warnings.extend(mcp.start_all().await);
    let waiting = mcp.pending().len();
    if waiting > 0 && !o.interactive {
        warnings.push(format!(
            "{waiting} of this project's MCP servers (.mcp.json) aren't approved, so they don't \
             run: start `cloak code` here and approve them (it asks, or /mcp approve)"
        ));
    }
    registry.set_mcp(mcp.clone());
    // Subagents: the `task` tool, and where their models come from.
    let hub = crate::subagent::Hub::new(
        &config.agents,
        agent_dirs,
        Some(Arc::new(SessionModels {
            config: config.clone(),
            network: network.clone(),
            secrets: secrets.clone(),
            routes: Mutex::new(Vec::new()),
        })),
        Some(network.clone()),
    );
    hub.add_defs(extra_defs);
    if let Some(p) = &proxy {
        hub.set_proxy(crate::subagent::SubProxy {
            proxy: p.clone(),
            log: egress.clone(),
            hosts: hosts.clone(),
        });
    }
    let spawner = crate::subagent::Spawner::new(hub.clone(), 0);
    registry.add(spawner.tool());
    // `--tools`, `--disallowed-tools` and `--agent`'s list.
    let allowed = crate::flags::rules(&o.flags.allowed_tools)?;
    let disallowed = crate::flags::rules(&o.flags.disallowed_tools)?;
    let all = registry.names();
    // Kept with the MCP servers, whose tools come and go: each one asked
    // as it comes.
    let (flags, def) = (o.flags.clone(), main_def.clone());
    let registry = registry.filter(Arc::new(move |n: &str, t: &dyn tools::Tool| {
        flags.keeps(n, t, &all).unwrap_or(true)
            && def.as_ref().is_none_or(|d| {
                d.tools.as_ref().is_none_or(|l| l.iter().any(|x| x == n))
                    && !d.disallowed.iter().any(|x| x == n)
            })
    }));
    let ctx = Context {
        root: root.clone(),
        cwd: o.cwd.clone(),
        sandbox: sandbox.clone(),
        secrets: secrets.clone(),
        jobs: Arc::default(),
        todos: Arc::default(),
        mode: Arc::default(),
        plans: Arc::default(),
        // Ephemeral: checkpoints in memory only.
        journal: Arc::new(std::sync::Mutex::new(tools::Journal::new(
            (!o.ephemeral).then(|| secrets_dir.join("checkpoints")),
            &root,
        ))),
        skills: skills.clone(),
        cancel: Default::default(),
        agents: crate::agents::context(policy_egress.clone(), Some(network.clone())),
        events: None,
        dirs: Arc::new(add_dirs),
        hosts: hosts.clone(),
    };
    // The rules: yours, the project's file's (narrowing only), and the
    // ones kept for this project in the vault.
    let user_toml = settings.join("code.toml");
    let approvals = crate::approvals::Store::new(&secrets_dir, &root, Some(user_toml.clone()));
    let yours = config::load_user(Some(&user_toml))?.permissions;
    let project = approvals.project().unwrap_or_else(|e| {
        warnings.push(format!("{e} (starting without them)"));
        Default::default()
    });
    let mut rules = crate::approvals::session_rules(&config.permissions, &yours, &project)?;
    for r in allowed {
        rules.add(
            crate::permissions::List::Allow,
            r,
            crate::permissions::Scope::Session,
        );
    }
    for r in disallowed {
        rules.add(
            crate::permissions::List::Deny,
            r,
            crate::permissions::Scope::Session,
        );
    }
    let mode = config.mode.unwrap_or(Mode::Ask);
    let specs = registry.specs();
    let host = ToolHost::new(registry, ctx, rules, mode, o.interactive);
    // Ephemeral: "don't ask again" holds for the session only, and the
    // session isn't saved as it goes.
    if !o.ephemeral {
        let _ = host.store.set(approvals);
        let _ = host.sessions.set(store.clone());
    }
    for d in decide.iter().chain(&computer_decide) {
        let _ = d.host.set(Arc::downgrade(&host));
    }
    spawner.attach(&host);

    // Hooks: run in the sandbox, narrowed (see `hooks`).
    let home = std::env::var_os("HOME").map(PathBuf::from);
    let (mut list, hook_settings, hook_warnings) = crate::hooks::load(
        &config.hooks,
        &config::user_path().unwrap_or_default(),
        &root,
        home.as_deref(),
    );
    warnings.extend(hook_warnings);
    // Plugins' hooks: a project's, approved per plugin content.
    list.extend(plugins.hooks(&hook_settings, &mut warnings));
    crate::hooks::unique_names(&mut list);
    // Safe mode: no approval holds, so none of the project's would run;
    // they're left out altogether.
    let trusted_hooks = if config.safe_mode {
        list.retain(|h| h.origin == crate::hooks::Origin::User);
        crate::slash::Trust::named(None, "trusted-hooks")
    } else {
        let t = crate::slash::Trust::named(Some(&secrets_dir), "trusted-hooks");
        if o.ephemeral { t.read_only() } else { t }
    };
    if !list.is_empty() {
        let runner = crate::hooks::Runner {
            root: root.clone(),
            policy: if sandbox_on {
                sandbox.policy().cloned()
            } else {
                None
            },
            level: sandbox.level().clone(),
            exe: exe_self.clone(),
            scratch: runtime.0.join("hooks"),
            net: proxy.as_ref().map(|_| {
                crate::hooks::NetMaker::new(
                    network.clone(),
                    policy_egress.clone(),
                    egress.clone(),
                    runtime.0.clone(),
                )
            }),
        };
        let hooks = Arc::new(crate::hooks::Hooks::new(
            list,
            hook_settings,
            Some(runner),
            trusted_hooks,
            Some(policy_egress.clone()),
        ));
        let untrusted = hooks.untrusted().len();
        if untrusted > 0 && !o.interactive {
            warnings.push(format!(
                "{untrusted} hook(s) (this project's, or from ~/.claude/settings.json) aren't \
                 approved, so they don't run: start `cloak code` here and approve them (it \
                 asks, or /hooks trust)"
            ));
        }
        if hooks.has(crate::hooks::Event::PreEgress) {
            network.set_gate(Arc::new(crate::hooks::EgressGate {
                hooks: Arc::downgrade(&hooks),
            }));
        }
        hooks.watch_network(network.clone());
        let _ = host.hooks.set(hooks);
    }
    // Offline mode on cloak's proxy (MCP servers', hooks' and commands'
    // connections): the proxy asks the network for a route, which it
    // refuses while offline (ports on this machine you allowed stay
    // reachable). It's the network's switch rather than a gate so that
    // shift+tab and `/offline` turn it on and off mid-session, and the
    // PreEgress hooks' gate stays.

    // The session.
    let model = config
        .model
        .clone()
        .or(pconf.model.clone())
        .unwrap_or_else(|| "default".into());
    let mut session = match &o.resume {
        Resume::New | Resume::Pick => Session::new(&o.cwd, &name, &model),
        Resume::Last => match store.last_in(&o.cwd) {
            Some(e) => store.load(&e.id)?,
            None => {
                warnings.push("No earlier session in this folder: starting a new one.".into());
                Session::new(&o.cwd, &name, &model)
            }
        },
        Resume::Id(id) => store.load(&resolve_id(&store, id)?)?,
    };
    // A last turn cut off (a crash, a kill, a power cut) is closed so the
    // model can carry on; `session.cut` says how far it got.
    session.recover();
    if o.fork && matches!(o.resume, Resume::Last | Resume::Id(_)) && !session.messages.is_empty() {
        session = store.fork(&session)?;
        if cli_spec.is_some() {
            warnings.push(format!(
                "{name} keeps its own conversation, which can't be copied: the fork starts a new \
                 one there (the messages here are kept)."
            ));
        }
    }
    if let Some(n) = o.name.as_deref().map(str::trim).filter(|n| !n.is_empty()) {
        session.name = Some(n.to_string());
    }
    session.model = model.clone();
    hub.restore(&session.subagents);
    if o.ephemeral {
        if cli_spec.is_some() {
            warnings.push(format!(
                "--ephemeral: {name} keeps its transcript in this session's private folder (in \
                 plain text while it runs), removed when the session ends."
            ));
        }
    } else if let Err(e) = store.prune(config.sessions.keep(), Some(&session.id)) {
        warnings.push(format!("removing old sessions: {e}"));
    }

    // The model side.
    let mut cli: Option<Arc<dyn Cli>> = None;
    let mut disclose = false;
    let (backend, route, tone) = if let Some(f) = &o.fake_model {
        (
            Backend::Model(Arc::new(Fake::from_arg(f)?)),
            "local".to_string(),
            Tone::Normal,
        )
    } else if let Some(spec) = cli_spec {
        let exe = cli_backend::find(spec, pconf.path.as_deref())?;
        // Run by its real path: a link on the way (`~/.local/bin/codex` to
        // `~/.codex/packages/standalone/current/…`) may not exist in its
        // sandbox, which shows only the program's own folders.
        let exe = std::fs::canonicalize(&exe).unwrap_or(exe);
        // Its traffic: through the proxy, so through the VPN or Tor.
        let plan = network.plan()?;
        let route = crate::net::plan_label(&plan);
        let tone = if network.is_direct() {
            Tone::Warning
        } else {
            Tone::Normal
        };
        // Its own folder: the socket to cloak-code's tools, its settings,
        // its home for the session.
        let cdir = runtime.0.join(spec.program);
        crate::external::private_dir(&cdir)?;
        // In Linux's full sandbox the CLI sees the project at a neutral
        // path (`/home/user/project`): what it tells its vendor (its
        // working folder, paths in tool results) doesn't say where it is.
        let cli_shown =
            (cfg!(target_os = "linux") && *sandbox.level() == Level::Full && !config.safe_mode)
                .then(|| {
                    PathBuf::from("/home")
                        .join(&crate::sandbox::presented().user)
                        .join("project")
                });
        let handler: Arc<dyn crate::tools::mcp::Handler> = match &cli_shown {
            Some(s) => Arc::new(cli_backend::ShownPaths::new(host.clone(), &root, s)),
            None => host.clone(),
        };
        let listen = cli_backend::listen(&cdir, handler).await?;
        // cloak-code as the CLI finds it (its MCP relay), where the
        // sandbox moved your home's contents.
        let shown_at: Vec<(PathBuf, PathBuf)> = cli_shown
            .iter()
            .map(|s| (root.clone(), s.clone()))
            .collect();
        let exe_shown = in_sandbox(&exe_self, sandbox.level(), &shown_at);
        // How it reaches cloak-code's tools: `cloak-code mcp-serve`.
        let mut mcp_args: Vec<String> = o.self_prefix.clone();
        mcp_args.extend(["mcp-serve".to_string(), "--socket".into(), listen.clone()]);
        let real_home = std::env::var_os("HOME")
            .filter(|_| cfg!(unix))
            .map(PathBuf::from);
        let mut claude_home = None;
        let mut codex_home = None;
        let mut gemini_home = None;
        if let Some(real) = &real_home {
            if kind == Kind::GeminiCli {
                let theirs = gemini_cli::real_gemini_home(real);
                if !gemini_cli::signed_in(&theirs) {
                    warnings.push(format!(
                        "The gemini CLI has no Google sign-in in {} that cloak-code can pass on. \
                         Sign in: run {}.",
                        theirs.display(),
                        gemini_cli::SPEC.sign_in
                    ));
                }
                // Safe mode: not even the project's GEMINI.md.
                let context = gemini_cli::context_name(config.safe_mode);
                let settings =
                    gemini_cli::settings_json(&exe_shown.to_string_lossy(), &mcp_args, &context);
                gemini_home = Some(gemini_cli::GeminiHome::new(
                    real,
                    &theirs,
                    &cdir.join("home"),
                    &settings,
                    &[
                        root.as_path(),
                        o.cwd.as_path(),
                        cdir.join("work").as_path(),
                        cli_shown.as_deref().unwrap_or(root.as_path()),
                    ],
                    &context,
                    !o.ephemeral,
                )?);
            } else if kind == Kind::CodexCli {
                let theirs = codex::real_codex_home(real);
                if !codex::signed_in(&theirs) {
                    warnings.push(format!(
                        "The codex CLI has no sign-in in {} that cloak-code can pass on (one in \
                         the system keyring can't be reached from its sandbox). Sign in into a \
                         file: run {}.",
                        theirs.join("auth.json").display(),
                        codex::SPEC.sign_in
                    ));
                }
                let mut settings = codex::config_toml(&exe_shown.to_string_lossy(), &mcp_args);
                if config.safe_mode {
                    settings = codex::without_project_docs(&settings);
                }
                codex_home = Some(codex::CodexHome::new(
                    real,
                    &theirs,
                    &cdir.join("home"),
                    &settings,
                    !o.ephemeral,
                )?);
            } else {
                claude_home = Some(claude_cli::ClaudeHome::new(
                    real,
                    &cdir.join("home"),
                    !o.ephemeral,
                )?);
            }
        }
        let home: Option<&cli_backend::Home> = claude_home
            .as_deref()
            .or(codex_home.as_deref())
            .or(gemini_home.as_deref());
        // Its own proxy: its connections are decided by the `code` profile
        // (with the CLI's hosts allowed) and logged under its name.
        let cnet = crate::external::proxy_for(
            network.clone(),
            policy_egress.with_allowed(spec.hosts),
            spec.tool,
            egress.clone(),
            &runtime.0.join(format!("proxy-{}", spec.program)),
        )
        .await?;
        // The project read-only (its own tools are off), its folder and
        // the parts of your home it writes, nothing else of your home.
        let work = cdir.join("work");
        crate::external::private_dir(&work)?;
        let mut writable = expand(&config.sandbox.allow_write);
        writable.push(cdir.clone());
        if let Some(h) = home {
            writable.extend(h.writable());
        }
        let mut cpolicy = Policy::new(&work, writable, cnet);
        // The socket to cloak-code's tools is made outside: allowed.
        cpolicy.sockets.push(cdir.clone());
        match &cli_shown {
            Some(s) => cpolicy.shown_at.push((root.clone(), s.clone())),
            None => cpolicy.home_readable.push(root.clone()),
        }
        if let Some(h) = home {
            cpolicy.home_readable.extend(h.readable());
        }
        cpolicy
            .home_readable
            .extend(crate::external::program_dirs(&exe));
        // A packaged install's files beside its `bin` (Codex's standalone
        // package: `codex-resources`, `codex-path`).
        cpolicy
            .home_readable
            .extend(crate::external::package_root(&exe));
        // Even unsandboxed, it gets the policy's clean environment with the
        // proxy in it: never a silent direct connection.
        let csandbox = Arc::new(Sandbox::with_level(
            cpolicy,
            std::env::current_exe().unwrap_or_default(),
            sandbox.level().clone(),
        ));
        let enforced = csandbox.network_enforced();
        codex::may_start(
            kind,
            enforced,
            system_vpn || allow_direct_commands,
            &csandbox.label(),
        )?;
        let (route, tone) = if enforced {
            (route, tone)
        } else if system_vpn {
            warnings.push(format!(
                "The {} CLI isn't kept to cloak's proxy by a sandbox here ({}), but the \
                 system-wide cloak VPN covers whatever it connects to.",
                spec.program,
                csandbox.label()
            ));
            (format!("{route} (system VPN)"), tone)
        } else {
            warnings.push(format!(
                "The {} CLI isn't kept to cloak's proxy by a sandbox here ({}): its traffic goes \
                 through the proxy only because it's told to (HTTPS_PROXY), and could go out \
                 directly, as you allowed.",
                spec.program,
                csandbox.label()
            ));
            (format!("{route} (proxy env)"), Tone::Warning)
        };
        // Safe mode: it runs in an empty folder, so it reads none of the
        // project's own files for itself (CLAUDE.md, AGENTS.md, GEMINI.md).
        let cli_cwd = if config.safe_mode {
            work.clone()
        } else if let Some(s) = &cli_shown {
            s.join(o.cwd.strip_prefix(&root).unwrap_or(Path::new("")))
        } else {
            o.cwd.clone()
        };
        let options_model = config.model.clone().or(pconf.model.clone());
        let c: Arc<dyn Cli> = if kind == Kind::GeminiCli {
            let options = gemini_cli::Options {
                exe,
                model: options_model,
                cwd: cli_cwd,
                // The proxy comes with the policy's environment, its home
                // and settings with the provider's (`gemini_cli::env`).
                env: Vec::new(),
            };
            Arc::new(gemini_cli::GeminiCli::new(
                options,
                csandbox,
                route.clone(),
                session.external_id.clone(),
                gemini_home,
            ))
        } else if kind == Kind::CodexCli {
            let options = codex::Options {
                exe,
                model: options_model,
                effort: config.effort,
                cwd: cli_cwd,
                // The proxy comes with the policy's environment, its home
                // with the provider's (`codex::env`).
                env: Vec::new(),
            };
            Arc::new(codex::CodexCli::new(
                options,
                csandbox,
                route.clone(),
                session.external_id.clone(),
                Some(host.clone()),
                codex_home,
            ))
        } else {
            let mut cfg = claude_cli::mcp_config(&exe_shown, &listen);
            if !o.self_prefix.is_empty() {
                cfg["mcpServers"][claude_cli::SERVER]["args"] = mcp_args.into();
            }
            let mcp_path = cdir.join("mcp.json");
            std::fs::write(&mcp_path, cfg.to_string()).map_err(|e| e.to_string())?;
            let resume = session.external_id.is_some();
            let id = session
                .external_id
                .clone()
                .unwrap_or_else(crate::session::new_id);
            session.external_id = Some(id.clone());
            let options = claude_cli::Options {
                exe,
                model: options_model,
                effort: config.effort,
                mcp_config: mcp_path,
                // Its own system prompt stays (`--system-prompt` can't
                // replace it); appended text goes with ours.
                append_system: crate::flags::Flags {
                    system_prompt: Some(CLAUDE_APPEND.into()),
                    append_system_prompt: o.flags.append_system_prompt.clone(),
                    ..Default::default()
                }
                .system(String::new()),
                cwd: cli_cwd,
                // The proxy comes with the policy's environment, its home and
                // the rest with the provider's (`claude_cli::env`).
                env: Vec::new(),
            };
            Arc::new(claude_cli::ClaudeCli::new(
                options,
                csandbox,
                route.clone(),
                id,
                resume,
                claude_home,
            ))
        };
        cli = Some(c.clone());
        let marker = secrets_dir.join(format!("{}-notice-seen", spec.tool));
        disclose = !marker.exists();
        if disclose && !o.ephemeral {
            // Encrypted, as everything there: even an empty file says which
            // tool you use.
            let _ = cloak_reqwest::vault::write(&marker, b"");
        }
        let backend: Arc<dyn crate::agent::External> = c;
        (Backend::External(backend), route, tone)
    } else {
        let (p, route, tone) = provider(&name, &pconf, &network, &secrets, &policy_egress).await?;
        (Backend::Model(p), route, tone)
    };
    hub.set_route(
        &route,
        matches!(route.as_str(), "local" | "local (LAN)"),
        tone == Tone::Warning,
    );
    *host.outgoing.lock().unwrap() = crate::privacy::Outgoing {
        cloud: !matches!(route.as_str(), "local" | "local (LAN)"),
        redact_home: config.privacy.redact_home,
    };
    *host.hide.lock().unwrap() = config.privacy.placeholders();
    *host.secret_output.lock().unwrap() = config.privacy.secret_output;
    if let Some(d) = &main_def
        && d.route == crate::agents_def::RouteChoice::Local
        && !matches!(route.as_str(), "local" | "local (LAN)")
    {
        return Err(format!(
            "--agent {}: it's `route: local`, but {name} isn't a model on this machine: pick one \
             with --llm",
            d.name
        ));
    }
    if direct && !matches!(route.as_str(), "local" | "local (LAN)") {
        warnings.push(format!(
            "Connecting to {name} directly, as asked: it sees your IP address. Drop --direct to go \
             through the VPN or Tor."
        ));
    }

    // Instruction files (in safe mode yours only: the project's root is
    // an empty folder for them), and auto memory.
    let loaded = if config.safe_mode {
        let empty = runtime.0.join("safe-mode");
        std::fs::create_dir_all(&empty).map_err(|e| format!("{}: {e}", empty.display()))?;
        crate::instructions::Instructions::load_with(
            &empty,
            Some(&settings),
            std::env::var_os("HOME").map(PathBuf::from).as_deref(),
            &[],
        )
    } else {
        crate::instructions::Instructions::load(&root)
    };
    warnings.extend(loaded.warnings.iter().cloned());
    if let Some(n) = first_seen(&loaded, Some(&secrets_dir), o.ephemeral) {
        warnings.push(n);
    }
    if !o.interactive {
        for (p, by) in &loaded.outside {
            warnings.push(outside_warning(&root, p, by));
        }
    }
    // `--ephemeral` keeps nothing, so the model can't save memory either.
    host.memory_off.store(
        !config.memory.auto || o.ephemeral,
        std::sync::atomic::Ordering::Relaxed,
    );
    *host.instructions.lock().unwrap() = loaded;
    // `--system-prompt`, `--append-system-prompt`, `--agent`'s own.
    let mut system_flags = o.flags.clone();
    if let Some(d) = &main_def {
        system_flags
            .append_system_prompt
            .insert(0, d.prompt.clone());
    }
    // The output style (`output_style`): its section in the prompt.
    let output_style = match config.output_style.as_deref() {
        Some(n) => {
            let all =
                crate::styles::load(&style_dirs(&root, &settings, config.safe_mode, &plugins));
            let found = crate::styles::find(&all, n).cloned();
            if found.is_none() {
                warnings.push(format!(
                    "There's no output style {n} (output_style in code.toml): using the default. \
                     /output-style lists them."
                ));
            }
            found
        }
        None => None,
    };
    let system = system_flags.system(crate::styles::apply(
        system_prompt(&root, &sandbox, &host),
        output_style.as_ref(),
    ));
    let mut window = pconf.context_window.unwrap_or(default_window(kind));
    // The model's own, where the provider lists it (OpenRouter).
    if pconf.context_window.is_none()
        && let Backend::Model(p) = &backend
        && let Some(w) = p.window(&session.model).await
    {
        window = w;
    }
    // A session carried on keeps its placeholders and its record.
    *host.placeholders.lock().unwrap() = session.placeholders.clone();
    *host.sent.lock().unwrap() = session.sent.clone();
    let agent = Agent {
        backend,
        host,
        system,
        specs,
        session,
        window,
        max_tokens: pconf.max_tokens.unwrap_or(32_000),
        effort: config.effort,
        notes: Vec::new(),
    };
    Ok(App {
        agent,
        options,
        config,
        provider: name,
        route,
        tone,
        sandbox,
        store,
        warnings,
        mcp,
        egress,
        hosts,
        cli,
        disclose,
        secrets,
        root,
        network,
        tool_groups: agent_tools.groups,
        ephemeral: o.ephemeral,
        settings,
        system_flags,
        plugins,
        output_style,
        computer,
        _runtime: runtime,
    })
}

/// The folders output styles are read from: the project's (not in safe
/// mode), yours, the enabled plugins'.
pub fn style_dirs(
    root: &Path,
    settings: &Path,
    safe_mode: bool,
    plugins: &crate::plugins::Set,
) -> Vec<(PathBuf, crate::styles::Origin)> {
    let mut v = crate::styles::dirs(root, settings, !safe_mode);
    v.extend(plugins.style_dirs());
    v
}

/// A session id given on the command line: whole, or the start of one
/// (as `/resume` shows them) if only one has it.
fn resolve_id(store: &Store, id: &str) -> Result<String, String> {
    match store.find(id).as_slice() {
        [one] => Ok(one.id.clone()),
        [] => Ok(id.to_string()),
        many => Err(format!(
            "{} sessions start with {id}: give more of the id (`cloak code sessions` lists them)",
            many.len()
        )),
    }
}

impl App {
    /// The price list the provider's models are looked up in
    /// ([`crate::model::prices`]): its kind (`anthropic`, `openai`,
    /// `bedrock`...), or `other` when the kind's own API isn't the one
    /// reached (an Anthropic-style API at another address), so no prices
    /// are claimed for it.
    pub fn price_api(&self) -> String {
        price_api(&self.config, &self.provider)
    }
}

/// `provider`'s price list (see [`App::price_api`]).
pub fn price_api(config: &Config, provider: &str) -> String {
    {
        let Some(p) = config.provider(provider) else {
            return "other".into();
        };
        match p.kind {
            Some(Kind::Anthropic)
                if p.base_url
                    .as_deref()
                    .is_none_or(|u| u.contains("://api.anthropic.com")) =>
            {
                "anthropic".into()
            }
            Some(Kind::Anthropic) | None => "other".into(),
            Some(Kind::Openai) => "openai".into(),
            Some(Kind::OpenaiCompatible) => "openai-compatible".into(),
            Some(Kind::Bedrock) => "bedrock".into(),
            Some(Kind::ClaudeCli) => "claude-cli".into(),
            Some(Kind::CodexCli) => "codex-cli".into(),
            Some(Kind::GeminiCli) => "gemini-cli".into(),
            // Google's own API: its prices; anything else at another
            // address isn't claimed.
            Some(Kind::Gemini)
                if p.base_url
                    .as_deref()
                    .is_none_or(|u| u.contains("://generativelanguage.googleapis.com")) =>
            {
                "gemini".into()
            }
            Some(Kind::Gemini) => "other".into(),
        }
    }
}

/// The system prompt for this project, sandbox and host (its skills,
/// secrets, instruction files, and memory when auto memory is on). Text
/// from the files is scrubbed of secret values.
pub fn system_prompt(root: &Path, sandbox: &Sandbox, host: &ToolHost) -> String {
    let instructions: Vec<(PathBuf, String)> = host
        .instructions
        .lock()
        .unwrap()
        .for_prompt()
        .into_iter()
        .map(|(p, t)| (p, host.scrub(&t)))
        .collect();
    let auto = !host.memory_off.load(std::sync::atomic::Ordering::Relaxed)
        && host.registry.get("memory_note").is_some();
    let memory = crate::memory::prompt_section(host.ctx.agents.dir(), &host.ctx.root, auto)
        .map(|m| host.scrub(&m));
    // This machine's text: after taint, the guard asks before its
    // distinctive words leave.
    let session = host.ctx.agents.session();
    for (_, t) in &instructions {
        session.note_local(t);
    }
    if let Some(m) = &memory {
        session.note_local(m);
    }
    let secret_names = host.ctx.secrets.names();
    let prompt = crate::prompt::build(&crate::prompt::Parts {
        root,
        os: std::env::consts::OS,
        sandbox: &sandbox.describe(),
        confined: !matches!(sandbox.level(), crate::sandbox::Level::Off(_)),
        instructions: &instructions,
        skills: &host.ctx.skills,
        secrets: &secret_names,
        git: root.join(".git").exists(),
        memory: memory.as_deref(),
    });
    // For a cloud model, nothing in it names you or this machine.
    host.mask_identity(&prompt)
}

/// The first time a project's instruction files (or changed ones) are
/// loaded: which they are, and that they're text, not settings. Remembered
/// (sealed) in `dir`.
pub fn first_seen(
    i: &crate::instructions::Instructions,
    dir: Option<&Path>,
    ephemeral: bool,
) -> Option<String> {
    use crate::instructions::{Scope, show};
    let trust = crate::slash::Trust::named(dir, "seen-instructions");
    // `--ephemeral`: what's been seen is read, never written.
    let trust = if ephemeral { trust.read_only() } else { trust };
    let root = i.root();
    let mut files: Vec<(PathBuf, String)> = Vec::new();
    for l in i.start.iter().filter(|l| l.scope == Scope::Project) {
        files.push((l.path.clone(), l.text.clone()));
    }
    for r in &i.rules {
        if !files.iter().any(|(p, _)| p == &r.path) {
            files.push((
                r.path.clone(),
                std::fs::read_to_string(&r.path).unwrap_or_default(),
            ));
        }
    }
    let new: Vec<&(PathBuf, String)> = files.iter().filter(|(p, t)| !trust.trusted(p, t)).collect();
    if new.is_empty() {
        return None;
    }
    let changed = new.iter().any(|(p, _)| trust.seen(p));
    for (p, t) in &new {
        let _ = trust.trust(p, t);
    }
    let now: Vec<String> = i
        .start
        .iter()
        .filter(|l| l.scope == Scope::Project)
        .map(|l| show(root, &l.path))
        .collect();
    let later: Vec<String> = i
        .waiting()
        .iter()
        .map(|r| format!("{} ({})", show(root, &r.path), r.inclusion.describe()))
        .collect();
    let mut t = String::from(if changed {
        "This project's instruction files changed since you last worked here."
    } else {
        "This project has instruction files for the model."
    });
    if !now.is_empty() {
        t.push_str(&format!(" Loaded now: {}.", now.join(", ")));
    }
    if !later.is_empty() {
        t.push_str(&format!(" Loaded when they apply: {}.", later.join(", ")));
    }
    t.push_str(
        " They came with the repository: read them if you didn't write them. They're text for \
         the model, never settings: they can't change permissions, the sandbox or code.toml. \
         /memory lists them and why each is loaded.",
    );
    Some(t)
}

/// What to say about an import held back because it's outside.
pub fn outside_warning(root: &Path, path: &Path, by: &Path) -> String {
    use crate::instructions::show;
    format!(
        "{} imports {}, which is outside the project: not loaded (in a session, cloak-code \
         asks; or copy what you need into the project)",
        show(root, by),
        show(root, path)
    )
}

impl App {
    /// Builds the system prompt again (after the instruction files or
    /// auto memory changed at the start of a session).
    pub fn rebuild_system(&mut self) {
        self.agent.system = self.system_flags.system(crate::styles::apply(
            system_prompt(&self.root, &self.sandbox, &self.agent.host),
            self.output_style.as_ref(),
        ));
    }

    /// Every output style there is for this session.
    pub fn styles(&self) -> Vec<crate::styles::Style> {
        crate::styles::load(&style_dirs(
            &self.root,
            &self.settings,
            self.config.safe_mode,
            &self.plugins,
        ))
    }

    /// The session's private folder (sockets, scratch).
    pub fn runtime_dir(&self) -> &Path {
        &self._runtime.0
    }

    /// Loads the rules `text` names as `#name` (manual inclusion) and
    /// queues them for the model with the next message. Returns where
    /// each came from, or why not.
    pub fn include_mentioned(&mut self, text: &str) -> Vec<Result<String, String>> {
        let names = self
            .agent
            .host
            .instructions
            .lock()
            .unwrap()
            .hash_names(text);
        names.iter().map(|n| self.include_rule(n)).collect()
    }

    /// Loads the rule `name` and queues it for the model.
    pub fn include_rule(&mut self, name: &str) -> Result<String, String> {
        let l = self.agent.host.instructions.lock().unwrap().manual(name)?;
        let text = self.agent.host.scrub(&l.for_model(&self.root));
        self.agent.host.ctx.agents.session().note_local(&text);
        self.agent.notes.push(text);
        Ok(crate::instructions::show(&self.root, &l.path))
    }

    /// A private folder for this session's scratch files, removed when
    /// it ends.
    pub fn runtime(&self) -> &Path {
        &self._runtime.0
    }

    /// Saves the session, with its subagents' runs and its checkpoints
    /// (nothing, with `--ephemeral`).
    pub fn save(&mut self) -> Result<(), String> {
        if self.ephemeral {
            return Ok(());
        }
        // With its checkpoints, beside it.
        self.agent.save_to(&self.store)
    }

    /// Carries on in `s` (after `/resume`, `/new`, `/branch`): its
    /// subagents' runs and its checkpoints come with it; a last turn that
    /// was cut off is closed so the model can carry on ([`Session::cut`]
    /// says how far it got). Save the current one first.
    pub fn adopt(&mut self, mut s: Session) {
        s.recover();
        if let Some(sp) = self.agent.host.subagents.get() {
            sp.hub.restore(&s.subagents);
        }
        if let Err(e) = self.agent.host.ctx.journal.lock().unwrap().attach(&s.id) {
            tracing::warn!("{e}");
        }
        self.agent.session = s;
        self.agent.take_records();
    }

    /// `/branch`: saves this conversation and carries on in a copy of it
    /// (a new id, its own checkpoints), named `name` if given. Returns
    /// the original's id.
    pub fn branch(&mut self, name: Option<&str>) -> Result<String, String> {
        if self.cli.is_some() {
            return Err(
                "the CLI provider keeps its own conversation, which can't be copied: /new starts \
                 another"
                    .into(),
            );
        }
        self.save()?;
        let mut f = self.store.fork(&self.agent.session)?;
        if let Some(n) = name.map(str::trim).filter(|n| !n.is_empty()) {
            f.name = Some(n.to_string());
        }
        let old = self.agent.session.id.clone();
        if self.ephemeral {
            // Nothing on disk to copy: the checkpoints stay as they are,
            // in memory, now the fork's.
            self.agent.host.ctx.journal.lock().unwrap().carry_to(&f.id);
            self.agent.session = f;
        } else {
            self.adopt(f);
            self.save()?;
        }
        Ok(old)
    }

    /// The prompt history for this project (none with `--ephemeral`).
    pub fn history(&self) -> Option<crate::ui::history::History> {
        (!self.ephemeral).then(|| {
            crate::ui::history::History::new(
                &self.settings.join("code").join("history"),
                &self.root,
            )
        })
    }

    /// Switches provider and model mid-session (`/model`): the system
    /// prompt and tools stay; the conversation carries over.
    pub async fn switch(&mut self, name: &str, model: Option<&str>) -> Result<(), String> {
        let pconf = self
            .config
            .provider(name)
            .ok_or_else(|| format!("there's no provider called {name}: /model lists them"))?;
        if self.needs_new_conversation(name) {
            return Err(
                "the Claude CLI keeps its own conversation, so this needs a new one: pick it \
                 with /model, which offers to start it"
                    .into(),
            );
        }
        let egress = self.agent.host.ctx.agents.egress().clone();
        let (p, route, tone) =
            provider(name, &pconf, &self.network, &self.secrets, &egress).await?;
        self.agent.backend = Backend::Model(p);
        self.agent.session.provider = name.into();
        self.agent.session.model = model
            .map(str::to_string)
            .or(pconf.model.clone())
            .unwrap_or_else(|| "default".into());
        if let Some(w) = pconf.context_window {
            self.agent.window = w;
        } else if let Backend::Model(p) = &self.agent.backend
            && let Some(w) = p.window(&self.agent.session.model).await
        {
            self.agent.window = w;
        } else if let Some(k) = pconf.kind {
            self.agent.window = default_window(k);
        }
        if let Some(sp) = self.agent.host.subagents.get() {
            sp.hub.set_route(
                &route,
                matches!(route.as_str(), "local" | "local (LAN)"),
                tone == Tone::Warning,
            );
        }
        self.provider = name.into();
        self.agent.host.outgoing.lock().unwrap().cloud =
            !matches!(route.as_str(), "local" | "local (LAN)");
        self.route = route;
        self.tone = tone;
        Ok(())
    }

    /// Whether moving to this provider needs a new conversation: a CLI
    /// agent (the claude or codex CLI) keeps its own, so going to or from
    /// one does.
    pub fn needs_new_conversation(&self, name: &str) -> bool {
        let to_cli = self
            .config
            .provider(name)
            .is_some_and(|p| p.kind.and_then(cli_backend::spec).is_some());
        (to_cli || self.cli.is_some()) && name != self.provider
    }

    /// The same session settings again, in this process, with another
    /// provider or model, and a new, last or given conversation. The
    /// current one should be saved first; its processes stop when it's
    /// dropped.
    pub async fn rebuild(
        &self,
        provider: Option<&str>,
        model: Option<&str>,
        resume: Resume,
    ) -> Result<App, String> {
        let mut o = self.options.clone();
        if let Some(p) = provider {
            o.provider = Some(p.to_string());
            if p != "fake" {
                o.fake_model = None;
            }
            o.model = model.map(str::to_string);
        } else if let Some(m) = model {
            o.model = Some(m.to_string());
        }
        o.resume = resume;
        o.mode = Some(self.agent.host.mode());
        o.effort = self.agent.effort;
        if let Some(c) = &self.cli {
            c.stop().await;
        }
        // Background subagents belong to this conversation.
        if let Some(sp) = self.agent.host.subagents.get() {
            sp.hub.cancel_all();
        }
        build(o).await
    }

    /// The project folder.
    pub fn root(&self) -> &Path {
        &self.root
    }
}

/// `--agent NAME`'s definition: from `--agents`, else the agent files and
/// the built-in ones.
fn main_agent(
    name: &str,
    extra: &[crate::agents_def::AgentDef],
    dirs: &[(PathBuf, bool)],
) -> Result<crate::agents_def::AgentDef, String> {
    let loaded = crate::agents_def::load(dirs);
    let d = extra
        .iter()
        .chain(loaded.iter())
        .find(|d| d.name.eq_ignore_ascii_case(name))
        .cloned()
        .ok_or_else(|| {
            let names: Vec<&str> = extra
                .iter()
                .chain(loaded.iter())
                .map(|d| d.name.as_str())
                .collect();
            format!(
                "--agent {name}: there's no such agent (there are: {})",
                names.join(", ")
            )
        })?;
    if let Some(p) = &d.problem {
        return Err(format!("--agent {name}: {p}"));
    }
    Ok(d)
}

/// The session's providers, built again for each subagent: its requests
/// are then logged under its own name, over its own route if it has one.
struct SessionModels {
    config: Config,
    network: Arc<Network>,
    secrets: Arc<Secrets>,
    /// The networks made for other routes, kept (a Tor client takes a
    /// while to start).
    routes: Mutex<Vec<(String, Arc<Network>)>>,
}

impl SessionModels {
    /// The session's VPN settings going `route`'s way.
    fn rerouted(&self, route: &cloak_agents::egress::Route) -> Result<Arc<Network>, String> {
        use cloak_agents::egress::Route as R;
        let key = route.name();
        if let Some((_, n)) = self.routes.lock().unwrap().iter().find(|(k, _)| *k == key) {
            return Ok(n.clone());
        }
        let plan = match route {
            R::Vpn { country } => CloudPlan::Vpn(country.iter().cloned().collect()),
            R::Tor => CloudPlan::Tor,
            R::Direct => return Err("a subagent can't be routed directly".into()),
        };
        let n = self.network.rerouted(&plan)?;
        self.routes.lock().unwrap().push((key, n.clone()));
        Ok(n)
    }
}

/// The MCP servers a session starts with: yours (those that check out),
/// and the project's `.mcp.json` (to approve) unless in safe mode or
/// `strict` (`--strict-mcp-config`). Offline, none reached over a
/// network: a URL only on this machine (or the LAN with `local = true`),
/// never `direct`, never a project's. Also warnings.
///
/// ```
/// use cloak_code::config::{Config, McpServer};
///
/// let dir = tempfile::tempdir().unwrap();
/// std::fs::write(
///     dir.path().join(".mcp.json"),
///     r#"{"mcpServers": {"proj": {"command": "proj-mcp"}}}"#,
/// ).unwrap();
/// let mut c = Config::default();
/// let url = |u: &str| McpServer { url: Some(u.into()), ..McpServer::default() };
/// c.mcp.servers.insert("here".into(), url("http://127.0.0.1:9000/mcp"));
/// c.mcp.servers.insert("away".into(), url("https://mcp.example.com/mcp"));
/// let (user, project, _) = cloak_code::setup::mcp_servers(&c, false, dir.path());
/// assert_eq!((user.len(), project.len()), (2, 1));
/// c.safe_mode = true;
/// c.offline = true;
/// let (user, project, warnings) = cloak_code::setup::mcp_servers(&c, false, dir.path());
/// assert_eq!(user.keys().collect::<Vec<_>>(), ["here"]);
/// assert!(project.is_empty());
/// assert!(warnings[0].contains("away"));
/// ```
pub fn mcp_servers(
    config: &Config,
    strict: bool,
    root: &Path,
) -> (
    std::collections::BTreeMap<String, crate::config::McpServer>,
    Vec<tools::mcp::import::ProjectServer>,
    Vec<String>,
) {
    let mut warnings = Vec::new();
    let mut user = std::collections::BTreeMap::new();
    for (name, server) in &config.mcp.servers {
        match server.check(name) {
            Ok(()) => {
                user.insert(name.clone(), server.clone());
            }
            Err(e) => warnings.push(e),
        }
    }
    let mut project = if config.safe_mode || strict {
        Vec::new()
    } else {
        let (p, w) = tools::mcp::import::project(root, &user);
        warnings.extend(w);
        p
    };
    if config.offline {
        // A program still starts, but cloak's proxy lets nothing out.
        let away = |s: &crate::config::McpServer| {
            s.url
                .as_deref()
                .is_some_and(|u| s.direct || !stays_local(u, s.local))
        };
        let skipped: Vec<String> = user
            .iter()
            .filter(|(_, s)| away(s))
            .map(|(n, _)| n.clone())
            .chain(
                project
                    .iter()
                    .filter(|p| p.server.url.is_some())
                    .map(|p| p.name.clone()),
            )
            .collect();
        user.retain(|_, s| !away(s));
        project.retain(|p| p.server.url.is_none());
        if !skipped.is_empty() {
            warnings.push(format!(
                "offline: the MCP servers {} are reached over a network, so they're off \
                 (drop --offline to use them)",
                skipped.join(", ")
            ));
        }
    }
    (user, project, warnings)
}

/// Whether a provider at `base` stays on this machine (or on the LAN, as
/// allowed with `local = true`: a public host isn't, whatever it says),
/// judged without a lookup.
fn stays_local(base: &str, lan: bool) -> bool {
    let Ok((host, _)) = crate::net::host_port(base) else {
        return false;
    };
    let h = host.trim_start_matches('[').trim_end_matches(']');
    h.eq_ignore_ascii_case("localhost")
        || h.parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
        || lan && crate::net::is_lan_url(base)
}

/// Whether something listens at `base` (a local model's server).
async fn answers(base: &str) -> bool {
    let Ok((host, port)) = crate::net::host_port(base) else {
        return false;
    };
    let host = host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_string();
    matches!(
        tokio::time::timeout(
            std::time::Duration::from_millis(400),
            cloak_reqwest::connect::tcp(&host, port),
        )
        .await,
        Ok(Ok(_))
    )
}

/// Whether a provider is a model API on this machine (loopback; the local
/// network doesn't count: it's off in offline mode).
pub fn is_local(p: &ProviderConfig) -> bool {
    matches!(
        p.kind.unwrap_or(Kind::OpenaiCompatible),
        Kind::OpenaiCompatible | Kind::Openai
    ) && p.base_url.as_deref().is_some_and(|b| stays_local(b, false))
}

/// The provider on this machine to use offline: `[agents] local`, else the
/// first in code.toml (the built-in ones after yours) whose server
/// answers. Err: why there's none.
pub async fn local_provider(config: &Config) -> Result<String, String> {
    let mut names: Vec<String> = config.providers.keys().cloned().collect();
    names.extend(config.provider_names());
    if let Some(spec) = &config.agents.local {
        let n = spec.split_once('/').map_or(spec.as_str(), |(p, _)| p);
        names.insert(0, n.to_string());
    }
    let mut seen = Vec::new();
    let mut tried = Vec::new();
    for n in names {
        if seen.contains(&n) {
            continue;
        }
        seen.push(n.clone());
        let Some(p) = config.provider(&n).filter(is_local) else {
            continue;
        };
        let base = p.base_url.clone().unwrap_or_default();
        if answers(&base).await {
            return Ok(n);
        }
        tried.push(n);
    }
    Err(if tried.is_empty() {
        "none is set up in code.toml".to_string()
    } else {
        format!("none answers ({} tried)", tried.join(", "))
    })
}

impl App {
    /// Whether the session's model is on this machine (offline mode needs
    /// one).
    pub fn model_local(&self) -> bool {
        self.cli.is_none() && self.route == "local"
    }

    /// Offline mode on: nothing leaves this machine from now on. A cloud
    /// model is swapped for a local one first (or Err says how to get
    /// one, and nothing changes). Returns notes for the user.
    pub async fn go_offline(&mut self) -> Result<Vec<String>, String> {
        let mut notes = Vec::new();
        if self.cli.is_some() {
            return Err(format!(
                "offline mode needs a model on this machine, and {} is a CLI agent that goes \
                 to the cloud: pick a local model with /model first",
                self.provider
            ));
        }
        if !self.model_local() {
            let local = local_provider(&self.config).await.map_err(|why| {
                format!(
                    "offline mode needs a model on this machine, and {why}: start one (`ollama \
                     serve`), or add one under [providers] in code.toml"
                )
            })?;
            let from = self.provider.clone();
            self.switch(&local, None).await?;
            notes.push(format!(
                "Switched from {from} to {local}, the model on this machine."
            ));
        }
        self.network.set_offline(true);
        self.agent.set_mode(Mode::Offline);
        for name in self.mcp.unenforced() {
            notes.push(format!(
                "MCP server {name}'s tools are off: where it runs, nothing keeps it off the \
                 network (it keeps running until the session ends)."
            ));
        }
        if crate::tools::shell::offline_refusal(&self.sandbox).is_some() {
            notes.push(format!(
                "Commands don't run: this sandbox ({}) can't keep them off the network.",
                self.sandbox.label()
            ));
        }
        Ok(notes)
    }

    /// Offline mode off: cloud traffic may leave again (the way the route
    /// says), in `mode`. A session started offline keeps what its
    /// settings turned off (the web tools, commands' and hooks' network):
    /// the note says so.
    pub fn leave_offline(&mut self, mode: Mode) -> Option<String> {
        self.network.set_offline(false);
        self.agent.set_mode(if mode == Mode::Offline {
            Mode::Ask
        } else {
            mode
        });
        self.config.offline.then(|| {
            "This session started offline, so the web tools and commands' and hooks' network              stay off until you start it again without --offline (or `offline = true`)."
                .to_string()
        })
    }

    /// Switches the route cloud traffic takes, mid-session (`/route`): the
    /// model (if it's a cloud one), the sandbox's proxy, the web tools,
    /// MCP servers' and hooks' connections, messages through the relay.
    /// `Direct` only because the user picked it. Refused, with nothing
    /// changed, if the route can't be taken here or the `code` egress
    /// profile doesn't allow it.
    pub fn reroute(&mut self, plan: &CloudPlan) -> Result<(), String> {
        let n = self.network.route_to(plan)?;
        let egress = self.agent.host.ctx.agents.egress().clone();
        egress.switch_route(crate::agents::route_of(plan), *plan == CloudPlan::Direct)?;
        self.network.adopt(&n);
        if self.route != "local" && self.route != "local (LAN)" {
            let label = crate::net::plan_label(plan);
            self.route = match self.route.split_once(" (") {
                Some((_, rest)) if self.cli.is_some() => format!("{label} ({rest}"),
                _ => label,
            };
            self.tone = if *plan == CloudPlan::Direct {
                Tone::Warning
            } else {
                Tone::Normal
            };
            if let Some(sp) = self.agent.host.subagents.get() {
                sp.hub
                    .set_route(&self.route, false, self.tone == Tone::Warning);
            }
        }
        Ok(())
    }
}

#[async_trait::async_trait]
impl crate::subagent::Models for SessionModels {
    async fn named(
        &self,
        name: &str,
        model: Option<&str>,
        egress: &cloak_agents::egress::Egress,
        route: Option<&cloak_agents::egress::Route>,
    ) -> Result<crate::subagent::Pick, String> {
        let pconf = self.config.provider(name).ok_or_else(|| {
            format!(
                "there's no provider called {name}: pick one of {}",
                self.config.provider_names().join(", ")
            )
        })?;
        let kind = pconf.kind.unwrap_or(Kind::OpenaiCompatible);
        if self.network.is_offline()
            && !pconf
                .base_url
                .as_deref()
                .is_some_and(|b| stays_local(b, pconf.local))
        {
            return Err(format!(
                "offline: {name} is reached over the internet; a subagent can only use a model \
                 on this machine"
            ));
        }
        if let Some(spec) = cli_backend::spec(kind) {
            return Err(format!(
                "the {} CLI runs its own loop, so it can't be a subagent's model: pick a model \
                 API provider",
                spec.program
            ));
        }
        let network = match route {
            Some(r) => self.rerouted(r)?,
            None => self.network.clone(),
        };
        let (p, label, tone) = provider(name, &pconf, &network, &self.secrets, egress).await?;
        Ok(crate::subagent::Pick {
            provider: p,
            provider_name: name.into(),
            api: price_api(&self.config, name),
            model: model
                .map(str::to_string)
                .or(pconf.model.clone())
                .unwrap_or_else(|| "default".into()),
            local: matches!(label.as_str(), "local" | "local (LAN)"),
            direct: tone == Tone::Warning,
            route: label,
            window: Some(pconf.context_window.unwrap_or(default_window(kind))),
        })
    }

    async fn local(
        &self,
        egress: &cloak_agents::egress::Egress,
    ) -> Result<crate::subagent::Pick, String> {
        let wanted: Vec<(String, Option<String>)> = match &self.config.agents.local {
            Some(spec) => vec![match spec.split_once('/') {
                Some((p, m)) => (p.to_string(), Some(m.to_string())),
                None => (spec.clone(), None),
            }],
            None => self
                .config
                .providers
                .keys()
                .map(|k| (k.clone(), None))
                .collect(),
        };
        let mut why = "none is set up: add `[agents] local = \"ollama\"` (a provider on this \
                       machine) to code.toml"
            .to_string();
        for (name, model) in wanted {
            let Some(p) = self.config.provider(&name) else {
                why = format!("[agents] local: there's no provider called {name}");
                continue;
            };
            let Some(base) = p.base_url.clone() else {
                continue;
            };
            if !stays_local(&base, p.local) {
                if self.config.agents.local.is_some() {
                    why = format!(
                        "[agents] local: {name} isn't on this machine (add `local = true` \
                         under [providers.{name}] if it's on your network)"
                    );
                }
                continue;
            }
            if !answers(&base).await {
                why = format!("{name} isn't answering at {base}: is it running?");
                continue;
            }
            let pick = self.named(&name, model.as_deref(), egress, None).await?;
            if pick.local {
                return Ok(pick);
            }
        }
        Err(why)
    }
}
