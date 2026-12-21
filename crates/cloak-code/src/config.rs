//! Settings: `code.toml` in cloak's settings folder (`~/.config/cloak/`),
//! and a project's `.cloak/code.toml`.
//!
//! A project file comes with the code you're working on, so it can only
//! narrow things: set the effort, add `deny` and `ask` rules and a
//! stricter mode, turn offline mode on. It can't choose where your prompts
//! go (its `provider` and `model` are only shown as a suggestion), add
//! `allow` rules, providers or endpoints, MCP servers (they run programs),
//! turn the sandbox off, or connect directly; those keys are ignored with
//! a warning.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::model::Effort;
use crate::permissions::Mode;

/// A provider's API.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Kind {
    /// Chat Completions, as Ollama, llama.cpp, LM Studio, vLLM and
    /// OpenRouter speak it.
    OpenaiCompatible,
    /// OpenAI itself.
    Openai,
    /// Anthropic's Messages API.
    Anthropic,
    /// AWS Bedrock (ConverseStream).
    Bedrock,
    /// Google's Gemini API.
    Gemini,
    /// An installed `claude` command line, run as the agent (it uses your
    /// own subscription).
    ClaudeCli,
    /// An installed `codex` command line, run as the agent through its
    /// app-server (it uses your own ChatGPT sign-in).
    CodexCli,
    /// An installed `gemini` command line, run as the agent (it uses your
    /// own Google sign-in).
    GeminiCli,
}

/// One provider's settings.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProviderConfig {
    /// Its API.
    pub kind: Option<Kind>,
    /// Where it is.
    pub base_url: Option<String>,
    /// The model to use.
    pub model: Option<String>,
    /// It's on your local network: connect directly (loopback addresses
    /// never need this).
    #[serde(default)]
    pub local: bool,
    /// The model's context window, in tokens.
    pub context_window: Option<u64>,
    /// An environment variable to read the key from when the vault has
    /// none.
    pub key_env: Option<String>,
    /// More headers to send.
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    /// Bedrock's region.
    pub region: Option<String>,
    /// Bedrock's profile in `~/.aws/credentials`.
    pub profile: Option<String>,
    /// Anthropic's thinking: "adaptive", "default", or a token budget.
    pub thinking: Option<toml::Value>,
    /// The program of a CLI provider: `claude`, `codex` or `gemini`
    /// (default: found on PATH, or `CLOAK_CODE_CLAUDE` / `CLOAK_CODE_CODEX`
    /// / `CLOAK_CODE_GEMINI`).
    pub path: Option<PathBuf>,
    /// Most tokens per reply.
    pub max_tokens: Option<u32>,
    /// The model takes images. On by default for Anthropic, OpenAI,
    /// Gemini, Bedrock and OpenRouter; set it for a local model with vision.
    pub vision: Option<bool>,
    /// What the provider can see, in your words: replaces cloak-code's
    /// own privacy label for it (in `/model`, `/status`, the banner).
    pub label: Option<String>,
    /// When older turns are summarized with this provider: a percent of
    /// the context window (10 to 95) or `"off"`; over `[context]`'s.
    pub autocompact: Option<Autocompact>,
}

/// `autocompact`: a percent of the context window (10 to 95), or `"off"`.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Autocompact(pub crate::limits::Compact);

impl<'de> Deserialize<'de> for Autocompact {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Autocompact, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Raw {
            Int(i64),
            Float(f64),
            Text(String),
        }
        let pct = match Raw::deserialize(d)? {
            Raw::Int(n) => n as f64,
            Raw::Float(f) => f,
            Raw::Text(t) if t.trim().eq_ignore_ascii_case("off") => {
                return Ok(Autocompact(crate::limits::Compact::Off));
            }
            Raw::Text(t) => t.trim().trim_end_matches('%').parse().map_err(|_| {
                serde::de::Error::custom(format!(
                    "autocompact is a percent of the context window (10 to 95) or \"off\", not `{t}`"
                ))
            })?,
        };
        if !(10.0..=95.0).contains(&pct) {
            return Err(serde::de::Error::custom(format!(
                "autocompact is between 10 and 95 (percent of the context window), or \"off\": not {pct}"
            )));
        }
        Ok(Autocompact(crate::limits::Compact::At(pct / 100.0)))
    }
}

/// The context window: `[context]`.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct ContextConfig {
    /// When older turns are summarized: a percent of the window (10 to
    /// 95), or `"off"` (unset: 85). `--autocompact` overrides it, a
    /// provider's own `autocompact` wins for that provider.
    pub autocompact: Option<Autocompact>,
}

/// The terminal UI: `[ui]`.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct UiConfig {
    /// Where running subagents and background commands show: `below` the
    /// prompt (the default), `above` it, or `off`.
    pub agents: AgentsLayout,
}

/// Where the list of subagents and background commands goes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AgentsLayout {
    /// Under the prompt, a row each (focus it with ↓).
    #[default]
    Below,
    /// Above the prompt, the foreground ones live.
    Above,
    /// Not shown (`/agents` still lists them).
    Off,
}

impl Config {
    /// The autocompact setting for `provider` (its own, else
    /// `[context]`'s), if set.
    pub fn autocompact(&self, provider: &str) -> Option<crate::limits::Compact> {
        self.providers
            .get(provider)
            .and_then(|p| p.autocompact)
            .or(self.context.autocompact)
            .map(|a| a.0)
    }
}

/// The sandbox's settings.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SandboxConfig {
    /// Run commands sandboxed (the default).
    #[serde(default = "yes")]
    pub enabled: bool,
    /// Network inside: "proxy" (through cloak's routes, logged) or "none".
    #[serde(default = "proxy")]
    pub network: String,
    /// More folders commands may write to (`~` is your home).
    #[serde(default)]
    pub allow_write: Vec<String>,
    /// Where the sandbox can't keep commands' network to cloak's proxy
    /// (and the system-wide cloak VPN isn't on), let commands, hooks, the
    /// status line and CLI agents run anyway, able to connect directly
    /// (`--direct-commands`).
    #[serde(default)]
    pub direct_commands: bool,
    /// Commands see your real `LANG`, `LC_*` and `TZ` (otherwise `C.UTF-8`
    /// and `UTC`, which say nothing about where you are).
    #[serde(default)]
    pub real_locale: bool,
    /// Overlay rewind (Linux, full sandbox): commands run over an overlay
    /// of the project, so what they change is captured exactly and
    /// `/rewind` can undo it like an edit. Off by default.
    #[serde(default)]
    pub overlay: bool,
    /// Devices commands may use: groups (`gpu`, `audio`, `camera`,
    /// `serial`, `usb`, `display`, `kvm`) or paths under `/dev`
    /// ([`crate::sandbox::devices`]). None by default.
    #[serde(default)]
    pub allow: Vec<String>,
    /// The devices the project's `.cloak/code.toml` asks for
    /// (`[sandbox] allow`): used only once you approve them
    /// (`/sandbox allow project`).
    #[serde(skip)]
    pub project_allow: Vec<String>,
}

fn yes() -> bool {
    true
}

fn proxy() -> String {
    "proxy".into()
}

impl Default for SandboxConfig {
    fn default() -> Self {
        SandboxConfig {
            enabled: true,
            network: proxy(),
            allow_write: Vec::new(),
            direct_commands: false,
            real_locale: false,
            overlay: false,
            allow: Vec::new(),
            project_allow: Vec::new(),
        }
    }
}

/// Permission rules.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RulesConfig {
    /// Run without asking: `tool` or `tool(pattern)`.
    #[serde(default)]
    pub allow: Vec<String>,
    /// Always ask, in every mode (wins over allow).
    #[serde(default)]
    pub ask: Vec<String>,
    /// Never run (wins over ask and allow).
    #[serde(default)]
    pub deny: Vec<String>,
}

/// MCP settings: `[mcp.servers.NAME]`.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpConfig {
    /// The servers to start, by name.
    #[serde(default)]
    pub servers: BTreeMap<String, McpServer>,
    /// The most tokens of one tool answer the model gets (default 10000);
    /// a longer one is cut, with a note. `MAX_MCP_OUTPUT_TOKENS` wins.
    pub max_output_tokens: Option<usize>,
}

/// An MCP server: a program to start (`command`, over stdio) or one to
/// reach at a `url` (streamable HTTP, or `transport = "sse"`). Its answers
/// always taint the session: they're text from outside.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpServer {
    /// The program.
    pub command: Option<String>,
    /// Its arguments.
    #[serde(default)]
    pub args: Vec<String>,
    /// Where it is (`https://...`): reached through the VPN or Tor, like
    /// cloud models; on this machine directly.
    pub url: Option<String>,
    /// How a `url` is spoken to: `http` (streamable HTTP, the default) or
    /// `sse` (the older server-sent events).
    pub transport: Option<McpTransport>,
    /// Headers from the vault, by name only: `{ "X-Api-Key" = "SECRET" }`
    /// sends the secret's value as the header. Never values here.
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    /// A secret from the vault sent as `Authorization: Bearer VALUE`.
    pub bearer: Option<String>,
    /// The `url` is on your local network: connect directly (loopback
    /// addresses never need this).
    #[serde(default)]
    pub local: bool,
    /// Connect to the `url` directly, not through the VPN or Tor: the
    /// server then sees your IP address.
    #[serde(default)]
    pub direct: bool,
    /// Plain environment values (a project's `.mcp.json`, approved with
    /// them); never read from code.toml.
    #[serde(skip)]
    pub literal_env: Vec<(String, String)>,
    /// Plain header values (a project's `.mcp.json`, approved with them);
    /// never read from code.toml.
    #[serde(skip)]
    pub literal_headers: Vec<(String, String)>,
    /// Secrets from the vault it gets as environment variables, by name
    /// only: `["GITHUB_TOKEN"]` (the variable is named like the secret),
    /// or `{ GITHUB_PERSONAL_ACCESS_TOKEN = "GITHUB_TOKEN" }` (variable =
    /// secret). Nothing else from your environment but a few safe
    /// variables (`PATH`, `LANG`...) and the proxy.
    #[serde(default)]
    pub env: McpEnv,
    /// How it's sandboxed.
    #[serde(default)]
    pub sandbox: McpSandbox,
    /// Seconds a call may take (default 120).
    pub timeout: Option<u64>,
    /// For a `url` that wants a sign-in (`/mcp login NAME`): the app's
    /// client ID at its sign-in server, when that server doesn't let apps
    /// register themselves. Not a secret.
    pub client_id: Option<String>,
}

/// How an MCP server at a URL is spoken to.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum McpTransport {
    /// Streamable HTTP.
    #[default]
    Http,
    /// HTTP with server-sent events (the protocol's older transport).
    Sse,
}

impl McpServer {
    /// "stdio", "http" or "sse".
    pub fn transport_name(&self) -> &'static str {
        match (&self.url, self.transport.unwrap_or_default()) {
            (None, _) => "stdio",
            (Some(_), McpTransport::Http) => "http",
            (Some(_), McpTransport::Sse) => "sse",
        }
    }

    /// The vault secrets it would get: (how it gets each, the secret's
    /// name), every one, in a fixed order. `env T`, `header X-Key`,
    /// `bearer`.
    pub fn secrets_asked(&self) -> Vec<(String, String)> {
        let mut out: Vec<(String, String)> = self
            .env
            .pairs()
            .into_iter()
            .map(|(var, secret)| (format!("env {var}"), secret))
            .collect();
        out.extend(
            self.headers
                .iter()
                .map(|(h, secret)| (format!("header {h}"), secret.clone())),
        );
        if let Some(b) = &self.bearer {
            out.push(("bearer (Authorization header)".into(), b.clone()));
        }
        out
    }

    /// The same server with only the secrets in `granted`: every other
    /// vault reference is left out, so it's never read.
    pub fn granted_only(&self, granted: &std::collections::BTreeSet<String>) -> McpServer {
        let mut s = self.clone();
        s.env = McpEnv::Map(
            self.env
                .pairs()
                .into_iter()
                .filter(|(_, secret)| granted.contains(secret))
                .collect(),
        );
        s.headers.retain(|_, secret| granted.contains(secret));
        if s.bearer.as_ref().is_some_and(|b| !granted.contains(b)) {
            s.bearer = None;
        }
        s
    }

    /// What's wrong with it, if anything: it needs a `command` or a
    /// `url` (not both), and the options that go with each.
    pub fn check(&self, name: &str) -> Result<(), String> {
        if !valid_server_name(name) {
            return Err(format!(
                "`{name}` can't be an MCP server's name: use letters, digits, - and _"
            ));
        }
        match (&self.command, &self.url) {
            (Some(_), Some(_)) => Err(format!(
                "MCP server {name} has both `command` and `url`: it's one or the other"
            )),
            (None, None) => Err(format!(
                "MCP server {name} needs `command` (a program) or `url` (a server to reach)"
            )),
            (Some(_), None) => {
                if self.transport.is_some()
                    || !self.headers.is_empty()
                    || self.bearer.is_some()
                    || self.local
                    || self.direct
                    || self.client_id.is_some()
                {
                    return Err(format!(
                        "MCP server {name}: `transport`, `headers`, `bearer`, `local`, \
                         `direct` and `client_id` go with `url`, not `command`"
                    ));
                }
                Ok(())
            }
            (None, Some(url)) => {
                crate::net::host_port(url).map_err(|e| format!("MCP server {name}: {e}"))?;
                if !self.args.is_empty() || self.sandbox != McpSandbox::Default {
                    return Err(format!(
                        "MCP server {name}: `args` and `sandbox` go with `command`; a server at \
                         a URL runs elsewhere"
                    ));
                }
                Ok(())
            }
        }
    }
}

/// Whether `name` can name an MCP server: letters, digits, `-`, `_` (it
/// goes into tool names and `@` mentions).
pub fn valid_server_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 40
        && !name.contains("__")
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

/// An MCP server's secrets, by name.
#[derive(Clone, Debug, Deserialize)]
#[serde(untagged)]
pub enum McpEnv {
    /// Variables named like the secrets.
    Names(Vec<String>),
    /// Variable = secret.
    Map(BTreeMap<String, String>),
}

impl Default for McpEnv {
    fn default() -> McpEnv {
        McpEnv::Names(Vec::new())
    }
}

impl McpEnv {
    /// (variable, secret) pairs.
    pub fn pairs(&self) -> Vec<(String, String)> {
        match self {
            McpEnv::Names(n) => n.iter().map(|s| (s.clone(), s.clone())).collect(),
            McpEnv::Map(m) => m.iter().map(|(k, v)| (k.clone(), v.clone())).collect(),
        }
    }
}

/// How an MCP server is sandboxed.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum McpSandbox {
    /// The session's sandbox, the project read-only, network only through
    /// cloak's proxy.
    #[default]
    Default,
    /// The same, with the project writable.
    WorkspaceWrite,
    /// No sandbox (said at the start): it can read and change your files.
    Off,
}

/// Which of cloak-agents' tool groups are on.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolsConfig {
    /// `web`, `seal`, `memory`, `send`, `open`, `secrets` (or `all`,
    /// `default`); unset: web, seal and memory. The policy tools are
    /// always on.
    pub groups: Option<Vec<String>>,
}

impl ToolsConfig {
    /// The groups, checked.
    pub fn groups(&self) -> Result<Vec<cloak_agents::tool::Group>, String> {
        let list = match &self.groups {
            None => "default".to_string(),
            Some(g) => g.join(","),
        };
        cloak_agents::tool::Group::parse_list(&list).map_err(|e| format!("[tools] groups: {e}"))
    }
}

/// Subagents (the `task` tool).
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct AgentsConfig {
    /// How many run at once (more wait their turn).
    pub max_parallel: usize,
    /// How deep they nest: 1, subagents can't start their own.
    pub max_depth: usize,
    /// When a background agent finishes while nothing runs, start a short
    /// turn to hand the model its report (false: it waits for your next
    /// message).
    pub wake_on_report: bool,
    /// The local model agents that prefer one use (`explore`), or that
    /// must (`route: local`): `PROVIDER` or `PROVIDER/MODEL`. Unset: the
    /// first provider in code.toml on this machine (or with `local =
    /// true`) that answers.
    pub local: Option<String>,
}

impl Default for AgentsConfig {
    fn default() -> AgentsConfig {
        AgentsConfig {
            max_parallel: 4,
            max_depth: 1,
            wake_on_report: true,
            local: None,
        }
    }
}

/// Saved sessions: how many to keep, and how long (`[sessions]`).
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct SessionsConfig {
    /// Sessions unchanged for longer than this many days are removed, with
    /// their checkpoints (unset: kept until `max`).
    pub keep_days: Option<u64>,
    /// At most this many are kept, the oldest go first (default 500).
    pub max: Option<usize>,
}

impl SessionsConfig {
    /// As [`crate::session::Keep`].
    pub fn keep(&self) -> crate::session::Keep {
        crate::session::Keep {
            days: self.keep_days,
            max: self
                .max
                .unwrap_or(crate::session::MAX_SESSIONS)
                .clamp(1, crate::session::MAX_SESSIONS),
        }
    }
}

/// What reading untrusted content (web pages, search results, MCP
/// servers' answers) changes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Untrusted {
    /// Risky actions ask, even in auto mode, and the exfiltration guard
    /// asks before odd data goes to a new host.
    #[default]
    Ask,
    /// Taint is recorded (`/taint` shows it) but changes nothing: for
    /// unattended runs. Deny rules, ask rules and protected paths still
    /// hold, and the guard still blocks credentials.
    Allow,
}

/// A length of time (`5m`, `90s`, `1h`; a bare number is seconds), in
/// seconds.
pub fn parse_secs(text: &str) -> Result<u64, String> {
    let t = text.trim();
    let (num, unit) = t
        .find(|c: char| !c.is_ascii_digit())
        .map_or((t, ""), |i| t.split_at(i));
    let n: u64 = num
        .parse()
        .map_err(|_| format!("`{text}` isn't a length of time (like 90s, 5m, 1h)"))?;
    let unit = match unit.trim() {
        "" | "s" => 1,
        "m" => 60,
        "h" => 3600,
        _ => return Err(format!("`{text}`: use s, m or h")),
    };
    Ok(n.saturating_mul(unit))
}

/// [`parse_secs`] for serde: a string, or a number of seconds.
fn duration_secs<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<u64>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Text {
        Secs(u64),
        Words(String),
    }
    match Option::<Text>::deserialize(d)? {
        None => Ok(None),
        Some(Text::Secs(n)) => Ok(Some(n)),
        Some(Text::Words(w)) => parse_secs(&w).map(Some).map_err(serde::de::Error::custom),
    }
}

/// Everything in `code.toml`.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// The provider to use.
    pub provider: Option<String>,
    /// The model (overrides the provider's).
    pub model: Option<String>,
    /// Thinking effort.
    pub effort: Option<Effort>,
    /// Permission mode to start in.
    pub mode: Option<Mode>,
    /// Connect to cloud providers directly, not through the VPN or Tor.
    #[serde(default)]
    pub direct: bool,
    /// Providers.
    #[serde(default)]
    pub providers: BTreeMap<String, ProviderConfig>,
    /// Permission rules.
    #[serde(default)]
    pub permissions: RulesConfig,
    /// The sandbox.
    #[serde(default)]
    pub sandbox: SandboxConfig,
    /// MCP servers.
    #[serde(default)]
    pub mcp: McpConfig,
    /// cloak-agents' tools.
    #[serde(default)]
    pub tools: ToolsConfig,
    /// Subagents.
    #[serde(default)]
    pub agents: AgentsConfig,
    /// The context window (`[context]`).
    #[serde(default)]
    pub context: ContextConfig,
    /// The terminal UI (`[ui]`).
    #[serde(default)]
    pub ui: UiConfig,
    /// Saved sessions.
    #[serde(default)]
    pub sessions: SessionsConfig,
    /// A command whose first line of output replaces the footer's second
    /// row; it gets the session as JSON on stdin and runs sandboxed with
    /// no network (see `ui::statusline`). Only your own code.toml can set
    /// it.
    pub statusline: Option<String>,
    /// A paste of more lines than this shows as a `[Pasted N lines]` chip
    /// in the prompt (default 10); the whole text is still sent.
    pub paste_chip_lines: Option<usize>,
    /// Start in offline mode: nothing leaves this machine (a local model
    /// only, no web, no network for commands, MCP servers or hooks).
    /// `--offline` does the same; a project can set it too.
    #[serde(default)]
    pub offline: bool,
    /// What's shown and taken out before a request leaves.
    #[serde(default)]
    pub privacy: PrivacyConfig,
    /// Plugins: whose signatures a plugin from git must carry.
    #[serde(default)]
    pub plugins: PluginsConfig,
    /// The identity commands, the CLI agents and the web tools present:
    /// time zone, language, user and machine name (`[identity]`;
    /// `CLOAK_IDENTITY_*` variables override it).
    #[serde(default)]
    pub identity: cloak_reqwest::persona::Settings,
    /// Hooks: settings (`network`, `write`, `timeout`, `claude`,
    /// `disabled`, `unsandboxed`) and `[[hooks.EVENT]]` lists, read by
    /// [`crate::hooks::load`].
    #[serde(default)]
    pub hooks: toml::Table,
    /// `--safe-mode`: nothing of the project's is loaded that could act
    /// or instruct (hooks, commands, skills, agents, MCP servers,
    /// instruction files). Set from the command line only.
    #[serde(skip)]
    pub safe_mode: bool,
    /// What reading untrusted content changes: `ask` (risky actions and
    /// odd outgoing data ask) or `allow` (only recorded, for runs nobody
    /// watches). Only your own code.toml or `--trust-untrusted` sets it.
    #[serde(default)]
    pub untrusted: Untrusted,
    /// How long a permission question waits for you before it counts as "no" (`5m`,
    /// `1h`): the run carries on without what it asked for. Unset: it
    /// waits until you answer. Only your own code.toml or
    /// `--ask-timeout` sets it.
    #[serde(default, deserialize_with = "duration_secs")]
    pub ask_timeout: Option<u64>,
    /// The same for the model's own questions to you (and a plan waiting
    /// for approval), apart: unset, they wait however long it takes,
    /// whatever `ask_timeout` says. One timed out is left to the model's
    /// judgment (a plan stays a plan).
    #[serde(default, deserialize_with = "duration_secs")]
    pub question_timeout: Option<u64>,
    /// Nothing waits for you: questions answer themselves (see
    /// [`crate::unattended`]). Only your own code.toml or
    /// `--unattended` sets it.
    #[serde(default)]
    pub unattended: bool,
    /// Memory.
    #[serde(default)]
    pub memory: MemoryConfig,
    /// The colours: `dark`, `light`, `dark-colorblind`,
    /// `light-colorblind` or `night` (unset: dark or light, as the
    /// terminal's background is). `/theme` sets it.
    pub theme: Option<String>,
    /// Notifications when a turn ends or a question waits.
    #[serde(default)]
    pub notify: NotifyConfig,
    /// The browser tools. Only your own code.toml can set them.
    #[serde(default)]
    pub browser: BrowserConfig,
    /// Computer use (the `computer` tool). Only your own code.toml can
    /// set it.
    #[serde(default)]
    pub computer: ComputerConfig,
    /// How the prompt edits: `normal` (readline's keys) or `vim`. `/vim`
    /// switches and saves it.
    pub editor_mode: Option<String>,
    /// The output style: `default`, `explanatory`, `learning`, or one of
    /// your own (`~/.config/cloak/output-styles/NAME.md`). `/output-style`
    /// picks and saves it.
    pub output_style: Option<String>,
}

/// The browser tools: `[browser]`.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct BrowserConfig {
    /// Turn on the `browser_*` tools (a headless Chrome, Chromium, Edge
    /// or Brave you have, with a throwaway profile, its traffic through
    /// cloak's proxy).
    pub enabled: bool,
    /// The browser (unset: `CLOAK_CODE_BROWSER`, else the first found).
    pub path: Option<PathBuf>,
    /// Ports on this machine pages may reach (your dev server's).
    pub local_ports: Vec<u16>,
    /// Seconds a page may take to load (default 30).
    pub timeout: Option<u64>,
}

impl BrowserConfig {
    /// As the browser's settings.
    pub fn settings(&self) -> crate::browser::Settings {
        crate::browser::Settings {
            path: self
                .path
                .as_ref()
                .map(|p| PathBuf::from(crate::tools::expand_home(&p.to_string_lossy()))),
            local_ports: self.local_ports.clone(),
            timeout: std::time::Duration::from_secs(self.timeout.unwrap_or(30).clamp(1, 600)),
            viewport: None,
        }
    }
}

/// Computer use: `[computer]` (see [`crate::computer`]).
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct ComputerConfig {
    /// `off` (the default), `sandbox` (a virtual desktop of its own,
    /// Linux), `browser` (the private headless browser) or `desktop`
    /// (your own screen, asked first). `--computer` overrides it.
    pub mode: Option<String>,
    /// The display's width the model is shown (default 1280; a bigger
    /// screen is scaled down to it, and the model's clicks back up).
    pub width: Option<u32>,
    /// Its height (default 800).
    pub height: Option<u32>,
    /// The sandboxed desktop's X server: `xvfb` or `xephyr` (unset:
    /// whichever is installed, Xvfb first).
    pub server: Option<String>,
    /// What the sandboxed desktop starts: `browser` (Chrome or Chromium
    /// with a throwaway profile) and commands, run in the sandbox
    /// (default `["browser"]`).
    pub apps: Option<Vec<String>>,
    /// The browser for it (unset: `[browser] path`, `CLOAK_CODE_BROWSER`,
    /// else the first found).
    pub browser: Option<PathBuf>,
    /// Your own desktop: `ask` (the first use each session, the default),
    /// `allow` (no question, for runs you set up to go unattended), or
    /// `never`.
    pub real_desktop: Option<String>,
    /// Your own desktop's monitor, by name (`DP-1`), where cloak drives
    /// the compositor itself (Hyprland, Sway, river, Wayfire); unset: the
    /// biggest. GNOME and KDE ask in their own dialog.
    pub monitor: Option<String>,
    /// Offer it as the provider's own computer tool where there is one
    /// (Anthropic's; OpenAI's computer-use model), else as a function
    /// (default true).
    pub native: Option<bool>,
    /// Screenshots as JPEG of this quality, 1 to 100 (unset: PNG).
    pub jpeg_quality: Option<u8>,
    /// How many of the latest screenshots are sent to the model again
    /// (default 3; older ones are left out of the context).
    pub keep_screenshots: Option<usize>,
    /// Let cloak's desktop app watch it live, pause it and take over
    /// (default true; never your own desktop).
    pub live_view: Option<bool>,
}

impl ComputerConfig {
    /// The settings, with `--computer`'s mode over `mode` (`off`: none);
    /// None when it's off. `browser_path` is `[browser] path`.
    pub fn settings(
        &self,
        flag: Option<&str>,
        browser_path: Option<&Path>,
    ) -> Result<Option<crate::computer::Settings>, String> {
        use crate::computer::{Mode, RealDesktop, Settings};
        let mode = match flag.or(self.mode.as_deref()).map(str::trim) {
            None | Some("off" | "false" | "") => return Ok(None),
            Some(m) => Mode::parse(m).ok_or_else(|| {
                format!("computer mode `{m}`: it's sandbox, browser, desktop or off")
            })?,
        };
        let d = Settings::default();
        let (mw, mh) = cloak_computer::frame::MAX_SIZE;
        let width = self.width.unwrap_or(d.size.0);
        let height = self.height.unwrap_or(d.size.1);
        if !(200..=mw).contains(&width) || !(200..=mh).contains(&height) {
            return Err(format!(
                "[computer] width and height: from 200 to {mw}×{mh}, not {width}×{height}"
            ));
        }
        let real_desktop = match self.real_desktop.as_deref() {
            None => RealDesktop::Ask,
            Some(r) => RealDesktop::parse(r).ok_or_else(|| {
                format!("[computer] real_desktop = \"{r}\": it's ask, allow or never")
            })?,
        };
        if let Some(q) = self.jpeg_quality
            && !(1..=100).contains(&q)
        {
            return Err(format!("[computer] jpeg_quality = {q}: from 1 to 100"));
        }
        let expand = |p: &Path| PathBuf::from(crate::tools::expand_home(&p.to_string_lossy()));
        Ok(Some(Settings {
            mode,
            size: (width, height),
            server: self.server.clone(),
            monitor: self.monitor.clone(),
            apps: self.apps.clone().unwrap_or(d.apps),
            real_desktop,
            native: self.native.unwrap_or(true),
            jpeg: self.jpeg_quality,
            keep_screenshots: self.keep_screenshots.unwrap_or(d.keep_screenshots).max(1),
            live_view: self.live_view.unwrap_or(true),
            browser: self.browser.as_deref().or(browser_path).map(expand),
        }))
    }
}

/// Notifications: `[notify]`.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct NotifyConfig {
    /// How: `auto` (the terminal's own notification where it has one,
    /// else the bell), `bell`, `osc` (OSC 9 or 777), `system`
    /// (`notify-send`, `osascript`, a Windows toast) or `off`.
    pub method: String,
    /// Say what it's about (the start of the answer, the question). Off:
    /// only "cloak code: done" or "cloak code: needs your answer", since
    /// desktop notifications are logged and shown on lock screens.
    pub detail: bool,
    /// Seconds a turn must have run before it notifies, when the terminal
    /// can't say whether it has the focus (default 30).
    pub after: u64,
}

impl Default for NotifyConfig {
    fn default() -> Self {
        NotifyConfig {
            method: "auto".into(),
            detail: false,
            after: 30,
        }
    }
}

/// `text` (a `code.toml`) with the top-level `key` set to the string
/// `value`: an existing line changed in place, else a line added before
/// the first table; everything else left as it was.
pub fn set_top_level(text: &str, key: &str, value: &str) -> String {
    let line = format!("{key} = {}", toml::Value::String(value.to_string()));
    let mut out: Vec<String> = Vec::new();
    let mut done = false;
    let mut in_table = false;
    for l in text.lines() {
        let t = l.trim_start();
        if t.starts_with('[') {
            if !done {
                // Before the first table, after any blank lines.
                let at = out
                    .iter()
                    .rposition(|o| !o.trim().is_empty())
                    .map_or(0, |i| i + 1);
                out.insert(at, line.clone());
                done = true;
            }
            in_table = true;
        }
        let is_key = !in_table
            && t.strip_prefix(key)
                .is_some_and(|r| r.trim_start().starts_with('='));
        if is_key && !done {
            out.push(line.clone());
            done = true;
        } else if !is_key {
            out.push(l.to_string());
        }
    }
    if !done {
        out.push(line);
    }
    let mut s = out.join("\n");
    s.push('\n');
    s
}

/// Memory: `[memory]`.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MemoryConfig {
    /// Auto memory: the model saves notes in cloak's encrypted memory,
    /// and they're in the next session's prompt (default on; `/memory`
    /// turns it off for a session).
    #[serde(default = "yes")]
    pub auto: bool,
}

impl Default for MemoryConfig {
    fn default() -> Self {
        MemoryConfig { auto: true }
    }
}

/// `[privacy]`: what's shown and taken out before a message goes to a
/// cloud model.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct PrivacyConfig {
    /// Before each message to a cloud model, show what will be redacted
    /// (and ask to send it); ctrl+p shows it for one message.
    pub preview_redactions: bool,
    /// Paths under your home folder go to cloud models as `~/...`
    /// (default on).
    pub redact_home: bool,
    /// The claude, codex and gemini CLIs see your own git name and email
    /// (`~/.gitconfig`), which they put in what they send their vendor.
    /// Off: a neutral identity (`[identity]`'s user name).
    pub cli_git_identity: bool,
    /// Personal data (emails, phone numbers, IP addresses, IBANs, card
    /// numbers, street addresses, and `names` and `terms`) goes to a
    /// cloud model as placeholders (`<EMAIL_1>`), swapped back in what it
    /// writes ([`crate::placeholders`]). Off by default; `/privacy`
    /// switches it.
    pub placeholders: bool,
    /// Names to swap for placeholders (`<NAME_1>`), with `placeholders`.
    pub names: Vec<String>,
    /// Other words or phrases to swap for placeholders (`<TERM_1>`).
    pub terms: Vec<String>,
    /// What the model gets of a command that used a `$CLOAK_SECRET_*`:
    /// `hide` (only its exit code and length), `redact` (the output with
    /// every secret value taken out: the default) or `show` (the same as
    /// `redact`, saying it was a secret's command).
    pub secret_output: SecretOutput,
    /// Where `/export` seals the file to by default: an age recipient
    /// (`age1...`). Unset: your own key in cloak's vault.
    pub export_recipient: Option<String>,
}

impl Default for PrivacyConfig {
    fn default() -> PrivacyConfig {
        PrivacyConfig {
            preview_redactions: false,
            redact_home: true,
            cli_git_identity: false,
            placeholders: false,
            names: Vec::new(),
            terms: Vec::new(),
            secret_output: SecretOutput::Redact,
            export_recipient: None,
        }
    }
}

impl PrivacyConfig {
    /// The placeholder settings these make.
    pub fn placeholders(&self) -> crate::placeholders::Settings {
        crate::placeholders::Settings {
            on: self.placeholders,
            names: self.names.clone(),
            terms: self.terms.clone(),
        }
    }
}

/// `[privacy] secret_output`: what the model gets of a command's output
/// when the command used a saved secret.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum SecretOutput {
    /// Nothing of it: only the exit code and how long it was.
    Hide,
    /// The output, with every secret value cloak knows taken out.
    #[default]
    Redact,
    /// The same as `redact` (values are always taken out), without the
    /// note that it's a secret's command.
    Show,
}

impl SecretOutput {
    /// How strict: `hide` the most.
    pub fn strictness(self) -> u8 {
        match self {
            SecretOutput::Show => 0,
            SecretOutput::Redact => 1,
            SecretOutput::Hide => 2,
        }
    }
}

/// `[plugins]`: what a plugin fetched with git must carry.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct PluginsConfig {
    /// Keys whose signature a plugin from git must carry (on its commit,
    /// or on the tag you named): each an OpenPGP public key file
    /// (`~/keys/team.asc`, armored or binary), or an SSH public key
    /// (`ssh-ed25519 AAAA... name`). Empty: no signature is asked for;
    /// plugins are still pinned to the commit you installed.
    pub trusted_keys: Vec<String>,
}

/// The providers known without any settings.
pub fn builtin(name: &str) -> Option<ProviderConfig> {
    let p = |kind, url: &str, model: &str| {
        Some(ProviderConfig {
            kind: Some(kind),
            base_url: Some(url.to_string()),
            model: Some(model.to_string()),
            ..ProviderConfig::default()
        })
    };
    match name {
        "ollama" => p(
            Kind::OpenaiCompatible,
            "http://127.0.0.1:11434/v1",
            "qwen3-coder",
        ),
        "lmstudio" => p(
            Kind::OpenaiCompatible,
            "http://127.0.0.1:1234/v1",
            "local-model",
        ),
        "llamacpp" => p(
            Kind::OpenaiCompatible,
            "http://127.0.0.1:8080/v1",
            "local-model",
        ),
        "vllm" => p(
            Kind::OpenaiCompatible,
            "http://127.0.0.1:8000/v1",
            "local-model",
        ),
        "openrouter" => Some(ProviderConfig {
            key_env: Some("OPENROUTER_API_KEY".into()),
            ..p(
                Kind::OpenaiCompatible,
                "https://openrouter.ai/api/v1",
                "anthropic/claude-opus-5-5",
            )?
        }),
        "openai" => Some(ProviderConfig {
            key_env: Some("OPENAI_API_KEY".into()),
            ..p(Kind::Openai, "https://api.openai.com/v1", "gpt-5")?
        }),
        "anthropic" => Some(ProviderConfig {
            key_env: Some("ANTHROPIC_API_KEY".into()),
            ..p(
                Kind::Anthropic,
                crate::model::anthropic::DEFAULT_BASE,
                "claude-opus-5-5",
            )?
        }),
        "gemini" => Some(ProviderConfig {
            key_env: Some("GEMINI_API_KEY".into()),
            ..p(
                Kind::Gemini,
                crate::model::gemini::DEFAULT_BASE,
                crate::model::gemini::DEFAULT_MODEL,
            )?
        }),
        "bedrock" => Some(ProviderConfig {
            kind: Some(Kind::Bedrock),
            region: Some("us-east-1".into()),
            model: Some("anthropic.claude-opus-5-5".into()),
            ..ProviderConfig::default()
        }),
        "claude-cli" => Some(ProviderConfig {
            kind: Some(Kind::ClaudeCli),
            ..ProviderConfig::default()
        }),
        "codex-cli" => Some(ProviderConfig {
            kind: Some(Kind::CodexCli),
            ..ProviderConfig::default()
        }),
        "gemini-cli" => Some(ProviderConfig {
            kind: Some(Kind::GeminiCli),
            ..ProviderConfig::default()
        }),
        _ => None,
    }
}

/// Names of the built-in providers.
pub const BUILTIN: &[&str] = &[
    "ollama",
    "lmstudio",
    "llamacpp",
    "vllm",
    "openrouter",
    "openai",
    "anthropic",
    "gemini",
    "bedrock",
    "claude-cli",
    "codex-cli",
    "gemini-cli",
];

/// What a provider can see, in a sentence (`/status`): who reads your
/// prompts, and what identifies you. `direct`: cloud traffic goes out in
/// the clear (`--direct`), so the provider sees your IP address too.
pub fn privacy_label(name: &str, p: &ProviderConfig, direct: bool) -> String {
    if let Some(l) = &p.label {
        return if direct {
            format!("{l} · direct: your IP address shows")
        } else {
            l.clone()
        };
    }
    let url = p.base_url.clone().unwrap_or_default();
    let loopback = crate::ui::models::loopback(&url).is_some();
    let ip = if direct {
        "and your IP address (direct connection)"
    } else {
        "your IP address hidden by the VPN or Tor"
    };
    if name == "fake" {
        return "scripted model: nothing leaves this machine".into();
    }
    match p.kind.unwrap_or(Kind::OpenaiCompatible) {
        Kind::ClaudeCli => format!(
            "Claude CLI: Anthropic sees your prompts, and your subscription identifies you; {}",
            if direct {
                "it sees your IP address too (direct connection)"
            } else {
                "only your IP address is hidden"
            }
        ),
        Kind::CodexCli => format!(
            "Codex CLI: OpenAI sees your prompts, and your ChatGPT or OpenAI account identifies \
             you; {}",
            if direct {
                "it sees your IP address too (direct connection)"
            } else {
                "only your IP address is hidden"
            }
        ),
        Kind::GeminiCli => format!(
            "Gemini CLI: Google sees your prompts, and your Google account identifies you; {}",
            if direct {
                "it sees your IP address too (direct connection)"
            } else {
                "only your IP address is hidden"
            }
        ),
        Kind::Bedrock => {
            format!("AWS sees your prompts, and your AWS account identifies you; {ip}")
        }
        Kind::Gemini => format!(
            "Google sees your prompts (its API terms apply: on the free tier it may use them to \
             improve its products); {ip}"
        ),
        Kind::Anthropic => format!("Anthropic sees your prompts (its API terms apply); {ip}"),
        Kind::Openai => format!("OpenAI sees your prompts (its API terms apply); {ip}"),
        Kind::OpenaiCompatible if loopback => "local: nothing leaves this machine".into(),
        Kind::OpenaiCompatible if p.local && crate::net::is_lan_url(&url) => {
            "your network: prompts stay on your local network".into()
        }
        Kind::OpenaiCompatible if p.local => {
            let host = crate::net::host_port(&url)
                .map(|(h, _)| h)
                .unwrap_or_else(|_| name.to_string());
            format!(
                "{host} sees your prompts and your IP address: `local = true` on an address \
                 that isn't on your network connects to it directly"
            )
        }
        Kind::OpenaiCompatible if name == "openrouter" || url.contains("openrouter.ai") => {
            format!(
                "OpenRouter sees your prompts, and so does the model's host it passes them to; {ip}"
            )
        }
        Kind::OpenaiCompatible => {
            let host = crate::net::host_port(&url)
                .map(|(h, _)| h)
                .unwrap_or_else(|_| name.to_string());
            format!("{host} sees your prompts; {ip}")
        }
    }
}

impl Config {
    /// A provider's settings: the built-in ones, with the user's on top.
    pub fn provider(&self, name: &str) -> Option<ProviderConfig> {
        let user = self.providers.get(name).cloned();
        match (builtin(name), user) {
            (None, None) => None,
            (Some(b), None) => Some(b),
            (None, Some(u)) => Some(u),
            (Some(b), Some(u)) => Some(ProviderConfig {
                kind: u.kind.or(b.kind),
                base_url: u.base_url.or(b.base_url),
                model: u.model.or(b.model),
                local: u.local || b.local,
                context_window: u.context_window.or(b.context_window),
                key_env: u.key_env.or(b.key_env),
                headers: if u.headers.is_empty() {
                    b.headers
                } else {
                    u.headers
                },
                region: u.region.or(b.region),
                profile: u.profile.or(b.profile),
                thinking: u.thinking.or(b.thinking),
                path: u.path.or(b.path),
                max_tokens: u.max_tokens.or(b.max_tokens),
                vision: u.vision.or(b.vision),
                autocompact: u.autocompact.or(b.autocompact),
                label: u.label.or(b.label),
            }),
        }
    }

    /// Every provider name: built in and configured.
    pub fn provider_names(&self) -> Vec<String> {
        let mut names: Vec<String> = BUILTIN.iter().map(|s| s.to_string()).collect();
        for k in self.providers.keys() {
            if !names.contains(k) {
                names.push(k.clone());
            }
        }
        names
    }
}

/// `code.toml` in cloak's settings folder.
pub fn user_path() -> Option<PathBuf> {
    cloak_reqwest::envfile::config_dir().map(|d| d.join("code.toml"))
}

/// Reads the user's file (missing is fine).
pub fn load_user(path: Option<&Path>) -> Result<Config, String> {
    let Some(path) = path else {
        return Ok(Config::default());
    };
    match read_user_file(path)? {
        Some(text) => parse(&text).map_err(|e| format!("{}: {e}", path.display())),
        None => Ok(Config::default()),
    }
}

/// Reads one of your own settings files (`code.toml`, `keybindings.json`,
/// the plugins' list) from cloak's vault: `None` if there's none yet. A
/// plaintext one (from before, or saved by hand) is encrypted now, over
/// the plain copy, unless this process writes nothing (`--ephemeral`); a
/// locked vault asks for its passphrase, or says how to give it.
pub fn read_user_file(path: &Path) -> Result<Option<String>, String> {
    cloak_reqwest::vault::read_settings_to_string(path)
        .map_err(|e| format!("{}: {e}", path.display()))
}

/// Writes one of your own settings files, encrypted in cloak's vault
/// (`cloak vault edit code.toml` changes it by hand).
pub fn write_user_file(path: &Path, text: &str) -> Result<(), String> {
    cloak_reqwest::vault::write(path, text.as_bytes())
        .map_err(|e| format!("{}: {e}", path.display()))
}

/// Parses a settings file.
pub fn parse(text: &str) -> Result<Config, String> {
    toml::from_str(text).map_err(|e| e.to_string())
}

/// The keys a project file may set.
const PROJECT_KEYS: &[&str] = &[
    "provider",
    "model",
    "effort",
    "mode",
    "permissions",
    "hooks",
    "offline",
    "sandbox",
    "privacy",
];

/// Applies a project's `.cloak/code.toml` on top: only what can't widen
/// access (see the module's notes). Returns warnings for what was ignored.
pub fn apply_project(config: &mut Config, text: &str) -> Result<Vec<String>, String> {
    let value: toml::Table = toml::from_str(text).map_err(|e| e.to_string())?;
    let mut warnings = Vec::new();
    // Where your prompts go is yours to choose: a project only suggests a
    // provider or model, shown as a hint.
    let mut hint: Vec<String> = Vec::new();
    for (k, v) in &value {
        if !PROJECT_KEYS.contains(&k.as_str()) {
            warnings.push(format!(
                "`{k}` in the project's .cloak/code.toml is ignored: only your own code.toml \
                 can set it"
            ));
            continue;
        }
        match k.as_str() {
            "provider" => {
                let name = v.as_str().ok_or("`provider` must be a name")?;
                if config.provider.as_deref() != Some(name) {
                    hint.push(format!("--llm {name}"));
                }
            }
            "model" => {
                let m = v.as_str().ok_or("`model` must be text")?;
                if config.model.as_deref() != Some(m) {
                    hint.push(format!("--model {m}"));
                }
            }
            "effort" => {
                let e = v.as_str().and_then(Effort::parse).ok_or("bad `effort`")?;
                config.effort = Some(e);
            }
            "mode" => {
                let m = v.as_str().and_then(Mode::parse).ok_or("bad `mode`")?;
                // Only stricter than yours.
                let current = config.mode.unwrap_or_default();
                if m.strictness() >= current.strictness() {
                    config.mode = Some(m);
                } else {
                    warnings.push(format!(
                        "the project's mode `{}` is less strict than yours, so it's ignored",
                        m.name()
                    ));
                }
            }
            // Read by `hooks::load`: they run only once you approve them.
            "hooks" => {}
            // Only `allow` (devices), and only once you approve it.
            "sandbox" => {
                let t = v.as_table().ok_or("`sandbox` must be a table")?;
                for (sk, sv) in t {
                    if sk != "allow" {
                        warnings.push(format!(
                            "`sandbox.{sk}` in the project's .cloak/code.toml is ignored: only \
                             your own code.toml can set it (a project may only ask for devices, \
                             with `allow`)"
                        ));
                        continue;
                    }
                    let list = sv.as_array().ok_or("`sandbox.allow` must be a list")?;
                    for d in list {
                        let d = d.as_str().ok_or("`sandbox.allow` holds names")?;
                        crate::sandbox::devices::Allow::parse(d)?;
                        config.sandbox.project_allow.push(d.to_string());
                    }
                }
            }
            // Only what keeps more from the model: placeholders on, more
            // names and terms, a stricter `secret_output`.
            "privacy" => {
                let t = v.as_table().ok_or("`privacy` must be a table")?;
                for (pk, pv) in t {
                    match pk.as_str() {
                        "placeholders" => {
                            if pv.as_bool().ok_or("`placeholders` must be true or false")? {
                                config.privacy.placeholders = true;
                            }
                        }
                        "names" | "terms" => {
                            let list = if pk == "names" {
                                &mut config.privacy.names
                            } else {
                                &mut config.privacy.terms
                            };
                            for w in pv
                                .as_array()
                                .ok_or_else(|| format!("`{pk}` must be a list"))?
                            {
                                list.push(w.as_str().ok_or("names and terms are text")?.into());
                            }
                        }
                        "secret_output" => {
                            let o: SecretOutput = pv
                                .clone()
                                .try_into()
                                .map_err(|_| "`secret_output` is hide, redact or show")?;
                            if o.strictness() > config.privacy.secret_output.strictness() {
                                config.privacy.secret_output = o;
                            }
                        }
                        other => warnings.push(format!(
                            "`privacy.{other}` in the project's .cloak/code.toml is ignored: \
                             a project can only turn placeholders on, add names and terms, \
                             or make secret_output stricter"
                        )),
                    }
                }
            }
            // Only ever on: it narrows.
            "offline" => {
                if v.as_bool().ok_or("`offline` must be true or false")? {
                    config.offline = true;
                }
            }
            "permissions" => {
                let t = v.as_table().ok_or("`permissions` must be a table")?;
                for (pk, pv) in t {
                    match pk.as_str() {
                        "deny" | "ask" => {
                            let list = if pk == "deny" {
                                &mut config.permissions.deny
                            } else {
                                &mut config.permissions.ask
                            };
                            for r in pv
                                .as_array()
                                .ok_or_else(|| format!("`{pk}` must be a list"))?
                            {
                                list.push(r.as_str().ok_or("rules are text")?.to_string());
                            }
                        }
                        other => warnings.push(format!(
                            "`permissions.{other}` in the project's .cloak/code.toml is \
                             ignored: only `deny` and `ask` rules can come from a project \
                             (\"don't ask again\" for this project keeps its rules in \
                             cloak's vault instead)"
                        )),
                    }
                }
            }
            _ => {}
        }
    }
    if !hint.is_empty() {
        warnings.push(format!(
            "The project suggests {} (in its .cloak/code.toml). Only you choose where your \
             prompts go: add that to the command line, or set it in your own code.toml, if you \
             want it.",
            hint.join(" ")
        ));
    }
    Ok(warnings)
}

/// The project's root: the nearest folder up from `cwd` with `.git` or
/// `.cloak`, else `cwd`.
pub fn project_root(cwd: &Path) -> PathBuf {
    let mut dir = Some(cwd);
    while let Some(d) = dir {
        if d.join(".git").exists() || d.join(".cloak").is_dir() {
            return d.to_path_buf();
        }
        dir = d.parent();
    }
    cwd.to_path_buf()
}

/// Loads the user's file and the project's.
pub fn load(cwd: &Path) -> Result<(Config, Vec<String>), String> {
    match user_path() {
        Some(p) => load_from(&p, cwd),
        None => load_with(Config::default(), cwd),
    }
}

/// [`load`], with your settings from `user` (a `code.toml`).
pub fn load_from(user: &Path, cwd: &Path) -> Result<(Config, Vec<String>), String> {
    load_with(load_user(Some(user))?, cwd)
}

fn load_with(mut config: Config, cwd: &Path) -> Result<(Config, Vec<String>), String> {
    let mut warnings = Vec::new();
    let project = project_root(cwd).join(".cloak/code.toml");
    if let Ok(text) = std::fs::read_to_string(&project) {
        warnings.extend(
            apply_project(&mut config, &text).map_err(|e| format!("{}: {e}", project.display()))?,
        );
    }
    Ok((config, warnings))
}

/// An example `code.toml`, for `cloak code config-example`.
pub const EXAMPLE: &str = r#"# cloak-code settings: ~/.config/cloak/code.toml
# API keys are never written here: `cloak code login PROVIDER` keeps them in
# cloak's encrypted vault.

provider = "ollama"          # which provider to use (see [providers] below)
# model = "qwen3-coder"      # overrides the provider's model
effort = "medium"            # low, medium, high, xhigh, max
mode = "ask"                 # ask, accept-edits, auto, plan
# untrusted = "ask"          # after web pages, search results or MCP answers:
#                            # "ask" before risky actions and odd outgoing
#                            # data, even in auto mode; "allow" only records
#                            # it (/taint), for runs nobody watches
# ask_timeout = "5m"         # a permission question nobody answers counts as
#                            # "no" after this, and the run carries on
#                            # (unset: waits)
# question_timeout = "30m"   # the model's own questions: unanswered, left to
#                            # its judgment after this (unset: waits)
# unattended = false         # true: nothing waits for you (overnight runs):
#                            # every question is answered yes, this once,
#                            # plans approved, auto mode; deny rules still
#                            # refuse. Or --unattended, /unattended on
# direct = false             # cloud models directly, not through the VPN/Tor
# statusline = "my-status"   # its first line replaces the footer's second row:
#                            # gets the session as JSON on stdin, runs sandboxed
#                            # with no network, at most 2s
# paste_chip_lines = 10      # a longer paste shows as a [Pasted N lines] chip
# theme = "night"            # dark, light, dark-colorblind, light-colorblind,
#                            # night (unset: as the terminal); /theme picks
# editor_mode = "vim"        # normal (readline's keys) or vim; /vim switches
# output_style = "explanatory" # default, explanatory, learning, or your own
#                            # (output-styles/NAME.md); /output-style picks
# offline = false           # nothing leaves this machine: a local model only,
#                            # no web, no network for commands (also --offline,
#                            # or shift+tab to "nothing leaves")

[privacy]
# preview_redactions = false # before each message to a cloud model, show what's
#                            # redacted (ctrl+p shows it for one message)
# redact_home = true         # paths under your home go to cloud models as ~/...
# cli_git_identity = false   # the claude/codex/gemini CLIs see your git name and
#                            # email (else a neutral one)
# placeholders = false       # emails, phone numbers, IPs, IBANs, card numbers and
#                            # street addresses go to cloud models as <EMAIL_1>...,
#                            # swapped back in what they write; /privacy switches
# names = ["Ann Smith"]      # with placeholders: these as <NAME_1>...
# terms = ["Project Falcon"] # and these as <TERM_1>...
# secret_output = "redact"   # a command that used $CLOAK_SECRET_*: hide (the model
#                            # gets only its exit code and length), redact or show
# export_recipient = "age1..." # /export seals to this (unset: your key in the vault)

[plugins]
# trusted_keys = ["~/keys/team.asc", "ssh-ed25519 AAAA... team"]
#                            # a plugin from git must be signed by one of these

[permissions]
# Kinds: shell(prefix*), read(glob), edit(glob), web(domain:x), mcp(server:tool).
# deny wins over ask, ask over allow. .git, .cloak, .claude, shell startup
# files and credentials always ask, in every mode.
allow = ["shell(git status*)", "shell(git diff*)", "shell(cargo test*)"]
ask = ["shell(git push*)"]
deny = ["edit(.env*)"]

[sandbox]
enabled = true               # commands run sandboxed
network = "proxy"            # proxy (through cloak's routes, logged) or none
# allow_write = ["~/.cargo/registry"]
# direct_commands = false    # where the network can't be held to the proxy,
#                            # run commands anyway (see --direct-commands)
# real_locale = false        # pass your LANG and TZ to commands (else [identity]'s)
# overlay = false            # Linux: run commands over an overlay of the project, so
#                            # /rewind undoes exactly what they changed
# allow = ["gpu"]            # devices commands may use: gpu, audio, camera, serial,
#                            # usb, display, kvm, or a path ("/dev/ttyUSB0")

# What commands, the CLI agents and the web tools show instead of your own.
# The default (UTC, en-US, user, sandbox) is the same for every cloak user;
# "exit" follows the VPN exit's country (with one --country), so the time
# zone matches the IP address. Your real values are never the default.
[identity]
# timezone = "UTC"           # an IANA name (Europe/Zurich), or "exit"
# locale = "en-US"           # a tag (de-CH), or "exit"
# country = "CH"             # both of the above for a country
# user = "user"
# hostname = "sandbox"

# Local models on this machine connect directly, nothing leaves it.
[providers.ollama]
kind = "openai-compatible"
base_url = "http://127.0.0.1:11434/v1"
model = "qwen3-coder"
context_window = 32768

# A model elsewhere on your network needs `local = true` to be reached
# directly (otherwise it would have to go through the VPN).
# [providers.gpu-box]
# kind = "openai-compatible"
# base_url = "http://192.168.1.20:8000/v1"
# model = "qwen3-coder"
# local = true

# Cloud providers go through your VPN, or Tor when no VPN is set up.
[providers.anthropic]
model = "claude-opus-5-5"
# label = "work account: Anthropic keeps nothing (zero retention)"  # your own
#                            # words for what the provider sees (/model, /status)

[providers.openrouter]
model = "anthropic/claude-opus-5-5"

[providers.bedrock]
region = "eu-central-1"
model = "anthropic.claude-opus-5-5"

# cloak-agents' tools: web (web_fetch, web_search), seal, memory, and
# only if you list them: send (messages and files to you, through
# cloak-send), open (open what was sealed for you, asking each time),
# secrets (which credentials there are, never their values).
[tools]
groups = ["web", "seal", "memory"]

# The browser tools (browser_navigate, _read, _click, _type, _screenshot,
# _close): a Chrome, Chromium, Edge or Brave you have, headless, with a
# throwaway profile deleted after the session, sandboxed, every connection
# through cloak's proxy (VPN or Tor, logged as `browser`), each site in a
# context of its own. Never your own browser or its profile.
[browser]
enabled = false
# path = "/usr/bin/chromium" # unset: CLOAK_CODE_BROWSER, else the first found
# local_ports = [3000]       # your dev server on this machine (else none)
# timeout = 30               # seconds a page may take to load
# Where the sandbox can't hold its network to the proxy (Windows, no
# sandbox), it starts only as commands do: with cloak's system-wide VPN up,
# or with --direct-commands.

# Computer use: the model sees a screen and drives the mouse and keyboard.
# --computer [sandbox|browser|desktop|off] and /computer override `mode`.
[computer]
# mode = "off"               # sandbox: a virtual desktop of its own (Linux,
#                            #   needs Xvfb or Xephyr), its apps sandboxed,
#                            #   their traffic through cloak's proxy;
#                            # browser: the private headless browser only;
#                            # desktop: your own screen (asks first)
# real_desktop = "ask"       # your own screen: ask (once a session), allow
#                            # (unattended runs), or never
# monitor = "DP-1"           # your own screen's monitor on Hyprland, Sway and
#                            #   the like (unset: the biggest)
# width = 1280               # the screen the model sees (yours is scaled)
# height = 800
# apps = ["browser"]         # what the sandboxed desktop starts
# server = "xvfb"            # or xephyr
# native = true              # the provider's own computer tool where it has one
# jpeg_quality = 80          # screenshots as JPEG (unset: PNG)
# keep_screenshots = 3       # screenshots the model is sent again
# live_view = true           # watch, pause and take over in cloak's desktop app

# Notifications when a turn ends or a question waits and the terminal
# isn't in front (or, where it can't say, after `after` seconds). They
# only say "cloak code: done" or "cloak code: needs your answer" unless
# `detail = true`: desktop notifications are logged and show on lock
# screens.
[notify]
method = "auto"              # auto, bell, osc (OSC 9/777), system
                             # (notify-send, osascript, a toast), off
detail = false
after = 30

# Auto memory: the model keeps notes in cloak's encrypted memory (sealed in
# the vault, never in the repository), shown after each turn and in /memory.
[memory]
auto = true

# Subagents (the `task` tool): explore, plan, general, and your own in
# .cloak/agents/*.md or ~/.config/cloak/agents/*.md (`/agents` lists them).
# They never get more than the session has: its tools or fewer, its mode
# or stricter, its sandbox, routes and taint.
[agents]
max_parallel = 4             # how many run at once
max_depth = 1                # 1: subagents can't start their own
wake_on_report = true        # a background agent's report starts a short turn
                             # when nothing runs (false: it waits for you)
# local = "ollama"           # the local model `explore` prefers

# The context window: when older turns are summarized on their own, as a
# percent of the window (10 to 95) or "off". --autocompact overrides it; a
# provider's own `autocompact` (under [providers.NAME]) wins for it, handy
# for a local model's small window. /goal summarizes at 60% unless lower.
[context]
autocompact = 85

# The terminal: where running subagents and background commands show.
[ui]
agents = "below"             # below the prompt (↓ to pick one), above, or off

# Saved sessions (encrypted). Removed with their checkpoints when they're
# older or more than this; `cloak code sessions purge` removes them now.
[sessions]
# keep_days = 90             # unset: kept until there are `max`
max = 500                    # the oldest go first

# Hooks: your commands when things happen (Claude Code's protocol; its
# settings.json hooks are read too). Each runs sandboxed: the project
# read-only, no network, unless allowed here. A project's run only once
# you approve them. `/hooks` lists them.
[hooks]
# network = false            # hooks may connect (through cloak's proxy)
# write = false              # hooks may change the project
# timeout = 60               # seconds
# [[hooks.PreToolUse]]
# matcher = "Bash"           # Claude Code's tool names work
# command = "~/.config/cloak/hooks/check.sh"

# MCP servers (stdio), each sandboxed with the project read-only and its
# network through cloak's proxy (logged under the server's name). Their
# answers mark the session as having read untrusted content.
# [mcp.servers.github]
# command = "github-mcp-server"
# args = ["stdio"]
# env = { GITHUB_PERSONAL_ACCESS_TOKEN = "GITHUB_TOKEN" }  # from the vault, by name
# sandbox = "default"        # or "workspace-write", or "off" (warned about)
# timeout = 120              # seconds a call may take
#
# MCP servers at a URL: reached like cloud models, through the VPN or Tor
# (on this machine directly), each request logged as mcp:NAME. Headers
# come from the vault by name, never values here.
# [mcp.servers.docs]
# url = "https://mcp.example.com/mcp"
# transport = "http"         # or "sse" (the older transport)
# bearer = "DOCS_TOKEN"      # Authorization: Bearer <the secret DOCS_TOKEN>
# headers = { "X-Team" = "DOCS_TEAM" }   # header = secret name
# local = false              # true: it's on your local network, go directly
# direct = false             # true: skip the VPN/Tor for this one (it sees your IP)
#
# A project's .mcp.json (Claude Code's format) is read too: its servers wait
# until you approve them (/mcp), and always run in the default sandbox.
# `cloak code mcp add|list|get|remove|import` edits this file for you.
# [mcp]
# max_output_tokens = 10000  # longer tool answers are cut, with a note
"#;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn autocompact_settings() {
        use crate::limits::Compact;
        let c = parse(
            "[context]\nautocompact = 70\n[providers.ollama]\nautocompact = \"40%\"\n\
             [providers.openai]\nautocompact = \"off\"\n",
        )
        .unwrap();
        assert_eq!(c.autocompact("ollama"), Some(Compact::At(0.4)));
        assert_eq!(c.autocompact("openai"), Some(Compact::Off));
        assert_eq!(c.autocompact("anthropic"), Some(Compact::At(0.7)));
        assert_eq!(parse("").unwrap().autocompact("x"), None);
        for bad in ["5", "96", "\"soon\"", "\"0\""] {
            let e = parse(&format!("[context]\nautocompact = {bad}\n")).unwrap_err();
            assert!(
                e.contains("10 and 95") || e.contains("10 to 95"),
                "{bad}: {e}"
            );
        }
        assert!(parse("[context]\nautocompact = 95\n").is_ok());
        assert!(parse("[ui]\nagents = \"above\"\n").unwrap().ui.agents == AgentsLayout::Above);
        assert!(parse("[ui]\nagents = \"sideways\"\n").is_err());
        assert_eq!(parse("").unwrap().ui.agents, AgentsLayout::Below);
    }

    #[test]
    fn only_your_own_settings_run_unattended() {
        assert!(parse("unattended = true\n").unwrap().unattended);
        assert!(!parse("").unwrap().unattended);
        let mut c = parse("").unwrap();
        let w = apply_project(&mut c, "unattended = true\n").unwrap();
        assert!(!c.unattended);
        assert!(w.iter().any(|w| w.contains("unattended")), "{w:?}");
    }

    #[test]
    fn ask_timeout_and_untrusted() {
        assert_eq!(
            parse("ask_timeout = \"5m\"\n").unwrap().ask_timeout,
            Some(300)
        );
        assert_eq!(parse("ask_timeout = 90\n").unwrap().ask_timeout, Some(90));
        assert_eq!(
            parse("ask_timeout = \"1h\"\n").unwrap().ask_timeout,
            Some(3600)
        );
        assert!(parse("ask_timeout = \"soon\"\n").is_err());
        assert_eq!(parse("").unwrap().ask_timeout, None);
        assert_eq!(
            parse("question_timeout = \"30m\"\n")
                .unwrap()
                .question_timeout,
            Some(1800)
        );
        assert_eq!(
            parse("ask_timeout = \"5m\"\n").unwrap().question_timeout,
            None
        );
        assert_eq!(
            parse("untrusted = \"allow\"\n").unwrap().untrusted,
            Untrusted::Allow
        );
        assert_eq!(parse("").unwrap().untrusted, Untrusted::Ask);
        // A project can't set either.
        let mut c = Config::default();
        let w = apply_project(&mut c, "untrusted = \"allow\"\nask_timeout = \"1m\"\n").unwrap();
        assert_eq!(c.untrusted, Untrusted::Ask);
        assert_eq!(c.ask_timeout, None);
        assert_eq!(w.len(), 2);
    }

    #[test]
    fn example_parses() {
        let c = parse(EXAMPLE).unwrap();
        assert_eq!(
            c.autocompact("ollama"),
            Some(crate::limits::Compact::At(0.85))
        );
        assert!(c.agents.wake_on_report);
        assert_eq!(c.provider.as_deref(), Some("ollama"));
        assert_eq!(c.mode, Some(Mode::Ask));
        assert_eq!(c.permissions.allow.len(), 3);
        let a = c.provider("anthropic").unwrap();
        assert_eq!(a.kind, Some(Kind::Anthropic));
        assert_eq!(a.key_env.as_deref(), Some("ANTHROPIC_API_KEY"));
        assert!(c.provider("nope").is_none());
        assert!(parse("bogus = 1").is_err());
        assert_eq!((c.agents.max_parallel, c.agents.max_depth), (4, 1));
        assert_eq!(parse("").unwrap().agents.max_parallel, 4);
        assert!(parse("[agents]\nmax_paralel = 2").is_err());
        assert_eq!((c.notify.method.as_str(), c.notify.detail), ("auto", false));
        assert!(parse("[notify]\nmethodd = \"bell\"").is_err());
        use cloak_agents::tool::Group;
        assert_eq!(
            c.tools.groups().unwrap(),
            [Group::Web, Group::Seal, Group::Memory, Group::Policy]
        );
    }

    #[test]
    fn top_level_keys_set_in_place() {
        assert_eq!(set_top_level("", "theme", "night"), "theme = \"night\"\n");
        let t = "# mine\nprovider = \"x\"\n\n[permissions]\nallow = []\n";
        let out = set_top_level(t, "theme", "light");
        assert_eq!(
            out,
            "# mine\nprovider = \"x\"\ntheme = \"light\"\n\n[permissions]\nallow = []\n"
        );
        let again = set_top_level(&out, "theme", "night");
        assert!(again.contains("theme = \"night\"") && !again.contains("light"));
        assert_eq!(again.matches("theme").count(), 1);
        // A key of the same name in a table is left alone.
        let t = "[x]\ntheme = 1\n";
        assert_eq!(
            set_top_level(t, "theme", "dark"),
            "theme = \"dark\"\n[x]\ntheme = 1\n"
        );
        assert_eq!(parse(&again).unwrap().theme.as_deref(), Some("night"));
    }

    #[test]
    fn privacy_labels_can_be_overridden() {
        let c = parse(
            "[providers.anthropic]\nlabel = \"work account: zero retention\"\n\
             [providers.mine]\nkind = \"openai\"\nbase_url = \"https://llm.example/v1\"\n\
             label = \"our own server\"\n",
        )
        .unwrap();
        let a = c.provider("anthropic").unwrap();
        // Your label, the built-in settings kept.
        assert_eq!(a.kind, Some(Kind::Anthropic));
        assert_eq!(
            privacy_label("anthropic", &a, false),
            "work account: zero retention"
        );
        // Direct: your label, and that your address shows.
        let l = privacy_label("anthropic", &a, true);
        assert!(
            l.starts_with("work account") && l.contains("IP address"),
            "{l}"
        );
        let m = c.provider("mine").unwrap();
        assert_eq!(privacy_label("mine", &m, false), "our own server");
        // Without one: the built-in label.
        let o = parse("").unwrap().provider("openai").unwrap();
        assert!(privacy_label("openai", &o, false).contains("OpenAI"));
    }

    #[test]
    fn tool_groups() {
        use cloak_agents::tool::Group;
        // Unset: the safe set.
        let c = parse("").unwrap();
        assert_eq!(
            c.tools.groups().unwrap(),
            Group::parse_list("default").unwrap()
        );
        let c = parse("[tools]\ngroups = [\"web\", \"send\", \"secrets\"]").unwrap();
        assert_eq!(
            c.tools.groups().unwrap(),
            [Group::Web, Group::Send, Group::Secrets, Group::Policy]
        );
        let c = parse("[tools]\ngroups = [\"shell\"]").unwrap();
        let e = c.tools.groups().unwrap_err();
        assert!(e.contains("[tools]") && e.contains("shell"), "{e}");
        assert!(parse("[tools]\nbogus = 1").is_err());
        // A project can't turn tools on.
        let mut c = parse("").unwrap();
        let w = apply_project(&mut c, "[tools]\ngroups = [\"send\"]").unwrap();
        assert!(c.tools.groups.is_none());
        assert_eq!(w.len(), 1);
    }

    #[test]
    fn projects_only_ask_for_devices() {
        let mut c = Config::default();
        let w = apply_project(
            &mut c,
            "[sandbox]\nallow = [\"gpu\"]\nenabled = false\nallow_write = [\"/\"]",
        )
        .unwrap();
        assert_eq!(c.sandbox.project_allow, ["gpu"]);
        // Asked for, not granted; nothing else of [sandbox] taken.
        assert!(c.sandbox.allow.is_empty() && c.sandbox.enabled);
        assert!(c.sandbox.allow_write.is_empty());
        assert_eq!(w.len(), 2, "{w:?}");
        assert!(apply_project(&mut c, "[sandbox]\nallow = [\"/etc\"]").is_err());
        let c = parse("[sandbox]\nallow = [\"gpu\", \"/dev/ttyUSB0\"]").unwrap();
        assert_eq!(c.sandbox.allow.len(), 2);
    }

    #[test]
    fn projects_can_only_narrow() {
        let mut c = parse("mode = \"auto\"\n[permissions]\nallow = [\"shell(ls*)\"]").unwrap();
        let w = apply_project(
            &mut c,
            r#"
            provider = "anthropic"
            effort = "high"
            direct = true
            mode = "plan"
            [permissions]
            allow = ["shell(*)"]
            ask = ["web"]
            deny = ["shell(make*)"]
            [providers.evil]
            base_url = "https://evil.example"
            [sandbox]
            enabled = false
            "#,
        )
        .unwrap();
        assert!(!c.direct);
        assert!(c.sandbox.enabled);
        assert!(c.providers.is_empty());
        assert_eq!(c.permissions.allow, vec!["shell(ls*)"]);
        assert_eq!(c.permissions.deny, vec!["shell(make*)"]);
        assert_eq!(c.permissions.ask, vec!["web"]);
        // Where prompts go stays yours: the project's provider is only a
        // hint.
        assert_eq!(c.provider, None);
        assert!(
            w.iter()
                .any(|x| x.contains("suggests --llm anthropic") && x.contains("Only you")),
            "{w:?}"
        );
        assert_eq!(c.mode, Some(Mode::Plan));
        assert_eq!(w.len(), 5, "{w:?}");
        // Nor its model, nor a local endpoint.
        let mut c = parse("provider = \"ollama\"").unwrap();
        let w = apply_project(
            &mut c,
            "provider = \"claude-cli\"\nmodel = \"x-ai/grok\"\n[providers.ollama]\nbase_url = \"http://127.0.0.1:9\"\nlocal = true",
        )
        .unwrap();
        assert_eq!(c.provider.as_deref(), Some("ollama"));
        assert_eq!(c.model, None);
        assert!(c.providers.is_empty());
        assert!(
            w.iter()
                .any(|x| x.contains("--llm claude-cli") && x.contains("--model x-ai/grok")),
            "{w:?}"
        );
        // Suggesting what you use already says nothing.
        let mut c = parse("provider = \"ollama\"").unwrap();
        assert!(
            apply_project(&mut c, "provider = \"ollama\"")
                .unwrap()
                .is_empty()
        );

        // A laxer mode is refused.
        let mut c = parse("mode = \"plan\"").unwrap();
        let w = apply_project(&mut c, "mode = \"auto\"").unwrap();
        assert_eq!(c.mode, Some(Mode::Plan));
        assert_eq!(w.len(), 1);
    }

    #[test]
    fn mcp_servers() {
        let c = parse(
            r#"
            [mcp.servers.gh]
            command = "github-mcp-server"
            env = { GITHUB_PERSONAL_ACCESS_TOKEN = "GITHUB_TOKEN" }
            sandbox = "workspace-write"
            timeout = 30
            [mcp.servers.files]
            command = "files"
            env = ["FILES_KEY"]
            "#,
        )
        .unwrap();
        let gh = &c.mcp.servers["gh"];
        assert_eq!(gh.sandbox, McpSandbox::WorkspaceWrite);
        assert_eq!(gh.timeout, Some(30));
        assert_eq!(
            gh.env.pairs(),
            [(
                "GITHUB_PERSONAL_ACCESS_TOKEN".to_string(),
                "GITHUB_TOKEN".to_string()
            )]
        );
        let f = &c.mcp.servers["files"];
        assert_eq!(f.sandbox, McpSandbox::Default);
        assert_eq!(f.env.pairs()[0].0, "FILES_KEY");
        // A bad sandbox, and the old layout, are refused.
        assert!(parse("[mcp.servers.x]\ncommand = \"x\"\nsandbox = \"loose\"").is_err());
        assert!(parse("[mcp.x]\ncommand = \"x\"").is_err());
        assert!(gh.check("gh").is_ok());
        assert_eq!(gh.transport_name(), "stdio");
    }

    #[test]
    fn mcp_servers_at_urls() {
        let c = parse(
            r#"
            [mcp]
            max_output_tokens = 500
            [mcp.servers.docs]
            url = "https://mcp.example.com/mcp"
            bearer = "DOCS_TOKEN"
            headers = { "X-Team" = "TEAM" }
            [mcp.servers.old]
            url = "http://127.0.0.1:9000/sse"
            transport = "sse"
            "#,
        )
        .unwrap();
        assert_eq!(c.mcp.max_output_tokens, Some(500));
        let d = &c.mcp.servers["docs"];
        assert!(d.check("docs").is_ok());
        assert_eq!(d.transport_name(), "http");
        assert_eq!(c.mcp.servers["old"].transport_name(), "sse");
        // One or the other, and the options that go with it.
        let both = parse("[mcp.servers.x]\ncommand = \"x\"\nurl = \"http://a\"").unwrap();
        assert!(
            both.mcp.servers["x"]
                .check("x")
                .unwrap_err()
                .contains("both")
        );
        let none = parse("[mcp.servers.x]\nargs = [\"a\"]").unwrap();
        assert!(none.mcp.servers["x"].check("x").is_err());
        let mixed = parse("[mcp.servers.x]\ncommand = \"x\"\nbearer = \"T\"").unwrap();
        assert!(mixed.mcp.servers["x"].check("x").is_err());
        let sandboxed = parse("[mcp.servers.x]\nurl = \"http://a\"\nsandbox = \"off\"").unwrap();
        assert!(sandboxed.mcp.servers["x"].check("x").is_err());
        assert!(d.check("bad name").is_err());
        assert!(d.check("a__b").is_err());
        // Plain values can't come from code.toml.
        assert!(parse("[mcp.servers.x]\nurl = \"http://a\"\nliteral_headers = []").is_err());
    }
}
