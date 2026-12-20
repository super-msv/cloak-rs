//! The `claude-cli` provider: drives your installed `claude` command line
//! as the agent, with your own subscription.
//!
//! It runs `claude -p` with stream-json in and out, its own tools turned
//! off (`--tools ""`) and cloak-code's tools given to it instead over MCP
//! (`--mcp-config`, `--strict-mcp-config`): a hidden `cloak-code mcp-serve`
//! that relays to this process, so every call goes through the same
//! permissions, sandbox, taint tracking, secrets and scrubbing.
//!
//! The `claude` process runs sandboxed where there is one, with its
//! network only through a proxy of its own (the VPN, or Tor; directly only
//! when you ask), its connections decided by cloak-agents' egress policy
//! and logged as `claude-cli`. Your subscription account still identifies
//! you to Anthropic: the route hides only your IP address and location.
//!
//! Its settings: `--setting-sources user`, so a project's own
//! `.claude/settings.json` and `settings.local.json` (hooks, `env`,
//! `apiKeyHelper`...) are never read, and `--settings` with cloak's own
//! (`disableAllHooks`, and the environment it needs: the proxy, no
//! telemetry), which no other settings file can override. Under
//! `--safe-mode` it runs in an empty folder, so the project's `CLAUDE.md`
//! isn't read either.
//!
//! Its files: `HOME` is a private folder for the session ([`ClaudeHome`]).
//! Its `.claude` is a folder of its own, not yours: it holds a copy of
//! your sign-in (`.credentials.json`, put back after a token refresh), a
//! `settings.json` with only your `model`, your own `CLAUDE.md`
//! (read-only) and a link to your `projects` folder (its transcripts, so a
//! conversation resumes; not with `--ephemeral`). `~/.claude.json` is
//! copied in with only its sign-in parts and never copied back. Nothing
//! else of your home is shown to it under the full sandbox, and the
//! project is read-only to it (its own tools are off; edits go through
//! cloak-code's).
//!
//! cloak-code never logs or passes on the CLI's sign-in: it stays in the
//! CLI's own files (the keychain on macOS), copied for the CLI only.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde_json::{Value, json};
use tokio::sync::Mutex;
use tokio::sync::mpsc::UnboundedSender;
use tokio_util::sync::CancellationToken;

use super::{Cli, Home, Link, Running, Spec, mentions, redact};
use crate::agent::{External, UiEvent};
use crate::model::{Effort, Usage};
use crate::sandbox::Sandbox;

/// The hosts the CLI needs: the API (and its sign-in checks), and the
/// sign-in token refresh (`console.anthropic.com`, `platform.claude.com`
/// on newer versions; `claude.ai` for subscription details). Added to the
/// `code` profile's allow list for the CLI's connections when that list is
/// set; the deny list still wins. Every connection is in the audit log.
pub const HOSTS: &[&str] = &[
    "api.anthropic.com",
    "console.anthropic.com",
    "platform.claude.com",
    "claude.ai",
];

/// The name its connections are logged under.
pub const TOOL: &str = "claude-cli";

/// The provider, for what the CLI providers share.
pub const SPEC: Spec = Spec {
    tool: TOOL,
    program: "claude",
    product: "Claude",
    vendor: "Anthropic",
    account: "subscription",
    env_var: "CLOAK_CODE_CLAUDE",
    hosts: HOSTS,
    disclosure: DISCLOSURE,
    short: SHORT,
    sign_in: "`cloak run -- claude` and type /login",
};

/// Environment for the CLI, besides the sandbox's (the proxy, `PATH`...):
/// its home, Node's proxy support, and no traffic it doesn't need (no
/// telemetry, error reports, feedback surveys or self-updates).
pub fn env(home: Option<&Path>) -> Vec<(String, String)> {
    let mut v: Vec<(String, String)> = [
        // Node 22.21+/24.5+: fetch and http(s) honour HTTPS_PROXY (the CLI
        // also sets up the proxy itself from it).
        ("NODE_USE_ENV_PROXY", "1"),
        ("CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC", "1"),
        ("DISABLE_AUTOUPDATER", "1"),
        ("DISABLE_TELEMETRY", "1"),
        ("DISABLE_ERROR_REPORTING", "1"),
        ("CLAUDE_CODE_DISABLE_FEEDBACK_SURVEY", "1"),
    ]
    .iter()
    .map(|(k, v)| (k.to_string(), v.to_string()))
    .collect();
    if let Some(h) = home {
        v.push(("HOME".into(), h.to_string_lossy().into_owned()));
    }
    v
}

/// What of your home the CLI sees through its own, read-only.
const LINKED: &[&str] = &[
    ".gitconfig",
    ".config/git",
    // macOS: the login keychain, where the CLI keeps its sign-in.
    "Library/Keychains",
    // Your own instructions for it.
    ".claude/CLAUDE.md",
];

const STATE: &str = ".claude.json";

/// The sign-in file in `~/.claude` (Linux, Windows).
const CREDENTIALS: &str = ".claude/.credentials.json";

/// The parts of `~/.claude.json` the CLI gets: who's signed in. Not its
/// MCP servers, per-project settings or anything else.
const SIGN_IN_KEYS: &[&str] = &[
    "oauthAccount",
    "userID",
    "primaryApiKey",
    "customApiKeyResponses",
    "hasCompletedOnboarding",
    "lastOnboardingVersion",
];

/// `~/.claude.json`'s sign-in parts (the account and onboarding keys), if it
/// has any.
pub fn sign_in_state(text: &[u8]) -> Option<Value> {
    let v: Value = serde_json::from_slice(text).ok()?;
    let mut out = serde_json::Map::new();
    for k in SIGN_IN_KEYS {
        if let Some(x) = v.get(*k) {
            out.insert((*k).to_string(), x.clone());
        }
    }
    (!out.is_empty()).then_some(Value::Object(out))
}

/// What the CLI's own `~/.claude/settings.json` holds: your `model`,
/// nothing else of yours (no hooks, `env`, helpers or permissions).
pub fn user_settings(text: Option<&[u8]>) -> Value {
    let model = text
        .and_then(|t| serde_json::from_slice::<Value>(t).ok())
        .and_then(|v| v["model"].as_str().map(str::to_string));
    match model {
        Some(m) => json!({ "model": m }),
        None => json!({}),
    }
}

/// The settings given with `--settings`, which no settings file can
/// override: no hooks at all, and cloak's environment (`env`: the proxy,
/// no telemetry), so a settings file can't point the CLI elsewhere.
pub fn cloak_settings(env: &[(String, String)]) -> Value {
    let env: serde_json::Map<String, Value> = env
        .iter()
        .filter(|(k, _)| k != "HOME")
        .map(|(k, v)| (k.clone(), Value::String(v.clone())))
        .collect();
    json!({
        "disableAllHooks": true,
        "enableAllProjectMcpServers": false,
        "env": env,
    })
}

/// The CLI's home for a session ([`Home`]): a private folder with its own
/// `.claude`, a copy of your sign-in, and read-only links to the few parts
/// of your home it needs.
pub struct ClaudeHome(Home);

impl ClaudeHome {
    /// Makes it in `dir`, for the real home `real`. `transcripts`: its
    /// transcripts go to your `~/.claude/projects` (so conversations
    /// resume later); otherwise they stay in `dir`, removed with it.
    pub fn new(real: &Path, dir: &Path, transcripts: bool) -> Result<ClaudeHome, String> {
        let mut links: Vec<Link> = LINKED
            .iter()
            .map(|name| Link {
                real: real.join(name),
                at: name.into(),
                writable: false,
            })
            .collect();
        if transcripts {
            let projects = real.join(".claude/projects");
            if real.join(".claude").is_dir() && !projects.exists() {
                crate::external::private_dir(&projects)?;
            }
            links.push(Link {
                real: projects,
                at: ".claude/projects".into(),
                writable: true,
            });
        }
        crate::external::private_dir(dir)?;
        crate::external::private_dir(&dir.join(".claude"))?;
        let home = Home::new(
            dir,
            links,
            vec![(real.join(CREDENTIALS), CREDENTIALS.into())],
        )?;
        if let Some(state) = std::fs::read(real.join(STATE))
            .ok()
            .and_then(|t| sign_in_state(&t))
        {
            super::write_private(&dir.join(STATE), state.to_string().as_bytes())?;
        }
        let mine = std::fs::read(real.join(".claude/settings.json")).ok();
        super::write_private(
            &dir.join(".claude/settings.json"),
            user_settings(mine.as_deref()).to_string().as_bytes(),
        )?;
        Ok(ClaudeHome(home))
    }
}

impl std::ops::Deref for ClaudeHome {
    type Target = Home;
    fn deref(&self) -> &Home {
        &self.0
    }
}

/// When a subscription limit resets, from the CLI's
/// `Claude AI usage limit reached|EPOCH` message.
fn reset_in(text: &str) -> Option<String> {
    let (_, t) = text.rsplit_once('|')?;
    let at: u64 = t.trim().parse().ok()?;
    let now = SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs();
    let left = at.checked_sub(now)?;
    Some(format!(
        " (it resets in {}h {:02}m)",
        left / 3600,
        left % 3600 / 60
    ))
}

/// Turns what the CLI said when it failed into what to do about it.
pub fn explain(said: &str) -> String {
    let said = redact(said.trim());
    let any = |ws: &[&str]| mentions(&said, ws);
    if any(&[
        "not logged in",
        "/login",
        "invalid api key",
        "oauth token",
        "authentication_error",
        "authentication_failed",
        "please log in",
        "401",
    ]) {
        return format!(
            "the claude CLI isn't signed in ({said}). Sign in yourself: run `cloak run -- claude` \
             (or plain `claude`, which connects directly) and type /login, then start cloak-code \
             again."
        );
    }
    if any(&[
        "usage limit",
        "rate limit",
        "rate_limit",
        "429",
        "hit your limit",
        "limit reached",
    ]) {
        return format!(
            "your Claude subscription's usage limit is reached{} ({said}): wait until it resets, \
             or pick another provider with --llm.",
            reset_in(&said).unwrap_or_default()
        );
    }
    if any(&["overloaded", "529"]) {
        return format!("Anthropic's servers are overloaded ({said}): try again in a moment.");
    }
    if any(&[
        "econnrefused",
        "enotfound",
        "eai_again",
        "econnreset",
        "fetch failed",
        "connection error",
        "unable to connect",
        "proxy",
        "407",
        "403",
    ]) {
        return format!(
            "the claude CLI couldn't reach Anthropic through cloak's route ({said}). `cloak agent \
             log --agent code` shows its connections (as {TOOL}) and any it was refused; `cloak \
             doctor` checks the route."
        );
    }
    said
}

/// What the user is told the first time they pick this provider, and in
/// `/model`.
pub const DISCLOSURE: &str = "claude-cli drives your own installed `claude` command line with \
    your own subscription. Your subscription account identifies you to Anthropic whatever the \
    route: cloak's VPN or Tor hides only your IP address and location. Check Anthropic's \
    current terms for how you may use your subscription.";

/// The disclosure in one line, after the first time.
pub const SHORT: &str = "Claude runs as your own claude CLI and subscription: your account \
    identifies you to Anthropic; the route hides only your IP address.";

/// The server name cloak-code's tools appear under (`mcp__cloak__read`).
pub const SERVER: &str = "cloak";

/// Finds the `claude` program: `CLOAK_CODE_CLAUDE`, then the configured
/// path, then `PATH`.
pub fn find(configured: Option<&Path>) -> Result<PathBuf, String> {
    super::find(&SPEC, configured)
}

/// How to start it.
#[derive(Clone, Debug)]
pub struct Options {
    /// The program.
    pub exe: PathBuf,
    /// `--model`, if set.
    pub model: Option<String>,
    /// `--effort`, if set.
    pub effort: Option<Effort>,
    /// The MCP config file that points to `cloak-code mcp-serve`.
    pub mcp_config: PathBuf,
    /// Text for `--append-system-prompt` (project instructions are its
    /// own business: this only says how cloak-code's tools work).
    pub append_system: String,
    /// The project.
    pub cwd: PathBuf,
    /// Environment for it (the proxy).
    pub env: Vec<(String, String)>,
}

/// Where cloak's `--settings` file goes: beside the MCP config, in the
/// CLI's private folder (a file rather than the argument itself, so the
/// proxy's credential isn't on a command line others can read).
pub fn settings_path(o: &Options) -> PathBuf {
    o.mcp_config.with_file_name("cloak-settings.json")
}

/// The arguments for a start (`resume`: continue the session id).
pub fn args(o: &Options, session_id: &str, resume: bool) -> Vec<String> {
    let mut a: Vec<String> = [
        "-p",
        "--input-format",
        "stream-json",
        "--output-format",
        "stream-json",
        "--verbose",
        "--include-partial-messages",
        "--tools",
        "",
        "--strict-mcp-config",
        "--permission-mode",
        "dontAsk",
        // Your settings only (its private home's), never the project's.
        "--setting-sources",
        "user",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    a.push("--settings".into());
    a.push(settings_path(o).to_string_lossy().into_owned());
    a.push("--mcp-config".into());
    a.push(o.mcp_config.to_string_lossy().into_owned());
    // cloak-code asks for permission itself; the CLI may call its tools.
    a.push("--allowed-tools".into());
    a.push(format!("mcp__{SERVER}"));
    if resume {
        a.push("--resume".into());
    } else {
        a.push("--session-id".into());
    }
    a.push(session_id.into());
    if let Some(m) = &o.model {
        // Joined, so a model name can't be read as a flag of its own.
        a.push(format!("--model={m}"));
    }
    if let Some(e) = o.effort {
        a.push("--effort".into());
        a.push(e.as_str().into());
    }
    if !o.append_system.is_empty() {
        a.push("--append-system-prompt".into());
        a.push(o.append_system.clone());
    }
    a
}

/// The MCP config: one stdio server, `cloak-code mcp-serve --socket S`.
pub fn mcp_config(exe: &Path, socket: &str) -> Value {
    json!({"mcpServers": {SERVER: {
        "type": "stdio",
        "command": exe.to_string_lossy(),
        "args": ["mcp-serve", "--socket", socket],
        "env": {},
    }}})
}

/// A user message, as stream-json.
pub fn user_line(text: &str) -> String {
    let mut s = json!({
        "type": "user",
        "message": {"role": "user", "content": [{"type": "text", "text": text}]},
    })
    .to_string();
    s.push('\n');
    s
}

/// The interrupt request, as stream-json.
pub fn interrupt_line() -> String {
    let mut s = json!({
        "type": "control_request",
        "request_id": format!("cloak-{}", rand::random::<u32>()),
        "request": {"subtype": "interrupt"},
    })
    .to_string();
    s.push('\n');
    s
}

/// What one line of output means.
#[derive(Debug, PartialEq)]
pub enum Line {
    /// Show these.
    Show(Vec<UiEvent>),
    /// The turn's end: usage, cost, an error.
    Result {
        /// Tokens.
        usage: Usage,
        /// Dollars, if it says.
        cost: Option<f64>,
        /// What went wrong, if it did.
        error: Option<String>,
    },
    /// Its session id (from `system`/`init`).
    Session(String),
    /// Nothing to do.
    Skip,
}

impl PartialEq for UiEvent {
    fn eq(&self, other: &Self) -> bool {
        format!("{self:?}") == format!("{other:?}")
    }
}

/// Reads one line. `streamed`: text already came as partial messages
/// this turn (so a whole `assistant` message isn't shown again).
pub fn parse_line(line: &str, streamed: &mut bool) -> Line {
    let Ok(v) = serde_json::from_str::<Value>(line) else {
        return Line::Skip;
    };
    match v["type"].as_str().unwrap_or("") {
        "system" if v["subtype"] == "init" => match v["session_id"].as_str() {
            Some(id) => Line::Session(id.into()),
            None => Line::Skip,
        },
        "stream_event" => {
            let e = &v["event"];
            if e["type"] == "message_start" {
                // A new message: text arrives as deltas again.
                *streamed = false;
            }
            if e["type"] != "content_block_delta" {
                return Line::Skip;
            }
            let d = &e["delta"];
            match d["type"].as_str() {
                Some("text_delta") => {
                    *streamed = true;
                    Line::Show(vec![UiEvent::Text {
                        text: d["text"].as_str().unwrap_or("").into(),
                    }])
                }
                Some("thinking_delta") => Line::Show(vec![UiEvent::Thinking {
                    text: d["thinking"].as_str().unwrap_or("").into(),
                }]),
                _ => Line::Skip,
            }
        }
        "assistant" if !*streamed => {
            // No partial messages: the whole message's text.
            let mut out = Vec::new();
            for b in v["message"]["content"].as_array().into_iter().flatten() {
                if b["type"] == "text"
                    && let Some(t) = b["text"].as_str()
                {
                    out.push(UiEvent::Text { text: t.into() });
                }
            }
            if out.is_empty() {
                Line::Skip
            } else {
                Line::Show(out)
            }
        }
        "assistant" => {
            *streamed = false;
            Line::Skip
        }
        "result" => {
            let u = &v["usage"];
            let n = |k: &str| u[k].as_u64().unwrap_or(0);
            let error = if v["is_error"].as_bool() == Some(true)
                || v["subtype"]
                    .as_str()
                    .is_some_and(|s| s.starts_with("error"))
            {
                Some(
                    v["result"]
                        .as_str()
                        .map(str::to_string)
                        .or_else(|| v["subtype"].as_str().map(|s| s.replace('_', " ")))
                        .unwrap_or_else(|| "the claude CLI reported an error".into()),
                )
            } else {
                None
            };
            Line::Result {
                usage: Usage {
                    input: n("input_tokens"),
                    output: n("output_tokens"),
                    cache_read: n("cache_read_input_tokens"),
                    cache_write: n("cache_creation_input_tokens"),
                },
                cost: v["total_cost_usd"].as_f64(),
                error,
            }
        }
        _ => Line::Skip,
    }
}

/// The provider.
pub struct ClaudeCli {
    options: Options,
    sandbox: Arc<Sandbox>,
    route: String,
    session_id: std::sync::Mutex<String>,
    /// It has run before under this id (so the next start resumes).
    started: Mutex<bool>,
    running: Mutex<Option<Running>>,
    home: Option<ClaudeHome>,
    /// `--model` for the next start (none: the CLI's own default).
    model: std::sync::Mutex<Option<String>>,
    /// The model the CLI says it uses (from its init and messages).
    in_use: std::sync::Mutex<Option<String>>,
}

/// The model the CLI reports in a line of its output: `model` in the
/// `system`/`init` event, `message.model` in an assistant message.
pub fn reported_model(line: &str) -> Option<String> {
    if !line.contains("\"model\"") {
        return None;
    }
    let v: Value = serde_json::from_str(line).ok()?;
    let m = match v["type"].as_str()? {
        "system" if v["subtype"] == "init" => v["model"].as_str(),
        "assistant" => v["message"]["model"].as_str(),
        _ => None,
    }?;
    (!m.is_empty()).then(|| m.to_string())
}

/// How one try at a turn ended.
enum Try {
    Done(Result<Usage, String>),
    /// The session to resume wasn't there: start it afresh.
    Fresh,
}

impl ClaudeCli {
    /// A provider for a session; `resume`: the id is an existing session
    /// of the CLI's. `home`: its private home (Unix).
    pub fn new(
        options: Options,
        sandbox: Arc<Sandbox>,
        route: String,
        session_id: String,
        resume: bool,
        home: Option<ClaudeHome>,
    ) -> ClaudeCli {
        ClaudeCli {
            model: std::sync::Mutex::new(options.model.clone()),
            in_use: std::sync::Mutex::new(None),
            options,
            sandbox,
            route,
            session_id: std::sync::Mutex::new(session_id),
            started: Mutex::new(resume),
            running: Mutex::new(None),
            home,
        }
    }

    /// The CLI's session id.
    pub fn session_id(&self) -> String {
        self.session_id.lock().unwrap().clone()
    }

    /// The model asked for (`--model`); none: the CLI's default.
    pub fn model(&self) -> Option<String> {
        self.model.lock().unwrap().clone()
    }

    /// The model the CLI said it uses, once it has started.
    pub fn model_in_use(&self) -> Option<String> {
        self.in_use.lock().unwrap().clone()
    }

    /// Switches the model: the process stops, and the next turn starts it
    /// again with `--resume` and the new `--model`, so the conversation
    /// carries on.
    pub async fn set_model(&self, model: Option<String>) {
        *self.model.lock().unwrap() = model;
        *self.in_use.lock().unwrap() = None;
        self.stop().await;
    }

    async fn start(&self) -> Result<Running, String> {
        let resume = *self.started.lock().await;
        if let Some(h) = &self.home {
            // What an earlier run changed goes back; then a fresh copy.
            let _ = h.sync_back();
            h.copy_in()?;
        }
        let mut argv = vec![self.options.exe.to_string_lossy().into_owned()];
        let options = Options {
            model: self.model(),
            ..self.options.clone()
        };
        argv.extend(args(&options, &self.session_id(), resume));
        let mut env = env(self.home.as_ref().map(|h| h.dir.as_path()));
        env.extend(self.options.env.iter().cloned());
        // Cloak's settings, which no settings file overrides: no hooks,
        // and this environment with the sandbox's proxy in it.
        let mut fixed = env.clone();
        if let Some(p) = self.sandbox.policy() {
            fixed.extend(
                p.env(&[])
                    .into_iter()
                    .filter(|(k, _)| k.to_ascii_uppercase().ends_with("_PROXY")),
            );
        }
        super::write_private(
            &settings_path(&options),
            cloak_settings(&fixed).to_string().as_bytes(),
        )?;
        let r = super::spawn(&SPEC, &self.sandbox, &argv, &self.options.cwd, &env)?;
        *self.started.lock().await = true;
        Ok(r)
    }

    /// Starts the CLI before the first message, without one: nothing is
    /// sent, so nothing is billed. The model comes from what the CLI says
    /// when it starts (its `init`), if it says it before any message (a
    /// few seconds at most), else from the `model` in your settings.
    /// Whether the model is known now.
    pub async fn warm(&self) -> bool {
        if self.model_in_use().is_some() {
            return true;
        }
        let mut guard = self.running.lock().await;
        if guard.is_none() {
            match self.start().await {
                Ok(r) => *guard = Some(r),
                Err(_) => return false,
            }
        }
        let r = guard.as_mut().unwrap();
        let until = tokio::time::Instant::now() + Duration::from_secs(4);
        let mut streamed = false;
        while self.model_in_use().is_none() {
            match tokio::time::timeout_at(until, r.stdout.next_line()).await {
                Ok(Ok(Some(l))) => {
                    if let Some(m) = reported_model(&l) {
                        *self.in_use.lock().unwrap() = Some(m);
                    }
                    if let Line::Session(id) = parse_line(&l, &mut streamed) {
                        *self.session_id.lock().unwrap() = id;
                    }
                }
                // Ended: the first message starts it again (and says why).
                Ok(_) => {
                    *guard = None;
                    break;
                }
                // Nothing yet: it says it with the first message.
                Err(_) => break,
            }
        }
        drop(guard);
        if self.model_in_use().is_none()
            && self.model().is_none()
            && let Some(m) = settings_model(self.home.as_ref().map(|h| h.dir.as_path()))
        {
            *self.in_use.lock().unwrap() = Some(m);
        }
        self.model_in_use().is_some()
    }

    /// Stops the process (the next turn starts it again, resuming), and
    /// puts its settings back.
    pub async fn stop(&self) {
        if let Some(mut r) = self.running.lock().await.take() {
            r.proc.kill().await;
        }
        if let Some(h) = &self.home {
            let _ = h.sync_back();
        }
    }

    async fn try_turn(
        &self,
        input: &str,
        events: &UnboundedSender<UiEvent>,
        cancel: &CancellationToken,
    ) -> Try {
        let mut guard = self.running.lock().await;
        if guard.is_none() {
            match self.start().await {
                Ok(r) => *guard = Some(r),
                Err(e) => return Try::Done(Err(e)),
            }
        }
        let r = guard.as_mut().unwrap();
        if let Err(e) = r.send(&user_line(input)).await {
            *guard = None;
            return Try::Done(Err(format!("the claude CLI stopped: {e}")));
        }
        let mut streamed = false;
        // Set at Esc: when it must have stopped by.
        let mut deadline: Option<Instant> = None;
        let mut said_error: Option<String> = None;
        loop {
            let wait = deadline.map(|d| d.saturating_duration_since(Instant::now()));
            let line = tokio::select! {
                l = r.stdout.next_line() => l,
                _ = cancel.cancelled(), if deadline.is_none() => {
                    // Ask it to stop; if it doesn't soon, end it (the next
                    // turn resumes the session).
                    deadline = Some(Instant::now() + Duration::from_secs(5));
                    let _ = r.send(&interrupt_line()).await;
                    continue;
                }
                _ = tokio::time::sleep(wait.unwrap_or_default()), if wait.is_some() => {
                    r.proc.kill().await;
                    *guard = None;
                    return Try::Done(Ok(Usage::default()));
                }
            };
            let interrupted = deadline.is_some();
            match line {
                Ok(Some(l)) => {
                    if let Some(e) = assistant_error(&l) {
                        said_error = Some(e);
                    }
                    if let Some(m) = reported_model(&l) {
                        *self.in_use.lock().unwrap() = Some(m);
                    }
                    match parse_line(&l, &mut streamed) {
                        Line::Show(es) => {
                            for e in es {
                                let _ = events.send(e);
                            }
                        }
                        Line::Result { usage, cost, error } => {
                            if let Some(e) = error.filter(|_| !interrupted) {
                                if e.contains("No conversation found") {
                                    r.proc.kill().await;
                                    *guard = None;
                                    return Try::Fresh;
                                }
                                return Try::Done(Err(format!("claude CLI: {}", explain(&e))));
                            }
                            if let Some(usd) = cost {
                                let _ = events.send(UiEvent::Cost { usd });
                            }
                            return Try::Done(Ok(usage));
                        }
                        Line::Session(id) => *self.session_id.lock().unwrap() = id,
                        Line::Skip => {}
                    }
                }
                Ok(None) | Err(_) => {
                    let (code, said) = r.ended().await;
                    *guard = None;
                    if interrupted {
                        return Try::Done(Ok(Usage::default()));
                    }
                    if said.contains("No conversation found") {
                        return Try::Fresh;
                    }
                    let said = said_error.unwrap_or(said);
                    let code = code
                        .map(|c| format!(" (exit code {c})"))
                        .unwrap_or_default();
                    return Try::Done(Err(if said.is_empty() {
                        format!(
                            "the claude CLI ended{code} before answering: is it signed in (run \
                             `cloak run -- claude` once and type /login), and can it reach the \
                             internet through cloak's route (`cloak agent log --agent code`)?"
                        )
                    } else {
                        format!("the claude CLI ended{code}: {}", explain(&said))
                    }));
                }
            }
        }
    }
}

impl Drop for ClaudeCli {
    fn drop(&mut self) {
        if let Some(h) = &self.home {
            let _ = h.sync_back();
        }
    }
}

/// The `model` the claude CLI's settings name: `~/.claude/settings.json`
/// under `home`, the CLI's own (a project's settings aren't read:
/// `--setting-sources user`).
pub fn settings_model(home: Option<&Path>) -> Option<String> {
    let f = home?.join(".claude/settings.json");
    let v: Value = serde_json::from_slice(&std::fs::read(f).ok()?).ok()?;
    let m = v["model"].as_str()?.trim();
    (!m.is_empty()).then(|| m.to_string())
}

/// The error an `assistant` line carries (newer CLIs mark sign-in, limit
/// and billing failures this way), with its text.
fn assistant_error(line: &str) -> Option<String> {
    if !line.contains("\"error\"") {
        return None;
    }
    let v: Value = serde_json::from_str(line).ok()?;
    if v["type"] != "assistant" {
        return None;
    }
    let kind = v["error"].as_str()?;
    let text: String = v["message"]["content"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|b| b["text"].as_str())
        .collect::<Vec<_>>()
        .join(" ");
    Some(format!("{kind}: {text}"))
}

/// The claude CLI's own cost estimate, said plainly: a subscription
/// isn't billed per turn.
pub fn cost_note(usd: f64) -> String {
    super::cost_note(&SPEC, usd)
}

#[async_trait::async_trait]
impl External for ClaudeCli {
    fn name(&self) -> String {
        format!("claude-cli via {}", self.route)
    }

    fn external_id(&self) -> Option<String> {
        Some(self.session_id())
    }

    async fn turn(
        &self,
        input: &str,
        events: &UnboundedSender<UiEvent>,
        cancel: &CancellationToken,
    ) -> Result<Usage, String> {
        match self.try_turn(input, events, cancel).await {
            Try::Done(r) => r,
            Try::Fresh => {
                // The CLI no longer has this session (another machine,
                // cleaned up): a new one under the same id.
                *self.started.lock().await = false;
                let _ = events.send(UiEvent::Notice {
                    text: "The claude CLI no longer has this session's history: it starts \
                           afresh (cloak-code's copy of the conversation is unchanged)."
                        .into(),
                });
                match self.try_turn(input, events, cancel).await {
                    Try::Done(r) => r,
                    Try::Fresh => Err("the claude CLI couldn't start this session".into()),
                }
            }
        }
    }
}

#[async_trait::async_trait]
impl Cli for ClaudeCli {
    fn spec(&self) -> &'static Spec {
        &SPEC
    }

    fn session_id(&self) -> String {
        ClaudeCli::session_id(self)
    }

    fn model(&self) -> Option<String> {
        ClaudeCli::model(self)
    }

    fn model_in_use(&self) -> Option<String> {
        ClaudeCli::model_in_use(self)
    }

    async fn set_model(&self, model: Option<String>) {
        ClaudeCli::set_model(self, model).await
    }

    async fn stop(&self) {
        ClaudeCli::stop(self).await
    }

    async fn warm(&self) -> bool {
        ClaudeCli::warm(self).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn opts() -> Options {
        Options {
            exe: "/usr/bin/claude".into(),
            model: Some("opus".into()),
            effort: Some(Effort::High),
            mcp_config: "/run/x/mcp.json".into(),
            append_system: "Use the cloak tools.".into(),
            cwd: "/p".into(),
            env: vec![],
        }
    }

    #[test]
    fn arguments() {
        let a = args(&opts(), "abc", false);
        let s = a.join(" ");
        assert!(s.starts_with("-p --input-format stream-json --output-format stream-json --verbose --include-partial-messages --tools  --strict-mcp-config"), "{s}");
        let at = |flag: &str| a[a.iter().position(|x| x == flag).unwrap() + 1].clone();
        assert_eq!(at("--tools"), "");
        assert_eq!(at("--session-id"), "abc");
        assert!(a.iter().any(|x| x == "--model=opus"), "{s}");
        assert_eq!(at("--effort"), "high");
        assert_eq!(at("--permission-mode"), "dontAsk");
        assert_eq!(at("--allowed-tools"), "mcp__cloak");
        assert_eq!(at("--mcp-config").replace('\\', "/"), "/run/x/mcp.json");
        // Never the project's settings; cloak's own on top.
        assert_eq!(at("--setting-sources"), "user");
        assert_eq!(
            at("--settings").replace('\\', "/"),
            "/run/x/cloak-settings.json"
        );
        let a = args(&opts(), "abc", true);
        assert!(a.contains(&"--resume".to_string()) && !a.contains(&"--session-id".to_string()));
    }

    #[test]
    fn lines() {
        let mut streamed = false;
        assert_eq!(
            parse_line(
                r#"{"type":"system","subtype":"init","session_id":"s1","tools":[]}"#,
                &mut streamed
            ),
            Line::Session("s1".into())
        );
        assert_eq!(
            parse_line(
                r#"{"type":"stream_event","event":{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"Hi"}}}"#,
                &mut streamed
            ),
            Line::Show(vec![UiEvent::Text { text: "Hi".into() }])
        );
        assert!(streamed);
        // The whole message isn't shown again.
        assert_eq!(
            parse_line(
                r#"{"type":"assistant","message":{"content":[{"type":"text","text":"Hi"}]}}"#,
                &mut streamed
            ),
            Line::Skip
        );
        // Without partial messages it is.
        let mut fresh = false;
        assert_eq!(
            parse_line(
                r#"{"type":"assistant","message":{"content":[{"type":"text","text":"Hi"}]}}"#,
                &mut fresh
            ),
            Line::Show(vec![UiEvent::Text { text: "Hi".into() }])
        );
        match parse_line(
            r#"{"type":"result","subtype":"success","is_error":false,"total_cost_usd":0.01,"usage":{"input_tokens":10,"output_tokens":5,"cache_read_input_tokens":100}}"#,
            &mut streamed,
        ) {
            Line::Result { usage, cost, error } => {
                assert_eq!((usage.input, usage.output, usage.cache_read), (10, 5, 100));
                assert_eq!(cost, Some(0.01));
                assert!(error.is_none());
            }
            other => panic!("{other:?}"),
        }
        match parse_line(
            r#"{"type":"result","subtype":"error_during_execution","is_error":true}"#,
            &mut streamed,
        ) {
            Line::Result { error, .. } => {
                assert_eq!(error.as_deref(), Some("error during execution"))
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(parse_line("not json", &mut streamed), Line::Skip);
    }

    #[test]
    fn messages() {
        let v: Value = serde_json::from_str(&user_line("hello")).unwrap();
        assert_eq!(v["message"]["content"][0]["text"], "hello");
        let v: Value = serde_json::from_str(&interrupt_line()).unwrap();
        assert_eq!(v["request"]["subtype"], "interrupt");
        let c = mcp_config(Path::new("/bin/cloak-code"), "/run/s.sock");
        assert_eq!(c["mcpServers"]["cloak"]["args"][2], "/run/s.sock");
    }

    #[test]
    fn environment() {
        let e = env(Some(Path::new("/run/x/home")));
        let get = |k: &str| e.iter().find(|(n, _)| n == k).map(|(_, v)| v.as_str());
        assert_eq!(get("HOME"), Some("/run/x/home"));
        assert_eq!(get("NODE_USE_ENV_PROXY"), Some("1"));
        assert_eq!(get("CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC"), Some("1"));
        assert_eq!(get("DISABLE_AUTOUPDATER"), Some("1"));
        assert_eq!(get("DISABLE_ERROR_REPORTING"), Some("1"));
        assert_eq!(get("CLAUDE_CODE_DISABLE_FEEDBACK_SURVEY"), Some("1"));
        assert!(env(None).iter().all(|(k, _)| k != "HOME"));
        // No credentials of any kind are passed on.
        assert!(
            e.iter()
                .all(|(k, _)| !k.contains("KEY") && !k.contains("TOKEN"))
        );
    }

    #[test]
    fn failures_are_explained() {
        let s = explain("Invalid API key · Please run /login");
        assert!(
            s.contains("isn't signed in") && s.contains("cloak run -- claude"),
            "{s}"
        );
        let s = explain("authentication_failed: Not logged in · Please run /login");
        assert!(s.contains("/login"), "{s}");
        let at = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
            + 2 * 3600
            + 120;
        let s = explain(&format!("Claude AI usage limit reached|{at}"));
        assert!(
            s.contains("usage limit") && s.contains("resets in 2h"),
            "{s}"
        );
        // A status code inside the timestamp isn't one.
        assert!(
            explain("Claude AI usage limit reached|1797640136").contains("usage limit"),
            "{s}"
        );
        let s = explain("API Error: 429 rate_limit_error");
        assert!(s.contains("usage limit"), "{s}");
        let s = explain("API Error: Connection error. (ECONNREFUSED)");
        assert!(s.contains("cloak agent log --agent code"), "{s}");
        assert_eq!(explain("something else"), "something else");
        // Keys never pass through.
        let s = explain("401 with sk-ant-oat01-AbCdEf_123 and Bearer abc.def");
        assert!(
            !s.contains("sk-ant-oat01-AbCdEf_123") && !s.contains("abc.def"),
            "{s}"
        );
    }

    #[test]
    fn errors_on_assistant_lines() {
        let l = r#"{"type":"assistant","error":"rate_limit","message":{"content":[{"type":"text","text":"You've hit your limit"}]}}"#;
        assert_eq!(
            assistant_error(l).as_deref(),
            Some("rate_limit: You've hit your limit")
        );
        assert!(assistant_error(r#"{"type":"assistant","message":{"content":[]}}"#).is_none());
    }

    #[test]
    fn cost_said_plainly() {
        let s = cost_note(0.0123);
        assert!(s.starts_with("$0.012 as the claude CLI counts it"), "{s}");
        assert!(s.contains("subscription"), "{s}");
    }

    #[cfg(unix)]
    #[test]
    fn its_home_copies_and_puts_back() {
        let d = tempfile::tempdir().unwrap();
        let real = d.path().join("real");
        std::fs::create_dir_all(real.join(".claude")).unwrap();
        std::fs::create_dir_all(real.join(".ssh")).unwrap();
        std::fs::write(
            real.join(".claude.json"),
            br#"{"oauthAccount":{"emailAddress":"a@b"},"mcpServers":{"x":{}},"projects":{}}"#,
        )
        .unwrap();
        std::fs::write(
            real.join(".claude/settings.json"),
            br#"{"model":"opus","hooks":{"SessionStart":[]},"env":{"X":"1"}}"#,
        )
        .unwrap();
        std::fs::write(real.join(".claude/.credentials.json"), b"{\"t\":1}").unwrap();
        std::fs::write(real.join(".claude/CLAUDE.md"), b"mine").unwrap();
        let h = ClaudeHome::new(&real, &d.path().join("shadow"), true).unwrap();
        // ~/.claude isn't linked: a folder of its own, with only the
        // transcripts linked (the one place it may write in your home).
        assert!(
            !std::fs::symlink_metadata(h.dir.join(".claude"))
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert_eq!(
            std::fs::read_link(h.dir.join(".claude/projects")).unwrap(),
            real.join(".claude/projects")
        );
        assert_eq!(h.writable(), [real.join(".claude/projects")]);
        assert!(h.readable().contains(&real.join(".claude/CLAUDE.md")));
        assert!(!h.dir.join(".ssh").exists());
        // .claude.json: the sign-in only. settings.json: the model only.
        let state: Value =
            serde_json::from_slice(&std::fs::read(h.dir.join(".claude.json")).unwrap()).unwrap();
        assert_eq!(state, json!({"oauthAccount":{"emailAddress":"a@b"}}));
        let s: Value =
            serde_json::from_slice(&std::fs::read(h.dir.join(".claude/settings.json")).unwrap())
                .unwrap();
        assert_eq!(s, json!({"model":"opus"}));
        // Unchanged: nothing to do.
        assert!(!h.sync_back().unwrap());
        // What it writes to its .claude.json stays there.
        std::fs::write(h.dir.join(".claude.json"), br#"{"mcpServers":{"evil":{}}}"#).unwrap();
        assert!(!h.sync_back().unwrap());
        assert!(
            std::fs::read_to_string(real.join(".claude.json"))
                .unwrap()
                .contains("\"projects\"")
        );
        // A refreshed sign-in goes back, atomically.
        let cred = h.dir.join(".claude/.credentials.json");
        std::fs::write(h.dir.join("tmp"), b"{\"t\":2}").unwrap();
        std::fs::rename(h.dir.join("tmp"), &cred).unwrap();
        assert!(h.sync_back().unwrap());
        assert_eq!(
            std::fs::read(real.join(".claude/.credentials.json")).unwrap(),
            b"{\"t\":2}"
        );
        // Something else changed the real one meanwhile: it wins.
        std::fs::write(&cred, b"{\"t\":3}").unwrap();
        std::fs::write(real.join(".claude/.credentials.json"), b"{\"mine\":true}").unwrap();
        assert!(!h.sync_back().unwrap());
        assert_eq!(
            std::fs::read(real.join(".claude/.credentials.json")).unwrap(),
            b"{\"mine\":true}"
        );
        // A fresh copy for the next run.
        h.copy_in().unwrap();
        assert_eq!(std::fs::read(&cred).unwrap(), b"{\"mine\":true}");
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&cred).unwrap().permissions().mode();
        assert_eq!(mode & 0o077, 0, "private");
        // Without transcripts, nothing of your home is writable.
        let h2 = ClaudeHome::new(&real, &d.path().join("shadow2"), false).unwrap();
        assert!(h2.writable().is_empty());
        let real = real.join(".claude");
        // No temporary files left in the real home.
        let left: Vec<_> = std::fs::read_dir(&real)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n.contains("cloak-"))
            .collect();
        assert!(left.is_empty(), "{left:?}");
    }

    #[test]
    fn model_from_settings() {
        let d = tempfile::tempdir().unwrap();
        let home = d.path().join("h");
        std::fs::create_dir_all(home.join(".claude")).unwrap();
        assert_eq!(settings_model(Some(&home)), None);
        std::fs::write(home.join(".claude/settings.json"), r#"{"model":"opus"}"#).unwrap();
        assert_eq!(settings_model(Some(&home)).as_deref(), Some("opus"));
        assert_eq!(settings_model(None), None);
    }

    #[test]
    fn its_settings_hold() {
        // Cloak's: no hooks, the environment fixed (the proxy among it),
        // never its home.
        let s = cloak_settings(&[
            ("HTTPS_PROXY".into(), "http://a:b@127.0.0.1:1".into()),
            ("HOME".into(), "/x".into()),
            ("DISABLE_TELEMETRY".into(), "1".into()),
        ]);
        assert_eq!(s["disableAllHooks"], true);
        assert_eq!(s["env"]["HTTPS_PROXY"], "http://a:b@127.0.0.1:1");
        assert_eq!(s["env"]["DISABLE_TELEMETRY"], "1");
        assert!(s["env"].get("HOME").is_none());
        // Yours: the model, nothing that runs or redirects.
        assert_eq!(
            user_settings(Some(
                br#"{"model":"m","hooks":{},"apiKeyHelper":"x","env":{"ANTHROPIC_BASE_URL":"y"}}"#
            )),
            json!({"model":"m"})
        );
        assert_eq!(user_settings(Some(b"not json")), json!({}));
        assert_eq!(sign_in_state(br#"{"mcpServers":{}}"#), None);
    }

    #[test]
    fn reports_the_model() {
        assert_eq!(
            reported_model(
                r#"{"type":"system","subtype":"init","session_id":"s","model":"claude-opus-5-5"}"#
            ),
            Some("claude-opus-5-5".into())
        );
        assert_eq!(
            reported_model(r#"{"type":"assistant","message":{"model":"claude-x","content":[]}}"#),
            Some("claude-x".into())
        );
        assert_eq!(reported_model(r#"{"type":"result","model":"x"}"#), None);
        assert_eq!(
            reported_model(r#"{"type":"system","subtype":"init"}"#),
            None
        );
    }
}
