//! The `codex-cli` provider: drives your installed `codex` command line
//! as the agent, with your own ChatGPT sign-in, through `codex app-server`
//! (JSON-RPC 2.0 over stdin and stdout, one message per line, without the
//! `"jsonrpc"` field).
//!
//! The conversation is a Codex *thread*: `initialize`, then `thread/start`
//! (or `thread/resume` with the id kept in the session), then a
//! `turn/start` per message, whose progress comes back as notifications
//! (`item/agentMessage/delta`, `item/reasoning/summaryTextDelta`,
//! `thread/tokenUsage/updated`, `turn/completed`). Esc sends
//! `turn/interrupt`.
//!
//! Codex's own tools are turned off where its settings allow (a generated
//! `config.toml`: no shell tool, no web search, no apps, images, memories
//! or subagents), and cloak-code's tools are offered instead as the MCP
//! server `cloak` (`cloak-code mcp-serve`), so every call goes through
//! cloak-code's permissions, sandbox, taint, secrets and scrubbing. What
//! Codex still asks to do itself comes as an approval request, answered
//! here:
//!
//! - a command: decided like cloak-code's own `shell` tool (mode, rules,
//!   taint), asking in cloak-code's permission picker when they say to
//!   ask. It then runs in Codex's read-only sandbox, inside cloak's;
//! - a command that wants the network itself: declined (traffic goes
//!   only through cloak's proxy);
//! - a file change: declined, and Codex is told to edit with cloak-code's
//!   tools (the project is read-only to it anyway);
//! - more permissions: none granted.
//!
//! The `codex` process runs sandboxed where there is one, with its network
//! only through a proxy of its own (the VPN, or Tor; directly only when
//! you ask), logged as `codex-cli`. If the sandbox can't keep its network
//! to that proxy, it doesn't start unless you pass `--direct`. Your
//! ChatGPT or OpenAI account still identifies you to OpenAI: the route
//! hides only your IP address and location.
//!
//! Its files: `HOME` is a private folder for the session ([`CodexHome`]),
//! with `CODEX_HOME` in it holding the generated `config.toml` (your own
//! Codex settings, MCP servers, hooks and project trust aren't used), a
//! copy of your `auth.json` (put back after a token refresh) and a link to
//! your `sessions` folder (so threads resume). cloak-code never reads or
//! logs `auth.json`: it only copies the file for Codex.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use tokio::sync::Mutex;
use tokio::sync::mpsc::UnboundedSender;
use tokio_util::sync::CancellationToken;

use super::{Cli, Home, Link, Running, Spec, mentions, redact};
use crate::agent::{Answer, External, ToolHost, UiEvent};
use crate::model::{Effort, Usage};
use crate::sandbox::Sandbox;

/// The name its connections are logged under.
pub const TOOL: &str = "codex-cli";

/// The hosts Codex needs: ChatGPT (sign-in, and the model for ChatGPT
/// plans), its sign-in token refresh, and the API (for API-key sign-ins).
/// Only `chatgpt.com` is named in Codex's documentation; the others are
/// inferred. Added to the `code` profile's allow list for Codex's
/// connections when that list is set; the deny list still wins. Every
/// connection is in the audit log, as `codex-cli`.
pub const HOSTS: &[&str] = &["chatgpt.com", "auth.openai.com", "api.openai.com"];

/// What the user is told the first time they pick this provider, and in
/// `/model`.
pub const DISCLOSURE: &str = "codex-cli drives your own installed `codex` command line with your \
    ChatGPT sign-in. Your ChatGPT or OpenAI account identifies you to OpenAI whatever the route: \
    cloak's VPN or Tor hides only your IP address and location. Check OpenAI's current terms for \
    how you may use your subscription.";

/// The disclosure in one line, after the first time.
pub const SHORT: &str = "Codex runs as your own codex CLI and ChatGPT sign-in: your account \
    identifies you to OpenAI; the route hides only your IP address.";

/// The provider, for what the CLI providers share.
pub const SPEC: Spec = Spec {
    tool: TOOL,
    program: "codex",
    product: "Codex",
    vendor: "OpenAI",
    account: "ChatGPT sign-in",
    env_var: "CLOAK_CODE_CODEX",
    hosts: HOSTS,
    disclosure: DISCLOSURE,
    short: SHORT,
    sign_in: "`cloak run -- codex -c cli_auth_credentials_store=file login`",
};

/// The MCP server name cloak-code's tools appear under.
pub const SERVER: &str = "cloak";

/// What Codex is told about its tools (its developer instructions).
pub const INSTRUCTIONS: &str = "You are running inside cloak-code. Your tools are the `cloak` MCP \
    server's (read, edit, write, shell and the rest): use them for all file and command work. \
    Codex's own shell and file changes are turned off or declined here. The cloak tools run in \
    cloak-code's sandbox, and cloak-code asks the user for permission itself; if a call is \
    refused, ask the user how to proceed. Secrets are used by reference: write \
    $CLOAK_SECRET_NAME in a shell command; their values never appear in results.";

/// Told to Codex when it tried to change files itself.
const USE_OUR_EDIT: &str = "[cloak-code: Codex's own file changes are declined in this session. \
    Make the change with the `cloak` MCP server's edit or write tool instead.]";

/// Finds the `codex` program: `CLOAK_CODE_CODEX`, then the configured
/// path, then `PATH`.
pub fn find(configured: Option<&Path>) -> Result<PathBuf, String> {
    super::find(&SPEC, configured)
}

/// Whether a CLI agent of this kind (the claude, codex or gemini CLI) may start:
/// only where its sandbox keeps its network to cloak's proxy
/// (`enforced`), or where something else covers it (`covered`: the
/// system-wide cloak VPN, or your `--direct-commands` or `--direct`).
/// Their own connections (WebSockets among them) aren't known to all
/// honour `HTTPS_PROXY`, so unenforced they could go out in the clear:
/// never automatically. `sandbox` names the sandbox, for the error.
pub fn may_start(
    kind: crate::config::Kind,
    enforced: bool,
    covered: bool,
    sandbox: &str,
) -> Result<(), String> {
    let Some(spec) = super::spec(kind) else {
        return Ok(());
    };
    if enforced || covered {
        return Ok(());
    }
    Err(format!(
        "the {} CLI can't be kept to cloak's proxy here ({sandbox}), so its connections could go \
         out directly, and {} would see your IP address. To use it anyway, {}; or use it where \
         cloak-code's sandbox works (/doctor in cloak-code says why it doesn't here).",
        spec.program,
        spec.vendor,
        crate::sandbox::unenforced_fix()
    ))
}

/// Your Codex folder: `CODEX_HOME`, else `~/.codex` under `home`.
pub fn real_codex_home(home: &Path) -> PathBuf {
    std::env::var_os("CODEX_HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| home.join(".codex"))
}

/// Whether there's a sign-in cloak-code can pass on to Codex (an
/// `auth.json`; one in the system keyring can't be reached from the
/// sandbox).
pub fn signed_in(codex_home: &Path) -> bool {
    codex_home.join("auth.json").is_file()
}

/// Environment for Codex, besides the sandbox's (the proxy, `PATH`...):
/// its home and its own folder in it.
pub fn env(home: Option<&Path>) -> Vec<(String, String)> {
    let mut v = Vec::new();
    if let Some(h) = home {
        v.push(("HOME".into(), h.to_string_lossy().into_owned()));
        v.push((
            "CODEX_HOME".into(),
            h.join(".codex").to_string_lossy().into_owned(),
        ));
    }
    v
}

/// The `config.toml` Codex runs with: its own tools off where it has a
/// switch, no telemetry, updates, feedback or web search, sign-in kept in
/// `auth.json`, a read-only sandbox that asks before anything, and
/// cloak-code's tools as the MCP server `cloak` (`command` with `args`).
pub fn config_toml(command: &str, args: &[String]) -> String {
    let table = |v: Value| -> toml::Value {
        toml::Value::try_from(v).unwrap_or(toml::Value::Table(Default::default()))
    };
    let config = table(json!({
        "cli_auth_credentials_store": "file",
        "check_for_update_on_startup": false,
        "web_search": "disabled",
        "sandbox_mode": "read-only",
        "approval_policy": "on-request",
        "history": {"persistence": "none"},
        "analytics": {"enabled": false},
        "feedback": {"enabled": false},
        "otel": {"exporter": "none", "trace_exporter": "none", "metrics_exporter": "none"},
        "features": {
            "shell_tool": false,
            "apps": false,
            "multi_agent": false,
            "memories": false,
            "view_image": false,
            "hooks": false,
        },
        "mcp_servers": {SERVER: {
            "command": command,
            "args": args,
            "required": true,
            "startup_timeout_sec": 30,
            "default_tools_approval_mode": "approve",
        }},
    }));
    let mut s = String::from(
        "# Written by cloak-code for this session: Codex's own tools, telemetry and web search\n\
         # off; cloak-code's tools as the MCP server `cloak`.\n",
    );
    s.push_str(&toml::to_string(&config).unwrap_or_default());
    s
}

/// `config` (from [`config_toml`]) for `--safe-mode`: Codex reads no
/// project instructions (`AGENTS.md`) either.
pub fn without_project_docs(config: &str) -> String {
    format!("project_doc_max_bytes = 0\n{config}")
}

/// What of your home Codex sees through its own.
const LINKED: &[&str] = &[".gitconfig", ".config/git"];

/// Codex's home for a session ([`Home`]): a private folder (its `HOME`)
/// with `.codex` (its `CODEX_HOME`) holding the generated `config.toml`, a
/// copy of your `auth.json` and a link to your `sessions` folder.
pub struct CodexHome(Home);

impl CodexHome {
    /// Makes it in `dir`, for your home `real` and your Codex folder
    /// `codex`, with this `config.toml`. `transcripts`: its threads go to
    /// your `sessions` folder (so they resume later); otherwise they stay
    /// in `dir`, removed with it (`--ephemeral`).
    pub fn new(
        real: &Path,
        codex: &Path,
        dir: &Path,
        config: &str,
        transcripts: bool,
    ) -> Result<CodexHome, String> {
        let mut links = Vec::new();
        if transcripts {
            // Threads are kept where your own Codex keeps them, so they
            // resume.
            let sessions = codex.join("sessions");
            if codex.is_dir() && !sessions.exists() {
                crate::external::private_dir(&sessions)?;
            }
            links.push(Link {
                real: sessions,
                at: ".codex/sessions".into(),
                writable: true,
            });
        }
        links.extend(LINKED.iter().map(|n| Link {
            real: real.join(n),
            at: n.into(),
            writable: false,
        }));
        let home = Home::new(
            dir,
            links,
            vec![(codex.join("auth.json"), ".codex/auth.json".into())],
        )?;
        super::write_private(&dir.join(".codex/config.toml"), config.as_bytes())?;
        Ok(CodexHome(home))
    }
}

impl std::ops::Deref for CodexHome {
    type Target = Home;
    fn deref(&self) -> &Home {
        &self.0
    }
}

/// Turns what Codex said when it failed into what to do about it.
pub fn explain(said: &str) -> String {
    let said = redact(said.trim());
    let any = |ws: &[&str]| mentions(&said, ws);
    if any(&[
        "unauthorized",
        "not logged in",
        "not signed in",
        "login",
        "auth.json",
        "refresh token",
        "401",
    ]) {
        return format!(
            "the codex CLI isn't signed in where cloak-code can pass it on ({said}). Sign in \
             yourself, keeping the sign-in in a file: run {} (or plain `codex login`, which \
             connects directly, with cli_auth_credentials_store = \"file\" in ~/.codex/config.toml), \
             then start cloak-code again.",
            SPEC.sign_in
        );
    }
    if any(&[
        "usagelimitexceeded",
        "usage limit",
        "rate limit",
        "ratelimit",
        "429",
    ]) {
        return format!(
            "your ChatGPT plan's Codex usage limit is reached ({said}): wait until it resets, or \
             pick another provider with --llm."
        );
    }
    if any(&["contextwindowexceeded", "context window"]) {
        return format!(
            "the conversation no longer fits the model's context window ({said}): start a new one \
             (/clear)."
        );
    }
    if any(&["sandboxerror", "sandbox error"]) {
        return format!(
            "Codex's own sandbox failed inside cloak's ({said}): use the cloak tools (Codex's own \
             commands are off here)."
        );
    }
    if any(&[
        "httpconnectionfailed",
        "connection",
        "connect",
        "proxy",
        "dns",
        "timed out",
        "stream disconnected",
        "407",
        "403",
    ]) {
        return format!(
            "the codex CLI couldn't reach OpenAI through cloak's route ({said}). `cloak agent log \
             --agent code` shows its connections (as {TOOL}) and any it was refused; `cloak \
             doctor` checks the route."
        );
    }
    said
}

/// A message from the app-server.
#[derive(Debug, PartialEq)]
pub enum Msg {
    /// The answer to one of ours.
    Response {
        /// Our request's id.
        id: u64,
        /// What it returned, or its error.
        result: Result<Value, String>,
    },
    /// It asks us something (an approval).
    Request {
        /// Its id, to answer with.
        id: Value,
        /// What it asks.
        method: String,
        /// The details.
        params: Value,
    },
    /// It tells us something.
    Note {
        /// What.
        method: String,
        /// The details.
        params: Value,
    },
}

/// Reads one line of the app-server's output.
pub fn parse(line: &str) -> Option<Msg> {
    let v: Value = serde_json::from_str(line).ok()?;
    let method = v["method"].as_str().map(str::to_string);
    match (method, v.get("id")) {
        (Some(method), Some(id)) if !id.is_null() => Some(Msg::Request {
            id: id.clone(),
            method,
            params: v["params"].clone(),
        }),
        (Some(method), _) => Some(Msg::Note {
            method,
            params: v["params"].clone(),
        }),
        (None, Some(id)) => {
            let result = match v.get("error") {
                Some(e) if !e.is_null() => Err(e["message"]
                    .as_str()
                    .map(str::to_string)
                    .unwrap_or_else(|| e.to_string())),
                _ => Ok(v["result"].clone()),
            };
            Some(Msg::Response {
                id: id.as_u64()?,
                result,
            })
        }
        _ => None,
    }
}

/// A request line.
pub fn request(id: u64, method: &str, params: Value) -> String {
    json!({"method": method, "id": id, "params": params}).to_string()
}

/// The `initialize` request's parameters.
pub fn initialize_params() -> Value {
    json!({"clientInfo": {
        "name": "cloak_code",
        "title": "cloak-code",
        "version": env!("CARGO_PKG_VERSION"),
    }})
}

/// What a thread starts (or resumes) with: the model (none: Codex's
/// default), the project, a read-only sandbox that asks, and how the
/// tools work here.
pub fn thread_params(model: Option<&str>, cwd: &Path) -> Value {
    let mut p = json!({
        "cwd": cwd.to_string_lossy(),
        "approvalPolicy": "on-request",
        "sandbox": "read-only",
        "developerInstructions": INSTRUCTIONS,
    });
    if let Some(m) = model {
        p["model"] = m.into();
    }
    p
}

/// Codex's name for an effort (it has no `max`: `xhigh`).
pub fn effort(e: Effort) -> &'static str {
    match e {
        Effort::Max => "xhigh",
        e => e.as_str(),
    }
}

/// A turn's parameters: the user's words, and the model and effort if
/// set (they stay for later turns).
pub fn turn_params(
    thread: &str,
    text: &str,
    model: Option<&str>,
    effort_: Option<Effort>,
) -> Value {
    let mut p = json!({
        "threadId": thread,
        "input": [{"type": "text", "text": text}],
    });
    if let Some(m) = model {
        p["model"] = m.into();
    }
    if let Some(e) = effort_ {
        p["effort"] = effort(e).into();
    }
    p
}

/// What an approval request asks for.
#[derive(Clone, Debug, PartialEq)]
pub enum Wants {
    /// To run a command itself.
    Command {
        /// The command.
        command: String,
        /// A host it wants to reach itself (a network approval).
        network: Option<String>,
    },
    /// To change files itself.
    FileChange,
    /// More sandbox permissions (network, files).
    Permissions,
    /// An MCP server's question (`server`'s).
    Elicitation {
        /// Which server.
        server: String,
    },
    /// Something cloak-code doesn't answer.
    Other(String),
}

/// What a request from the app-server wants.
pub fn wants(method: &str, params: &Value) -> Wants {
    match method {
        "item/commandExecution/requestApproval" => {
            let command = match &params["command"] {
                Value::String(s) => s.clone(),
                Value::Array(a) => a
                    .iter()
                    .filter_map(|x| x.as_str())
                    .collect::<Vec<_>>()
                    .join(" "),
                _ => String::new(),
            };
            let n = &params["networkApprovalContext"];
            let network = (!n.is_null()).then(|| {
                n["host"]
                    .as_str()
                    .map(str::to_string)
                    .unwrap_or_else(|| n.to_string())
            });
            Wants::Command { command, network }
        }
        "item/fileChange/requestApproval" => Wants::FileChange,
        "item/permissions/requestApproval" => Wants::Permissions,
        "mcpServer/elicitation/request" => Wants::Elicitation {
            server: params["serverName"].as_str().unwrap_or("").to_string(),
        },
        other => Wants::Other(other.to_string()),
    }
}

/// The answer to send, given what the request wants and, for a command,
/// what cloak-code's permissions (or the user) said. Commands run only on
/// a yes; Codex's own network, file changes and extra permissions are
/// never granted; only cloak-code's own MCP server gets its questions
/// accepted (its calls are decided by cloak-code). Err: not answered (a
/// JSON-RPC error goes back).
pub fn reply(w: &Wants, answer: Option<&Answer>) -> Result<Value, String> {
    Ok(match w {
        Wants::Command {
            network: Some(_), ..
        } => json!({"decision": "decline"}),
        Wants::Command { .. } => match answer {
            Some(Answer::Yes | Answer::Always(_)) => json!({"decision": "accept"}),
            _ => json!({"decision": "decline"}),
        },
        Wants::FileChange => json!({"decision": "decline"}),
        Wants::Permissions => json!({"permissions": {}, "scope": "turn"}),
        Wants::Elicitation { server } if server == SERVER => {
            json!({"action": "accept", "content": {}})
        }
        Wants::Elicitation { .. } => json!({"action": "decline", "content": null}),
        Wants::Other(m) => return Err(format!("cloak-code doesn't answer {m}")),
    })
}

/// A turn's usage from a `thread/tokenUsage/updated`: its `last` request
/// (OpenAI counts cached input inside the input).
pub fn usage_of(params: &Value) -> Option<Usage> {
    let l = &params["tokenUsage"]["last"];
    if !l.is_object() {
        return None;
    }
    let n = |k: &str| l[k].as_u64().unwrap_or(0);
    Some(Usage {
        input: n("inputTokens").saturating_sub(n("cachedInputTokens")),
        output: n("outputTokens"),
        cache_read: n("cachedInputTokens"),
        cache_write: n("cacheWriteInputTokens"),
    })
}

/// What a notification shows. `streamed`: agent messages whose text came
/// as deltas (so the whole one isn't shown again).
pub fn show(method: &str, params: &Value, streamed: &mut Vec<String>) -> Vec<UiEvent> {
    let item = &params["item"];
    let id = item["id"].as_str().unwrap_or("").to_string();
    let text = |k: &str| params[k].as_str().unwrap_or("").to_string();
    match method {
        "item/agentMessage/delta" => {
            let i = text("itemId");
            if !streamed.contains(&i) {
                streamed.push(i);
            }
            vec![UiEvent::Text {
                text: text("delta"),
            }]
        }
        "item/reasoning/summaryTextDelta" | "item/reasoning/textDelta" => {
            vec![UiEvent::Thinking {
                text: text("delta"),
            }]
        }
        "item/completed" if item["type"] == "agentMessage" && !streamed.contains(&id) => {
            match item["text"].as_str() {
                Some(t) if !t.is_empty() => vec![UiEvent::Text { text: t.into() }],
                _ => vec![],
            }
        }
        "item/started" if item["type"] == "commandExecution" => vec![UiEvent::ToolStart {
            id: format!("codex-{id}"),
            summary: command_summary(item),
        }],
        "item/completed" if item["type"] == "commandExecution" => {
            let status = item["status"].as_str().unwrap_or("");
            let output = match status {
                "declined" => "declined".to_string(),
                _ => item["aggregatedOutput"]
                    .as_str()
                    .unwrap_or(status)
                    .to_string(),
            };
            vec![UiEvent::ToolDone {
                id: format!("codex-{id}"),
                summary: command_summary(item),
                output,
                display: None,
                is_error: status != "completed" || item["exitCode"].as_i64().unwrap_or(0) != 0,
            }]
        }
        "item/started" if item["type"] == "fileChange" => vec![UiEvent::ToolStart {
            id: format!("codex-{id}"),
            summary: change_summary(item),
        }],
        "item/completed" if item["type"] == "fileChange" => {
            let status = item["status"].as_str().unwrap_or("");
            vec![UiEvent::ToolDone {
                id: format!("codex-{id}"),
                summary: change_summary(item),
                output: if status == "declined" {
                    "declined: edits go through cloak-code's tools".into()
                } else {
                    status.to_string()
                },
                display: None,
                is_error: status != "completed",
            }]
        }
        "model/rerouted" => vec![UiEvent::Notice {
            text: format!(
                "OpenAI answered with {} instead of {} ({}).",
                text("toModel"),
                text("fromModel"),
                params["reason"].as_str().unwrap_or("its choice")
            ),
        }],
        "warning" | "configWarning" => {
            let t = params["message"]
                .as_str()
                .or(params["summary"].as_str())
                .unwrap_or("");
            if t.is_empty() {
                vec![]
            } else {
                vec![UiEvent::Notice {
                    text: format!("codex: {}", redact(t)),
                }]
            }
        }
        _ => vec![],
    }
}

fn command_summary(item: &Value) -> String {
    let c = match &item["command"] {
        Value::String(s) => s.clone(),
        Value::Array(a) => a
            .iter()
            .filter_map(|x| x.as_str())
            .collect::<Vec<_>>()
            .join(" "),
        _ => String::new(),
    };
    format!("codex's own shell: {}", crate::tools::one_line(&c, 120))
}

fn change_summary(item: &Value) -> String {
    let paths: Vec<&str> = item["changes"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|c| c["path"].as_str())
        .collect();
    format!("codex's own edit: {}", paths.join(", "))
}

/// The error a turn ended with: its message and Codex's kind for it.
fn turn_error(turn: &Value) -> String {
    let e = &turn["error"];
    let mut s = e["message"]
        .as_str()
        .unwrap_or("the codex CLI reported an error")
        .to_string();
    match &e["codexErrorInfo"] {
        Value::String(k) => s.push_str(&format!(" ({k})")),
        Value::Object(o) => {
            if let Some(k) = o.keys().next() {
                s.push_str(&format!(" ({k} {})", o[k]));
            }
        }
        _ => {}
    }
    s
}

/// How to start it.
#[derive(Clone, Debug)]
pub struct Options {
    /// The program.
    pub exe: PathBuf,
    /// The model, if set (none: Codex's default).
    pub model: Option<String>,
    /// The effort, if set.
    pub effort: Option<Effort>,
    /// The project.
    pub cwd: PathBuf,
    /// Environment for it (on top of the sandbox's and [`env()`]).
    pub env: Vec<(String, String)>,
}

/// A running app-server with its thread.
struct Conn {
    r: Running,
    next: u64,
    /// The thread loaded in it.
    thread: String,
    /// Lines that came while waiting for an answer, for the turn to read.
    backlog: std::collections::VecDeque<String>,
}

impl Conn {
    fn id(&mut self) -> u64 {
        self.next += 1;
        self.next
    }

    /// Sends a request and waits for its answer (a minute at most); what
    /// comes meanwhile waits in the backlog.
    async fn call(&mut self, method: &str, params: Value) -> Result<Value, String> {
        let id = self.id();
        self.r.send(&request(id, method, params)).await?;
        let until = tokio::time::Instant::now() + Duration::from_secs(60);
        loop {
            let line = match tokio::time::timeout_at(until, self.r.stdout.next_line()).await {
                Err(_) => return Err(format!("the codex CLI didn't answer {method} in time")),
                Ok(Ok(Some(l))) => l,
                Ok(_) => {
                    let (code, said) = self.r.ended().await;
                    let code = code
                        .map(|c| format!(" (exit code {c})"))
                        .unwrap_or_default();
                    return Err(if said.is_empty() {
                        format!("the codex CLI ended{code} at {method}")
                    } else {
                        format!("the codex CLI ended{code}: {}", explain(&said))
                    });
                }
            };
            match parse(&line) {
                Some(Msg::Response { id: got, result }) if got == id => {
                    return result.map_err(|e| format!("codex: {}", explain(&e)));
                }
                Some(Msg::Response { .. }) | None => {}
                Some(_) => self.backlog.push_back(line),
            }
        }
    }
}

/// How one try at a turn ended.
enum Try {
    Done(Result<Usage, String>),
    /// The thread to resume wasn't there: start it afresh.
    Fresh,
}

/// The provider.
pub struct CodexCli {
    options: Options,
    sandbox: Arc<Sandbox>,
    route: String,
    /// Where approvals are decided (none: every one declined).
    host: Option<Arc<ToolHost>>,
    /// The thread's id (empty until it has one).
    thread: std::sync::Mutex<String>,
    /// The thread exists in Codex's store (so a start resumes it).
    resume: std::sync::Mutex<bool>,
    running: Mutex<Option<Conn>>,
    home: Option<CodexHome>,
    model: std::sync::Mutex<Option<String>>,
    in_use: std::sync::Mutex<Option<String>>,
    /// The model changed since the thread was opened (sent with the next
    /// turn).
    model_changed: std::sync::Mutex<bool>,
}

impl CodexCli {
    /// A provider for a session. `thread`: the id of an existing Codex
    /// thread to resume. `host`: where its approval requests are decided.
    pub fn new(
        options: Options,
        sandbox: Arc<Sandbox>,
        route: String,
        thread: Option<String>,
        host: Option<Arc<ToolHost>>,
        home: Option<CodexHome>,
    ) -> CodexCli {
        CodexCli {
            model: std::sync::Mutex::new(options.model.clone()),
            in_use: std::sync::Mutex::new(None),
            model_changed: std::sync::Mutex::new(false),
            resume: std::sync::Mutex::new(thread.is_some()),
            thread: std::sync::Mutex::new(thread.unwrap_or_default()),
            options,
            sandbox,
            route,
            host,
            running: Mutex::new(None),
            home,
        }
    }

    /// The thread's id (empty before it has one).
    pub fn thread_id(&self) -> String {
        self.thread.lock().unwrap().clone()
    }

    /// The model asked for; none: Codex's default.
    pub fn model(&self) -> Option<String> {
        self.model.lock().unwrap().clone()
    }

    /// The model Codex says the thread uses, once it has started.
    pub fn model_in_use(&self) -> Option<String> {
        self.in_use.lock().unwrap().clone()
    }

    /// Switches the model: the next turn asks for it, on the same thread.
    /// Back to Codex's default, the process starts again (resuming) so
    /// Codex says which that is.
    pub async fn set_model(&self, model: Option<String>) {
        *self.model.lock().unwrap() = model.clone();
        *self.in_use.lock().unwrap() = model.clone();
        if model.is_none() {
            self.stop().await;
        } else {
            *self.model_changed.lock().unwrap() = true;
        }
    }

    /// Starts the app-server, and starts or resumes the thread. Notices
    /// (a thread that couldn't be resumed) go to `notices`.
    async fn start(&self, notices: &mut Vec<String>) -> Result<Conn, String> {
        if let Some(h) = &self.home {
            let _ = h.sync_back();
            h.copy_in()?;
        }
        let argv = vec![
            self.options.exe.to_string_lossy().into_owned(),
            "app-server".to_string(),
        ];
        let mut env = env(self.home.as_ref().map(|h| h.dir.as_path()));
        env.extend(self.options.env.iter().cloned());
        let r = super::spawn(&SPEC, &self.sandbox, &argv, &self.options.cwd, &env)?;
        let mut c = Conn {
            r,
            next: 0,
            thread: String::new(),
            backlog: Default::default(),
        };
        c.call("initialize", initialize_params()).await?;
        c.r.send(&json!({"method": "initialized", "params": {}}).to_string())
            .await?;
        let model = self.model();
        let params = thread_params(model.as_deref(), &self.options.cwd);
        let old = self.thread_id();
        let resume = *self.resume.lock().unwrap() && !old.is_empty();
        let opened = if resume {
            let mut p = params.clone();
            p["threadId"] = old.clone().into();
            match c.call("thread/resume", p).await {
                Ok(v) => Ok(v),
                Err(e) if c.r.proc.child.try_wait().ok().flatten().is_none() => {
                    notices.push(format!(
                        "The codex CLI couldn't resume this session's thread ({}): it starts \
                         afresh (cloak-code's copy of the conversation is unchanged).",
                        crate::tools::one_line(&e, 160)
                    ));
                    c.call("thread/start", params).await
                }
                Err(e) => Err(e),
            }
        } else {
            c.call("thread/start", params).await
        }?;
        let id = opened["thread"]["id"]
            .as_str()
            .ok_or("the codex CLI started no thread")?
            .to_string();
        if let Some(m) = opened["model"].as_str().filter(|m| !m.is_empty()) {
            *self.in_use.lock().unwrap() = Some(m.to_string());
        }
        *self.thread.lock().unwrap() = id.clone();
        *self.resume.lock().unwrap() = true;
        *self.model_changed.lock().unwrap() = false;
        c.thread = id;
        // What came while it started (its MCP servers starting, the
        // thread started) isn't the turn's.
        c.backlog.clear();
        Ok(c)
    }

    /// Starts the app-server and its thread before the first message:
    /// nothing is sent to the model, so nothing is billed, and Codex says
    /// which model the thread uses. Whether the model is known now.
    pub async fn warm(&self) -> bool {
        let mut guard = self.running.lock().await;
        if guard.is_none() {
            let mut notices = Vec::new();
            match self.start(&mut notices).await {
                Ok(c) => *guard = Some(c),
                Err(_) => return false,
            }
        }
        self.model_in_use().is_some()
    }

    /// The models Codex offers your account (`model/list`, no prompt),
    /// starting it if it isn't running.
    pub async fn models(&self) -> Vec<(String, String)> {
        if !self.warm().await && self.running.lock().await.is_none() {
            return Vec::new();
        }
        let mut guard = self.running.lock().await;
        let Some(c) = guard.as_mut() else {
            return Vec::new();
        };
        match c.call("model/list", json!({"limit": 50})).await {
            Ok(v) => model_list(&v),
            Err(_) => Vec::new(),
        }
    }

    /// Stops the process (the next turn starts it again, resuming), and
    /// puts its sign-in back.
    pub async fn stop(&self) {
        if let Some(mut c) = self.running.lock().await.take() {
            c.r.proc.kill().await;
        }
        if let Some(h) = &self.home {
            let _ = h.sync_back();
        }
    }

    /// Answers one request from the app-server during a turn.
    #[allow(clippy::too_many_arguments)]
    async fn answer(
        &self,
        c: &mut Conn,
        id: Value,
        method: &str,
        params: &Value,
        turn: &str,
        events: &UnboundedSender<UiEvent>,
        cancel: &CancellationToken,
    ) {
        let w = wants(method, params);
        let decided = match &w {
            Wants::Command {
                command,
                network: None,
            } => Some(match &self.host {
                Some(h) => {
                    super::approve(
                        h,
                        "Codex",
                        "shell",
                        json!({"command": command}),
                        events,
                        cancel,
                    )
                    .await
                }
                None => Answer::No(Some("nothing decides here".into())),
            }),
            _ => None,
        };
        let note = match &w {
            Wants::Command {
                network: Some(host),
                ..
            } => Some(format!(
                "Codex asked to reach {host} itself: declined (its traffic goes only through \
                 cloak's proxy)."
            )),
            Wants::FileChange => Some(
                "Codex tried to change files itself: declined; it's told to use cloak-code's \
                 edit tools."
                    .to_string(),
            ),
            Wants::Permissions => {
                Some("Codex asked for more sandbox permissions: none granted.".to_string())
            }
            _ => None,
        };
        if let Some(text) = note {
            let _ = events.send(UiEvent::Notice { text });
        }
        let line = match reply(&w, decided.as_ref()) {
            Ok(result) => json!({"id": id, "result": result}),
            Err(e) => json!({"id": id, "error": {"code": -32601, "message": e}}),
        };
        let _ = c.r.send(&line.to_string()).await;
        if w == Wants::FileChange && !turn.is_empty() {
            // Tell it why, in the same turn.
            let id = c.id();
            let steer = json!({
                "threadId": c.thread,
                "input": [{"type": "text", "text": USE_OUR_EDIT}],
                "expectedTurnId": turn,
            });
            let _ = c.r.send(&request(id, "turn/steer", steer)).await;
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
            let mut notices = Vec::new();
            let r = self.start(&mut notices).await;
            for text in notices {
                let _ = events.send(UiEvent::Notice { text });
            }
            match r {
                Ok(c) => *guard = Some(c),
                Err(e) => return Try::Done(Err(e)),
            }
        }
        let c = guard.as_mut().unwrap();
        let model = self
            .model_changed
            .lock()
            .unwrap()
            .then(|| self.model())
            .flatten();
        let params = turn_params(&c.thread, input, model.as_deref(), self.options.effort);
        let started = c.call("turn/start", params).await;
        let turn = match started {
            Ok(v) => v["turn"]["id"].as_str().unwrap_or("").to_string(),
            Err(e) => {
                if c.r.proc.child.try_wait().ok().flatten().is_some() {
                    *guard = None;
                }
                return Try::Done(Err(e));
            }
        };
        *self.model_changed.lock().unwrap() = false;
        let mut usage = Usage::default();
        let mut streamed: Vec<String> = Vec::new();
        let mut deadline: Option<Instant> = None;
        let mut said_error: Option<String> = None;
        loop {
            let wait = deadline.map(|d| d.saturating_duration_since(Instant::now()));
            let line = if let Some(l) = c.backlog.pop_front() {
                Ok(Some(l))
            } else {
                tokio::select! {
                l = c.r.stdout.next_line() => l,
                _ = cancel.cancelled(), if deadline.is_none() => {
                    // Ask it to stop; if it doesn't soon, end it (the next
                    // turn resumes the thread).
                    deadline = Some(Instant::now() + Duration::from_secs(5));
                    let id = c.id();
                    let p = json!({"threadId": c.thread, "turnId": turn});
                    let _ = c.r.send(&request(id, "turn/interrupt", p)).await;
                    continue;
                }
                _ = tokio::time::sleep(wait.unwrap_or_default()), if wait.is_some() => {
                    c.r.proc.kill().await;
                    *guard = None;
                    return Try::Done(Ok(usage));
                }
                }
            };
            let interrupted = deadline.is_some();
            let l = match line {
                Ok(Some(l)) => l,
                Ok(None) | Err(_) => {
                    let (code, said) = c.r.ended().await;
                    *guard = None;
                    if interrupted {
                        return Try::Done(Ok(usage));
                    }
                    let said = said_error.unwrap_or(said);
                    let code = code
                        .map(|c| format!(" (exit code {c})"))
                        .unwrap_or_default();
                    return Try::Done(Err(if said.is_empty() {
                        format!(
                            "the codex CLI ended{code} before answering: is it signed in (run {}), \
                             and can it reach the internet through cloak's route (`cloak agent \
                             log --agent code`)?",
                            SPEC.sign_in
                        )
                    } else {
                        format!("the codex CLI ended{code}: {}", explain(&said))
                    }));
                }
            };
            match parse(&l) {
                Some(Msg::Request { id, method, params }) => {
                    self.answer(c, id, &method, &params, &turn, events, cancel)
                        .await;
                }
                Some(Msg::Note { method, params }) => {
                    let ours = params["turn"]["id"]
                        .as_str()
                        .or(params["turnId"].as_str())
                        .is_none_or(|t| turn.is_empty() || t == turn);
                    match method.as_str() {
                        "turn/completed" if ours => {
                            let t = &params["turn"];
                            return Try::Done(match t["status"].as_str() {
                                Some("failed") if !interrupted => {
                                    let e = said_error.unwrap_or_else(|| turn_error(t));
                                    if mentions(&e, &["no rollout", "thread not found"]) {
                                        return Try::Fresh;
                                    }
                                    Err(format!("codex CLI: {}", explain(&e)))
                                }
                                _ => Ok(usage),
                            });
                        }
                        "thread/tokenUsage/updated" if ours => {
                            if let Some(u) = usage_of(&params) {
                                usage.add(&u);
                            }
                        }
                        "error" if params["willRetry"] == true => {
                            let _ = events.send(UiEvent::Notice {
                                text: format!(
                                    "codex: {} (it tries again)",
                                    redact(params["error"]["message"].as_str().unwrap_or(""))
                                ),
                            });
                        }
                        "error" => said_error = Some(turn_error(&params)),
                        "model/rerouted" => {
                            if let Some(m) = params["toModel"].as_str() {
                                *self.in_use.lock().unwrap() = Some(m.to_string());
                            }
                            for e in show(&method, &params, &mut streamed) {
                                let _ = events.send(e);
                            }
                        }
                        _ => {
                            for e in show(&method, &params, &mut streamed) {
                                let _ = events.send(e);
                            }
                        }
                    }
                }
                _ => {}
            }
        }
    }
}

impl Drop for CodexCli {
    fn drop(&mut self) {
        if let Some(h) = &self.home {
            let _ = h.sync_back();
        }
    }
}

#[async_trait::async_trait]
impl External for CodexCli {
    fn name(&self) -> String {
        format!("codex-cli via {}", self.route)
    }

    fn external_id(&self) -> Option<String> {
        Some(self.thread_id()).filter(|t| !t.is_empty())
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
                *self.resume.lock().unwrap() = false;
                self.stop().await;
                let _ = events.send(UiEvent::Notice {
                    text: "The codex CLI no longer has this session's thread: it starts afresh \
                           (cloak-code's copy of the conversation is unchanged)."
                        .into(),
                });
                match self.try_turn(input, events, cancel).await {
                    Try::Done(r) => r,
                    Try::Fresh => Err("the codex CLI couldn't start this session".into()),
                }
            }
        }
    }
}

#[async_trait::async_trait]
impl Cli for CodexCli {
    fn spec(&self) -> &'static Spec {
        &SPEC
    }

    fn session_id(&self) -> String {
        self.thread_id()
    }

    fn model(&self) -> Option<String> {
        CodexCli::model(self)
    }

    fn model_in_use(&self) -> Option<String> {
        CodexCli::model_in_use(self)
    }

    async fn set_model(&self, model: Option<String>) {
        CodexCli::set_model(self, model).await
    }

    async fn stop(&self) {
        CodexCli::stop(self).await
    }

    async fn warm(&self) -> bool {
        CodexCli::warm(self).await
    }

    async fn models(&self) -> Vec<(String, String)> {
        CodexCli::models(self).await
    }
}

/// The models in a `model/list` answer, as (id, note).
pub fn model_list(v: &Value) -> Vec<(String, String)> {
    v["data"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|m| m["hidden"] != true)
        .filter_map(|m| {
            let id = m["model"].as_str().or(m["id"].as_str())?.to_string();
            let mut note = m["displayName"].as_str().unwrap_or("").to_string();
            if m["isDefault"] == true {
                note = if note.is_empty() {
                    "Codex's default".into()
                } else {
                    format!("{note} · Codex's default")
                };
            }
            Some((id, note))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn messages_parse() {
        assert_eq!(
            parse(r#"{"id":3,"result":{"thread":{"id":"thr_1"}}}"#),
            Some(Msg::Response {
                id: 3,
                result: Ok(json!({"thread":{"id":"thr_1"}}))
            })
        );
        assert_eq!(
            parse(r#"{"id":4,"error":{"code":-32600,"message":"no rollout found"}}"#),
            Some(Msg::Response {
                id: 4,
                result: Err("no rollout found".into())
            })
        );
        assert!(matches!(
            parse(r#"{"id":0,"method":"item/fileChange/requestApproval","params":{}}"#),
            Some(Msg::Request { .. })
        ));
        assert!(matches!(
            parse(r#"{"method":"turn/started","params":{"turn":{"id":"t"}}}"#),
            Some(Msg::Note { .. })
        ));
        assert_eq!(parse("not json"), None);
        let v: Value = serde_json::from_str(&request(7, "turn/start", json!({}))).unwrap();
        assert_eq!(
            (v["id"].as_u64(), v["method"].as_str()),
            (Some(7), Some("turn/start"))
        );
        assert!(v.get("jsonrpc").is_none());
    }

    #[test]
    fn approvals_never_widen_codex() {
        let cmd = |network: Option<&str>| {
            let mut p = json!({"threadId":"t","turnId":"u","itemId":"i","command":"ls -la"});
            if let Some(h) = network {
                p["networkApprovalContext"] = json!({"host": h, "protocol": "https"});
            }
            wants("item/commandExecution/requestApproval", &p)
        };
        let w = cmd(None);
        assert_eq!(
            w,
            Wants::Command {
                command: "ls -la".into(),
                network: None
            }
        );
        assert_eq!(reply(&w, Some(&Answer::Yes)).unwrap()["decision"], "accept");
        assert_eq!(
            reply(
                &w,
                Some(&Answer::Always(crate::permissions::Scope::Session))
            )
            .unwrap()["decision"],
            "accept"
        );
        assert_eq!(
            reply(&w, Some(&Answer::No(None))).unwrap()["decision"],
            "decline"
        );
        assert_eq!(reply(&w, None).unwrap()["decision"], "decline");
        // Its own network: never, whatever was said.
        let w = cmd(Some("example.com"));
        assert_eq!(
            reply(&w, Some(&Answer::Yes)).unwrap()["decision"],
            "decline"
        );
        let w = wants("item/fileChange/requestApproval", &json!({}));
        assert_eq!(
            reply(&w, Some(&Answer::Yes)).unwrap()["decision"],
            "decline"
        );
        let w = wants("item/permissions/requestApproval", &json!({}));
        assert_eq!(reply(&w, None).unwrap()["permissions"], json!({}));
        let ours = wants(
            "mcpServer/elicitation/request",
            &json!({"serverName": "cloak"}),
        );
        assert_eq!(reply(&ours, None).unwrap()["action"], "accept");
        let theirs = wants("mcpServer/elicitation/request", &json!({"serverName": "x"}));
        assert_eq!(reply(&theirs, None).unwrap()["action"], "decline");
        assert!(reply(&wants("item/tool/call", &json!({})), None).is_err());
    }

    #[test]
    fn its_settings_turn_its_own_tools_off() {
        let t = config_toml(
            "/bin/cloak-code",
            &["mcp-serve".into(), "--socket".into(), "/s".into()],
        );
        let v: toml::Table = toml::from_str(&t).unwrap();
        assert_eq!(v["features"]["shell_tool"].as_bool(), Some(false));
        assert_eq!(v["features"]["apps"].as_bool(), Some(false));
        assert_eq!(v["web_search"].as_str(), Some("disabled"));
        assert_eq!(v["analytics"]["enabled"].as_bool(), Some(false));
        assert_eq!(v["otel"]["metrics_exporter"].as_str(), Some("none"));
        assert_eq!(v["check_for_update_on_startup"].as_bool(), Some(false));
        assert_eq!(v["cli_auth_credentials_store"].as_str(), Some("file"));
        assert_eq!(v["sandbox_mode"].as_str(), Some("read-only"));
        let s = &v["mcp_servers"]["cloak"];
        assert_eq!(s["command"].as_str(), Some("/bin/cloak-code"));
        assert_eq!(s["args"].as_array().unwrap().len(), 3);
        // --safe-mode: no AGENTS.md either.
        let safe: toml::Table = toml::from_str(&without_project_docs(&t)).unwrap();
        assert_eq!(safe["project_doc_max_bytes"].as_integer(), Some(0));
        assert_eq!(safe["features"]["shell_tool"].as_bool(), Some(false));
        assert!(v.get("project_doc_max_bytes").is_none());
    }

    #[test]
    fn cli_agents_start_only_where_covered() {
        use crate::config::Kind;
        for kind in [Kind::CodexCli, Kind::ClaudeCli, Kind::GeminiCli] {
            assert!(may_start(kind, true, false, "sandboxed").is_ok());
            assert!(may_start(kind, false, true, "job").is_ok());
            let e = may_start(kind, false, false, "sandbox: job only").unwrap_err();
            assert!(
                e.contains("cloak up") && e.contains("--direct-commands"),
                "{e}"
            );
        }
        assert!(may_start(Kind::Openai, false, false, "x").is_ok());
    }

    #[test]
    fn notifications_show() {
        let mut streamed = Vec::new();
        let e = show(
            "item/agentMessage/delta",
            &json!({"itemId":"m1","delta":"Hi"}),
            &mut streamed,
        );
        assert_eq!(e, vec![UiEvent::Text { text: "Hi".into() }]);
        // The whole message isn't shown again.
        let done = json!({"item":{"type":"agentMessage","id":"m1","text":"Hi"}});
        assert!(show("item/completed", &done, &mut streamed).is_empty());
        let other = json!({"item":{"type":"agentMessage","id":"m2","text":"Yo"}});
        assert_eq!(show("item/completed", &other, &mut streamed).len(), 1);
        let e = show(
            "item/reasoning/summaryTextDelta",
            &json!({"delta":"thinking","summaryIndex":0}),
            &mut streamed,
        );
        assert_eq!(
            e,
            vec![UiEvent::Thinking {
                text: "thinking".into()
            }]
        );
        let u = usage_of(&json!({"tokenUsage":{"last":{"inputTokens":100,"cachedInputTokens":60,"outputTokens":7,"reasoningOutputTokens":2,"totalTokens":107},"total":{}}})).unwrap();
        assert_eq!((u.input, u.cache_read, u.output), (40, 60, 7));
        let p = turn_params("t", "hi", Some("gpt-x"), Some(Effort::Max));
        assert_eq!(
            (p["model"].as_str(), p["effort"].as_str()),
            (Some("gpt-x"), Some("xhigh"))
        );
    }

    #[test]
    fn failures_are_explained() {
        let s = explain("unexpected status 401 Unauthorized (unauthorized)");
        assert!(s.contains("isn't signed in") && s.contains("codex"), "{s}");
        let s = explain("You've hit your usage limit (usageLimitExceeded)");
        assert!(s.contains("usage limit is reached"), "{s}");
        let s = explain("stream disconnected before completion: error sending request");
        assert!(
            s.contains("cloak agent log --agent code") && s.contains(TOOL),
            "{s}"
        );
        assert_eq!(explain("something else"), "something else");
        let s = explain("401 with sk-proj-abcdefghijklmnopqrstuvwx");
        assert!(!s.contains("abcdefghijklmnop"), "{s}");
    }

    #[cfg(unix)]
    #[test]
    fn its_home() {
        let d = tempfile::tempdir().unwrap();
        let real = d.path().join("real");
        let codex = real.join(".codex");
        std::fs::create_dir_all(&codex).unwrap();
        std::fs::write(codex.join("auth.json"), b"{\"t\":1}").unwrap();
        std::fs::write(codex.join("config.toml"), b"model = \"mine\"\n").unwrap();
        assert!(signed_in(&codex));
        let h = CodexHome::new(&real, &codex, &d.path().join("shadow"), "x = 1\n", true).unwrap();
        let mine = h.dir.join(".codex");
        // Sessions linked (made if missing), auth.json copied, our config.
        assert_eq!(
            std::fs::read_link(mine.join("sessions")).unwrap(),
            codex.join("sessions")
        );
        assert_eq!(h.writable(), [codex.join("sessions")]);
        assert_eq!(std::fs::read(mine.join("auth.json")).unwrap(), b"{\"t\":1}");
        assert_eq!(
            std::fs::read_to_string(mine.join("config.toml")).unwrap(),
            "x = 1\n"
        );
        // A token refresh goes back.
        std::fs::write(mine.join("auth.json"), b"{\"t\":2}").unwrap();
        assert!(h.sync_back().unwrap());
        assert_eq!(
            std::fs::read(codex.join("auth.json")).unwrap(),
            b"{\"t\":2}"
        );
        // Your own config is untouched.
        assert_eq!(
            std::fs::read_to_string(codex.join("config.toml")).unwrap(),
            "model = \"mine\"\n"
        );
        let e = env(Some(&h.dir));
        assert!(
            e.iter()
                .any(|(k, v)| k == "CODEX_HOME" && Path::new(v) == mine)
        );
    }
}
