//! The `gemini-cli` provider: drives your installed `gemini` command line
//! (Gemini CLI) as the agent, with your own Google sign-in.
//!
//! Each turn is one headless run: the message goes in on stdin (never on
//! the command line, where other programs could read it), the answer
//! comes back as stream-json (`init`, `message`, `tool_use`,
//! `tool_result`, `error`, `result`), and the next turn continues the
//! conversation with `--resume` and the session id from `init`. Esc ends
//! the run; the next turn resumes.
//!
//! Gemini CLI's own tools are excluded in its settings (shell, file
//! edits, reads, web fetch and search, subagents, skills, plan mode),
//! extensions are off
//! (`--extensions none`), and cloak-code's tools are its only MCP server
//! (`cloak`, `cloak-code mcp-serve`), trusted so they run without its own
//! prompt: cloak-code asks for permission itself, and every call goes
//! through cloak-code's permissions, sandbox, taint, secrets and
//! scrubbing. Anything else it tries needs an approval nobody can give in
//! a headless run (`--approval-mode default`), so it is refused.
//!
//! Its settings are cloak-code's alone, never the project's or yours:
//! `HOME` is a private folder for the session ([`GeminiHome`]) holding a
//! generated `~/.gemini/settings.json`, also given as the system settings
//! file (`GEMINI_CLI_SYSTEM_SETTINGS_PATH`, which overrides a project's
//! `.gemini/settings.json`), with folder trust on and the project not
//! trusted (so its settings, `.env` and MCP servers aren't loaded either),
//! no telemetry, usage statistics, update checks or checkpointing. In
//! safe mode the project's `GEMINI.md` isn't read either.
//!
//! The `gemini` process runs sandboxed where there is one, with the
//! project read-only to it and its network only through a proxy of its
//! own (the VPN, or Tor; directly only when you ask), logged as
//! `gemini-cli`. If the sandbox can't keep its network to that proxy, it
//! doesn't start unless you pass `--direct`. Your Google account still
//! identifies you to Google: the route hides only your IP address and
//! location.
//!
//! Its sign-in: copies of `~/.gemini/oauth_creds.json` and
//! `google_accounts.json` (put back after a token refresh), and a link to
//! `~/.gemini/tmp`, where its conversations are kept so they resume.
//! cloak-code never reads or logs the sign-in: it only copies the files
//! for the CLI. Basis: Gemini CLI's documentation and source (headless
//! mode, settings, tool names, folder trust; checked against 0.76); the
//! hosts are inferred from its source.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use serde_json::{Value, json};
use tokio::io::AsyncWriteExt;
use tokio::sync::mpsc::UnboundedSender;
use tokio_util::sync::CancellationToken;

use super::{Cli, Home, Link, Spec, mentions, redact};
use crate::agent::{External, UiEvent};
use crate::model::Usage;
use crate::sandbox::Sandbox;

/// The name its connections are logged under.
pub const TOOL: &str = "gemini-cli";

/// The hosts Gemini CLI needs: the Code Assist API it uses with a Google
/// sign-in, the Gemini API (API-key sign-ins), and the Google sign-in and
/// its token refresh. Inferred from its documentation, not all named
/// there. Its usage statistics host (`play.googleapis.com`) is not among
/// them. Added to the `code` profile's allow list for its connections
/// when that list is set; the deny list still wins. Every connection is
/// in the audit log, as `gemini-cli`.
pub const HOSTS: &[&str] = &[
    "cloudcode-pa.googleapis.com",
    "generativelanguage.googleapis.com",
    "oauth2.googleapis.com",
    "accounts.google.com",
    "www.googleapis.com",
];

/// What the user is told the first time they pick this provider, and in
/// `/model`.
pub const DISCLOSURE: &str = "gemini-cli drives your own installed `gemini` command line with your \
    Google sign-in. Your Google account identifies you to Google whatever the route: cloak's VPN \
    or Tor hides only your IP address and location. On the free tier Google may use your prompts \
    to improve its products; check Google's current terms.";

/// The disclosure in one line, after the first time.
pub const SHORT: &str = "Gemini runs as your own gemini CLI and Google sign-in: your account \
    identifies you to Google; the route hides only your IP address.";

/// The provider, for what the CLI providers share.
pub const SPEC: Spec = Spec {
    tool: TOOL,
    program: "gemini",
    product: "Gemini",
    vendor: "Google",
    account: "Google sign-in",
    env_var: "CLOAK_CODE_GEMINI",
    hosts: HOSTS,
    disclosure: DISCLOSURE,
    short: SHORT,
    sign_in: "`cloak run -- gemini` and pick \"Sign in with Google\"",
};

/// The MCP server name cloak-code's tools appear under.
pub const SERVER: &str = "cloak";

/// Gemini CLI's own tools, excluded: cloak-code's do their work. That's
/// every tool that touches files, commands or the network, runs other
/// agents with tools of their own (`invoke_agent`), reads files on its own
/// (`activate_skill`, `get_internal_docs`), asks the user outside
/// cloak-code (`ask_user`), changes its approval mode (plan mode) or keeps
/// its own task lists (cloak-code has todos). What's left only reports
/// progress (`update_topic`, `complete_task`) or reads the resources of
/// the one MCP server it has, cloak-code's.
pub const BUILTIN_TOOLS: &[&str] = &[
    "run_shell_command",
    "write_file",
    "replace",
    "read_file",
    "read_many_files",
    "list_directory",
    "glob",
    "grep_search",
    // grep_search's old name, still an alias (and the name in older
    // versions).
    "search_file_content",
    "web_fetch",
    "google_web_search",
    "write_todos",
    "ask_user",
    "enter_plan_mode",
    "exit_plan_mode",
    "activate_skill",
    "get_internal_docs",
    "invoke_agent",
    "tracker_create_task",
    "tracker_update_task",
    "tracker_get_task",
    "tracker_list_tasks",
    "tracker_add_dependency",
    "tracker_visualize",
];

/// What Gemini is told about its tools (a context file in its home).
pub const INSTRUCTIONS: &str = "You are running inside cloak-code. Your tools are the `cloak` MCP \
    server's (read, edit, write, shell and the rest): use them for all file and command work. \
    Gemini CLI's own tools are turned off here. The cloak tools run in cloak-code's sandbox, and \
    cloak-code asks the user for permission itself; if a call is refused, ask the user how to \
    proceed. Secrets are used by reference: write $CLOAK_SECRET_NAME in a shell command; their \
    values never appear in results.";

/// Finds the `gemini` program: `CLOAK_CODE_GEMINI`, then the configured
/// path, then `PATH`.
pub fn find(configured: Option<&Path>) -> Result<PathBuf, String> {
    super::find(&SPEC, configured)
}

/// Your Gemini CLI folder: `~/.gemini` under `home`.
pub fn real_gemini_home(home: &Path) -> PathBuf {
    home.join(".gemini")
}

/// Whether there's a Google sign-in cloak-code can pass on to it.
pub fn signed_in(gemini_home: &Path) -> bool {
    gemini_home.join("oauth_creds.json").is_file()
}

/// Environment for Gemini CLI, besides the sandbox's (the proxy,
/// `PATH`...): its home, its settings as the system's, Node's proxy
/// support, no sandbox, update check or telemetry of its own, and the
/// workspace untrusted even if your environment says otherwise
/// (`GEMINI_CLI_TRUST_WORKSPACE`).
pub fn env(home: Option<&Path>) -> Vec<(String, String)> {
    let mut v: Vec<(String, String)> = [
        ("NODE_USE_ENV_PROXY", "1"),
        // cloak-code's sandbox, not its Docker or Seatbelt one.
        ("GEMINI_SANDBOX", "false"),
        ("GEMINI_TELEMETRY_ENABLED", "false"),
        ("NO_BROWSER", "true"),
        ("GEMINI_CLI_TRUST_WORKSPACE", "false"),
    ]
    .iter()
    .map(|(k, v)| (k.to_string(), v.to_string()))
    .collect();
    if let Some(h) = home {
        v.push(("HOME".into(), h.to_string_lossy().into_owned()));
        let settings = h.join(".gemini/settings.json");
        v.push((
            "GEMINI_CLI_SYSTEM_SETTINGS_PATH".into(),
            settings.to_string_lossy().into_owned(),
        ));
    }
    v
}

/// The context file name it reads: `GEMINI.md`, or in safe mode a name
/// made up for the session, which no project has (so only cloak-code's
/// instructions, in its home, are read).
pub fn context_name(safe_mode: bool) -> String {
    if safe_mode {
        format!("cloak-code-{:016x}.md", rand::random::<u64>())
    } else {
        "GEMINI.md".into()
    }
}

/// The `settings.json` Gemini CLI runs with: its own tools excluded, no
/// telemetry, usage statistics, updates or checkpointing, folder trust on
/// (the project isn't trusted: its settings, `.env` and MCP servers
/// aren't loaded), hooks off, the Google sign-in, and cloak-code's tools
/// as the only MCP server, `cloak` (`command` with `args`), trusted. `context`: the
/// context file name ([`context_name`]).
pub fn settings_json(command: &str, args: &[String], context: &str) -> String {
    let v = json!({
        "general": {
            "enableAutoUpdate": false,
            "enableAutoUpdateNotification": false,
            "checkpointing": {"enabled": false},
        },
        "privacy": {"usageStatisticsEnabled": false},
        "telemetry": {"enabled": false, "logPrompts": false},
        "security": {
            "auth": {"selectedType": "oauth-personal"},
            "folderTrust": {"enabled": true},
        },
        "tools": {
            "sandbox": false,
            "exclude": BUILTIN_TOOLS,
        },
        "context": {"fileName": [context]},
        "hooksConfig": {"enabled": false},
        "hooks": {},
        "mcp": {"allowed": [SERVER]},
        "mcpServers": {SERVER: {
            "command": command,
            "args": args,
            "trust": true,
            "timeout": 600_000,
        }},
    });
    serde_json::to_string_pretty(&v).unwrap_or_default()
}

/// What of your home Gemini CLI sees through its own.
const LINKED: &[&str] = &[".gitconfig", ".config/git"];

/// The sign-in files it refreshes (copied in, put back).
const SIGN_IN: &[&str] = &["oauth_creds.json", "google_accounts.json"];

/// Gemini CLI's home for a session ([`Home`]): a private folder (its
/// `HOME`) with `.gemini` holding the generated settings, the project
/// marked untrusted, cloak-code's instructions as its context file,
/// copies of your sign-in and a link to your `tmp` folder (its
/// conversations; with `--ephemeral` a folder of its own instead). Nothing
/// else of `~/.gemini` (your settings, `GEMINI.md`, extensions) is there.
pub struct GeminiHome(Home);

impl GeminiHome {
    /// Makes it in `dir`, for your home `real` and your Gemini folder
    /// `gemini`, with these settings, the folders in `untrusted` marked
    /// untrusted, its context file named `context`. `transcripts`: its
    /// conversations go to your `~/.gemini/tmp` (so they resume later);
    /// otherwise they stay in `dir`, removed with it.
    pub fn new(
        real: &Path,
        gemini: &Path,
        dir: &Path,
        settings: &str,
        untrusted: &[&Path],
        context: &str,
        transcripts: bool,
    ) -> Result<GeminiHome, String> {
        crate::external::private_dir(dir)?;
        crate::external::private_dir(&dir.join(".gemini"))?;
        let mut links = Vec::new();
        if transcripts {
            // Kept where your own Gemini CLI keeps them, so they resume.
            let tmp = gemini.join("tmp");
            if gemini.is_dir() && !tmp.exists() {
                crate::external::private_dir(&tmp)?;
            }
            links.push(Link {
                real: tmp,
                at: ".gemini/tmp".into(),
                writable: true,
            });
        } else {
            crate::external::private_dir(&dir.join(".gemini/tmp"))?;
        }
        links.extend(LINKED.iter().map(|n| Link {
            real: real.join(n),
            at: n.into(),
            writable: false,
        }));
        let copies = SIGN_IN
            .iter()
            .map(|n| (gemini.join(n), PathBuf::from(".gemini").join(n)))
            .collect();
        let home = Home::new(dir, links, copies)?;
        let g = dir.join(".gemini");
        super::write_private(&g.join("settings.json"), settings.as_bytes())?;
        let trust: serde_json::Map<String, Value> = untrusted
            .iter()
            .map(|p| (p.to_string_lossy().into_owned(), json!("DO_NOT_TRUST")))
            .collect();
        let trust = Value::Object(trust);
        super::write_private(&g.join("trustedFolders.json"), trust.to_string().as_bytes())?;
        super::write_private(&g.join(context), INSTRUCTIONS.as_bytes())?;
        Ok(GeminiHome(home))
    }
}

impl std::ops::Deref for GeminiHome {
    type Target = Home;
    fn deref(&self) -> &Home {
        &self.0
    }
}

/// Turns what Gemini CLI said when it failed into what to do about it.
pub fn explain(said: &str) -> String {
    let said = redact(said.trim());
    let any = |ws: &[&str]| mentions(&said, ws);
    if any(&[
        "auth method",
        "login required",
        "not signed in",
        "unauthenticated",
        "invalid_grant",
        "oauth",
        "401",
        "please sign in",
    ]) {
        return format!(
            "the gemini CLI isn't signed in ({said}). Sign in yourself: run {} (or plain `gemini`, \
             which connects directly), then start cloak-code again.",
            SPEC.sign_in
        );
    }
    if any(&[
        "quota",
        "resource_exhausted",
        "rate limit",
        "429",
        "too many requests",
    ]) {
        return format!(
            "your Gemini quota is used up for now ({said}): wait until it resets, or pick another \
             provider with --llm."
        );
    }
    if any(&["overloaded", "unavailable", "503"]) {
        return format!("Google's servers are busy ({said}): try again in a moment.");
    }
    if any(&[
        "econnrefused",
        "enotfound",
        "eai_again",
        "econnreset",
        "etimedout",
        "fetch failed",
        "network",
        "proxy",
        "407",
        "403",
    ]) {
        return format!(
            "the gemini CLI couldn't reach Google through cloak's route ({said}). `cloak agent log \
             --agent code` shows its connections (as {TOOL}) and any it was refused; `cloak \
             doctor` checks the route."
        );
    }
    said
}

/// Whether what it said means the session to resume isn't there.
pub fn lost_session(said: &str) -> bool {
    let s = said.to_ascii_lowercase();
    s.contains("session") && (s.contains("not found") || s.contains("invalid session"))
        || s.contains("no previous sessions")
}

/// How to start it.
#[derive(Clone, Debug)]
pub struct Options {
    /// The program.
    pub exe: PathBuf,
    /// `--model`, if set.
    pub model: Option<String>,
    /// The project.
    pub cwd: PathBuf,
    /// Environment for it (on top of the sandbox's and [`env()`]).
    pub env: Vec<(String, String)>,
}

/// The arguments for a run: `resume` continues that session. The message
/// isn't among them: it goes on stdin. The model and the session id are
/// joined to their flags (`--model=M`), so neither can be read as a flag
/// of its own (a model named `--yolo` in a project's settings, say).
pub fn args(model: Option<&str>, resume: Option<&str>) -> Vec<String> {
    let mut a: Vec<String> = [
        "--output-format",
        "stream-json",
        "--approval-mode",
        "default",
        "--extensions",
        "none",
        "--allowed-mcp-server-names",
        SERVER,
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    if let Some(m) = model {
        a.push(format!("--model={m}"));
    }
    if let Some(id) = resume.filter(|id| !id.is_empty()) {
        a.push(format!("--resume={id}"));
    }
    a
}

/// The value given as `--flag=value` in `args`, if any.
pub fn arg_value<'a>(args: &'a [String], flag: &str) -> Option<&'a str> {
    let prefix = format!("{flag}=");
    args.iter().find_map(|a| a.strip_prefix(&prefix))
}

/// What one line of its output means.
#[derive(Debug, PartialEq)]
pub enum Line {
    /// Show these.
    Show(Vec<UiEvent>),
    /// Its session id and model (`init`).
    Init {
        /// The session id.
        session: Option<String>,
        /// The model.
        model: Option<String>,
    },
    /// An error it reported (`error` with severity `error`).
    Error(String),
    /// The run's end: usage, and what went wrong if it did.
    Result {
        /// Tokens.
        usage: Usage,
        /// What went wrong, if it did.
        error: Option<String>,
    },
    /// Nothing to do.
    Skip,
}

/// Reads one line of stream-json.
pub fn parse_line(line: &str) -> Line {
    let Ok(v) = serde_json::from_str::<Value>(line) else {
        return Line::Skip;
    };
    let s = |k: &str| v[k].as_str().filter(|s| !s.is_empty()).map(str::to_string);
    match v["type"].as_str().unwrap_or("") {
        "init" => Line::Init {
            session: s("session_id"),
            model: s("model"),
        },
        "message" if v["role"] == "assistant" => match v["content"].as_str() {
            Some(t) if !t.is_empty() => Line::Show(vec![UiEvent::Text { text: t.into() }]),
            _ => Line::Skip,
        },
        "tool_use" => {
            let name = v["tool_name"].as_str().unwrap_or_default();
            if BUILTIN_TOOLS.contains(&name) {
                Line::Show(vec![UiEvent::Notice {
                    text: format!(
                        "The gemini CLI tried its own {name} tool: it's off in cloak-code (its \
                         work goes through cloak-code's tools)."
                    ),
                }])
            } else {
                Line::Skip
            }
        }
        "error" if v["severity"] != "warning" => {
            Line::Error(s("message").unwrap_or_else(|| "an error".into()))
        }
        "result" => {
            let st = &v["stats"];
            let n = |k: &str| st[k].as_u64().unwrap_or(0);
            let cached = n("cached");
            let error = (v["status"] != "success").then(|| {
                v["error"]["message"]
                    .as_str()
                    .map(str::to_string)
                    .unwrap_or_else(|| "the gemini CLI reported an error".into())
            });
            Line::Result {
                usage: Usage {
                    input: n("input_tokens").saturating_sub(cached),
                    output: n("output_tokens"),
                    cache_read: cached,
                    cache_write: 0,
                },
                error,
            }
        }
        _ => Line::Skip,
    }
}

/// How one try at a turn ended.
enum Try {
    Done(Result<Usage, String>),
    /// The session to resume wasn't there: start it afresh.
    Fresh,
}

/// The provider.
pub struct GeminiCli {
    options: Options,
    sandbox: Arc<Sandbox>,
    route: String,
    /// Its session id (empty until the first run says it).
    session: std::sync::Mutex<String>,
    home: Option<GeminiHome>,
    model: std::sync::Mutex<Option<String>>,
    in_use: std::sync::Mutex<Option<String>>,
    /// One turn at a time.
    turn: tokio::sync::Mutex<()>,
}

impl GeminiCli {
    /// A provider for a session. `session`: the id of an earlier Gemini
    /// CLI session to resume.
    pub fn new(
        options: Options,
        sandbox: Arc<Sandbox>,
        route: String,
        session: Option<String>,
        home: Option<GeminiHome>,
    ) -> GeminiCli {
        GeminiCli {
            model: std::sync::Mutex::new(options.model.clone()),
            in_use: std::sync::Mutex::new(options.model.clone()),
            session: std::sync::Mutex::new(session.unwrap_or_default()),
            options,
            sandbox,
            route,
            home,
            turn: tokio::sync::Mutex::new(()),
        }
    }

    /// Its session id (empty before the first run).
    pub fn session_id(&self) -> String {
        self.session.lock().unwrap().clone()
    }

    async fn try_turn(
        &self,
        input: &str,
        events: &UnboundedSender<UiEvent>,
        cancel: &CancellationToken,
    ) -> Try {
        if let Some(h) = &self.home {
            let _ = h.sync_back();
            if let Err(e) = h.copy_in() {
                return Try::Done(Err(e));
            }
        }
        let model = self.model.lock().unwrap().clone();
        let session = self.session_id();
        let mut argv = vec![self.options.exe.to_string_lossy().into_owned()];
        argv.extend(args(model.as_deref(), Some(&session)));
        let mut env = env(self.home.as_ref().map(|h| h.dir.as_path()));
        env.extend(self.options.env.iter().cloned());
        let r = match super::spawn(&SPEC, &self.sandbox, &argv, &self.options.cwd, &env) {
            Ok(r) => r,
            Err(e) => return Try::Done(Err(e)),
        };
        let super::Running {
            mut proc,
            mut stdin,
            mut stdout,
            last_err,
        } = r;
        // The message on stdin, then end of input: a headless run.
        let wrote = async {
            stdin.write_all(input.as_bytes()).await?;
            stdin.flush().await
        }
        .await;
        drop(stdin);
        if let Err(e) = wrote {
            proc.kill().await;
            return Try::Done(Err(format!("the gemini CLI stopped: {e}")));
        }
        let mut said_error: Option<String> = None;
        let result = loop {
            let line = tokio::select! {
                l = stdout.next_line() => l,
                _ = cancel.cancelled() => {
                    // Its run ends; the next turn resumes the session.
                    proc.kill().await;
                    break Try::Done(Ok(Usage::default()));
                }
            };
            match line {
                Ok(Some(l)) => match parse_line(&l) {
                    Line::Show(es) => {
                        for e in es {
                            let _ = events.send(e);
                        }
                    }
                    Line::Init { session, model } => {
                        if let Some(id) = session {
                            *self.session.lock().unwrap() = id;
                        }
                        if let Some(m) = model {
                            *self.in_use.lock().unwrap() = Some(m);
                        }
                    }
                    Line::Error(e) => said_error = Some(e),
                    Line::Result { usage, error } => {
                        break match error {
                            Some(e) if !session.is_empty() && lost_session(&e) => Try::Fresh,
                            Some(e) => Try::Done(Err(format!("gemini CLI: {}", explain(&e)))),
                            None => Try::Done(Ok(usage)),
                        };
                    }
                    Line::Skip => {}
                },
                Ok(None) | Err(_) => {
                    let status = proc.child.wait().await.ok();
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    let said = last_err.lock().unwrap().clone();
                    if !session.is_empty() && lost_session(&said) {
                        break Try::Fresh;
                    }
                    let said = said_error.take().unwrap_or(said);
                    let code = status
                        .and_then(|s| s.code())
                        .map(|c| format!(" (exit code {c})"))
                        .unwrap_or_default();
                    break Try::Done(Err(if said.is_empty() {
                        format!(
                            "the gemini CLI ended{code} before answering: is it signed in (run {} \
                             once), and can it reach the internet through cloak's route (`cloak \
                             agent log --agent code`)?",
                            SPEC.sign_in
                        )
                    } else {
                        format!("the gemini CLI ended{code}: {}", explain(&said))
                    }));
                }
            }
        };
        proc.kill().await;
        if let Some(h) = &self.home {
            let _ = h.sync_back();
        }
        result
    }
}

impl Drop for GeminiCli {
    fn drop(&mut self) {
        if let Some(h) = &self.home {
            let _ = h.sync_back();
        }
    }
}

#[async_trait::async_trait]
impl External for GeminiCli {
    fn name(&self) -> String {
        format!("gemini-cli via {}", self.route)
    }

    fn external_id(&self) -> Option<String> {
        Some(self.session_id()).filter(|s| !s.is_empty())
    }

    async fn turn(
        &self,
        input: &str,
        events: &UnboundedSender<UiEvent>,
        cancel: &CancellationToken,
    ) -> Result<Usage, String> {
        let _one = self.turn.lock().await;
        match self.try_turn(input, events, cancel).await {
            Try::Done(r) => r,
            Try::Fresh => {
                self.session.lock().unwrap().clear();
                let _ = events.send(UiEvent::Notice {
                    text: "The gemini CLI no longer has this session's history: it starts afresh \
                           (cloak-code's copy of the conversation is unchanged)."
                        .into(),
                });
                match self.try_turn(input, events, cancel).await {
                    Try::Done(r) => r,
                    Try::Fresh => Err("the gemini CLI couldn't start this session".into()),
                }
            }
        }
    }
}

#[async_trait::async_trait]
impl Cli for GeminiCli {
    fn spec(&self) -> &'static Spec {
        &SPEC
    }

    fn session_id(&self) -> String {
        GeminiCli::session_id(self)
    }

    fn model(&self) -> Option<String> {
        self.model.lock().unwrap().clone()
    }

    fn model_in_use(&self) -> Option<String> {
        self.in_use.lock().unwrap().clone()
    }

    /// The next run asks for it; the session carries on.
    async fn set_model(&self, model: Option<String>) {
        *self.model.lock().unwrap() = model.clone();
        *self.in_use.lock().unwrap() = model;
    }

    /// Nothing runs between turns.
    async fn stop(&self) {
        if let Some(h) = &self.home {
            let _ = h.sync_back();
        }
    }

    /// It can't start without a message (each run is one), so the model
    /// is known before the first only when one is set.
    async fn warm(&self) -> bool {
        self.model_in_use().is_some()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn arguments_keep_the_message_off_the_command_line() {
        let a = args(Some("gemini-2.5-pro"), None);
        let at =
            |a: &[String], flag: &str| a[a.iter().position(|x| x == flag).unwrap() + 1].clone();
        assert_eq!(at(&a, "--output-format"), "stream-json");
        assert_eq!(at(&a, "--approval-mode"), "default");
        assert_eq!(at(&a, "--extensions"), "none");
        assert_eq!(at(&a, "--allowed-mcp-server-names"), "cloak");
        assert_eq!(arg_value(&a, "--model"), Some("gemini-2.5-pro"));
        assert!(
            !a.iter()
                .any(|x| x == "-p" || x == "--prompt" || x == "--yolo")
        );
        assert_eq!(arg_value(&a, "--resume"), None);
        let a = args(None, Some("s-1"));
        assert_eq!(arg_value(&a, "--resume"), Some("s-1"));
        assert_eq!(arg_value(&args(None, Some("")), "--resume"), None);
        // A model named like a flag stays the model's name.
        let a = args(Some("--yolo"), Some("--approval-mode=yolo"));
        assert!(!a.iter().any(|x| x == "--yolo"), "{a:?}");
        assert_eq!(arg_value(&a, "--model"), Some("--yolo"));
    }

    #[test]
    fn settings_turn_its_own_paths_off() {
        let s = settings_json("/bin/cloak-code", &["mcp-serve".into()], "GEMINI.md");
        let v: Value = serde_json::from_str(&s).unwrap();
        assert_eq!(v["privacy"]["usageStatisticsEnabled"], false);
        assert_eq!(v["telemetry"]["enabled"], false);
        assert_eq!(v["general"]["enableAutoUpdate"], false);
        assert_eq!(v["general"]["enableAutoUpdateNotification"], false);
        assert!(
            v["general"].get("disableAutoUpdate").is_none(),
            "deprecated"
        );
        assert!(
            v["tools"].get("autoAccept").is_none(),
            "removed from Gemini CLI"
        );
        assert_eq!(v["security"]["folderTrust"]["enabled"], true);
        assert_eq!(v["tools"]["sandbox"], false);
        for t in BUILTIN_TOOLS {
            assert!(
                v["tools"]["exclude"]
                    .as_array()
                    .unwrap()
                    .contains(&json!(t))
            );
        }
        for t in ["grep_search", "invoke_agent", "activate_skill", "ask_user"] {
            assert!(BUILTIN_TOOLS.contains(&t), "{t}");
        }
        assert!(
            !BUILTIN_TOOLS.contains(&"save_memory"),
            "no such tool any more"
        );
        let servers: Vec<&String> = v["mcpServers"].as_object().unwrap().keys().collect();
        assert_eq!(servers, ["cloak"]);
        assert_eq!(v["mcpServers"]["cloak"]["trust"], true);
        assert_eq!(v["mcp"]["allowed"], json!(["cloak"]));
        // Safe mode: a context file no project has.
        let n = context_name(true);
        assert!(n.starts_with("cloak-code-") && n != context_name(true));
        assert_eq!(context_name(false), "GEMINI.md");
    }

    #[test]
    fn lines() {
        assert_eq!(
            parse_line(
                r#"{"type":"init","timestamp":"t","session_id":"s1","model":"gemini-2.5-pro"}"#
            ),
            Line::Init {
                session: Some("s1".into()),
                model: Some("gemini-2.5-pro".into())
            }
        );
        assert_eq!(
            parse_line(r#"{"type":"message","role":"assistant","content":"Hi","delta":true}"#),
            Line::Show(vec![UiEvent::Text { text: "Hi".into() }])
        );
        // Its own echo of the prompt isn't shown.
        assert_eq!(
            parse_line(r#"{"type":"message","role":"user","content":"secret prompt"}"#),
            Line::Skip
        );
        assert!(matches!(
            parse_line(
                r#"{"type":"tool_use","tool_name":"run_shell_command","tool_id":"1","parameters":{}}"#
            ),
            Line::Show(_)
        ));
        assert_eq!(
            parse_line(r#"{"type":"tool_use","tool_name":"write","tool_id":"2","parameters":{}}"#),
            Line::Skip
        );
        assert_eq!(
            parse_line(r#"{"type":"error","severity":"warning","message":"slow"}"#),
            Line::Skip
        );
        assert_eq!(
            parse_line(r#"{"type":"error","severity":"error","message":"boom"}"#),
            Line::Error("boom".into())
        );
        match parse_line(
            r#"{"type":"result","status":"success","stats":{"total_tokens":30,"input_tokens":20,"output_tokens":10,"cached":5}}"#,
        ) {
            Line::Result { usage, error } => {
                assert_eq!((usage.input, usage.output, usage.cache_read), (15, 10, 5));
                assert!(error.is_none());
            }
            other => panic!("{other:?}"),
        }
        match parse_line(
            r#"{"type":"result","status":"error","error":{"type":"FatalAuthenticationError","message":"Please set an Auth method"}}"#,
        ) {
            Line::Result { error, .. } => {
                assert_eq!(error.as_deref(), Some("Please set an Auth method"))
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(parse_line("not json"), Line::Skip);
    }

    #[test]
    fn environment() {
        let e = env(Some(Path::new("/run/x/home")));
        let get = |k: &str| e.iter().find(|(n, _)| n == k).map(|(_, v)| v.as_str());
        assert_eq!(get("HOME"), Some("/run/x/home"));
        assert_eq!(
            get("GEMINI_CLI_SYSTEM_SETTINGS_PATH")
                .map(|v| v.replace('\\', "/"))
                .as_deref(),
            Some("/run/x/home/.gemini/settings.json")
        );
        assert_eq!(get("NODE_USE_ENV_PROXY"), Some("1"));
        assert_eq!(get("GEMINI_SANDBOX"), Some("false"));
        assert_eq!(get("GEMINI_CLI_TRUST_WORKSPACE"), Some("false"));
        // No credentials of any kind are passed on.
        assert!(
            e.iter()
                .all(|(k, _)| !k.contains("KEY") && !k.contains("TOKEN"))
        );
    }

    #[test]
    fn failures_are_explained() {
        let s = explain("Please set an Auth method in your settings.json");
        assert!(
            s.contains("isn't signed in") && s.contains("cloak run -- gemini"),
            "{s}"
        );
        let s = explain("[API Error: 429 RESOURCE_EXHAUSTED: Quota exceeded]");
        assert!(s.contains("quota is used up"), "{s}");
        let s = explain("request to https://x failed, reason: connect ECONNREFUSED");
        assert!(s.contains("cloak agent log --agent code"), "{s}");
        let s = explain("401 Bearer ya29.abcdefghijk");
        assert!(!s.contains("ya29.abcdefghijk"), "{s}");
        assert_eq!(explain("something else"), "something else");
        assert!(lost_session(
            "Error resuming session: Invalid session identifier \"x\""
        ));
        assert!(lost_session("No previous sessions found for this project."));
        assert!(!lost_session("Quota exceeded"));
    }

    #[cfg(unix)]
    #[test]
    fn its_home() {
        let d = tempfile::tempdir().unwrap();
        let real = d.path().join("real");
        let g = real.join(".gemini");
        std::fs::create_dir_all(&g).unwrap();
        std::fs::write(g.join("oauth_creds.json"), b"{\"t\":1}").unwrap();
        std::fs::write(g.join("settings.json"), b"{\"mcpServers\":{\"mine\":{}}}").unwrap();
        std::fs::write(g.join("GEMINI.md"), b"my notes").unwrap();
        let project = d.path().join("p");
        let h = GeminiHome::new(
            &real,
            &g,
            &d.path().join("shadow"),
            "{\"ours\":true}",
            &[project.as_path()],
            "GEMINI.md",
            true,
        )
        .unwrap();
        let shadow = h.dir.join(".gemini");
        // Ours, not yours.
        assert_eq!(
            std::fs::read(shadow.join("settings.json")).unwrap(),
            b"{\"ours\":true}"
        );
        assert_eq!(
            std::fs::read_to_string(shadow.join("GEMINI.md")).unwrap(),
            INSTRUCTIONS
        );
        let trust: Value =
            serde_json::from_slice(&std::fs::read(shadow.join("trustedFolders.json")).unwrap())
                .unwrap();
        assert_eq!(trust[project.to_string_lossy().as_ref()], "DO_NOT_TRUST");
        // The sign-in copied, its conversations linked, writable.
        assert_eq!(
            std::fs::read(shadow.join("oauth_creds.json")).unwrap(),
            b"{\"t\":1}"
        );
        assert_eq!(
            std::fs::read_link(shadow.join("tmp")).unwrap(),
            g.join("tmp")
        );
        assert_eq!(h.writable(), [g.join("tmp")]);
        // A refreshed token goes back.
        std::fs::write(shadow.join("oauth_creds.json"), b"{\"t\":2}").unwrap();
        assert!(h.sync_back().unwrap());
        assert_eq!(
            std::fs::read(g.join("oauth_creds.json")).unwrap(),
            b"{\"t\":2}"
        );
        // Your settings are untouched.
        assert_eq!(
            std::fs::read(g.join("settings.json")).unwrap(),
            b"{\"mcpServers\":{\"mine\":{}}}"
        );
        // Ephemeral: nothing of your home is writable; its conversations
        // stay in its own folder.
        let h2 = GeminiHome::new(
            &real,
            &g,
            &d.path().join("shadow2"),
            "{}",
            &[project.as_path()],
            "GEMINI.md",
            false,
        )
        .unwrap();
        assert!(h2.writable().is_empty());
        let tmp2 = h2.dir.join(".gemini/tmp");
        assert!(tmp2.is_dir() && !std::fs::symlink_metadata(&tmp2).unwrap().is_symlink());
    }

    #[test]
    fn hooks_off() {
        let v: Value = serde_json::from_str(&settings_json("c", &[], "GEMINI.md")).unwrap();
        assert_eq!(v["hooksConfig"]["enabled"], false);
        assert_eq!(v["hooks"], json!({}));
    }
}
