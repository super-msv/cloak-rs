//! The command line: `cloak-code`, and `cloak code` in cloak.

use std::ffi::OsString;
use std::io::{IsTerminal, Read};
use std::path::PathBuf;

use clap::{Parser, Subcommand};
use cloak_reqwest::cli::{TorArgs, VpnArgs};
use cloak_reqwest::safe;

use crate::headless::{self, Format, InputFormat};
use crate::limits::{Compact, Limits};
use crate::model::Effort;
use crate::permissions::Mode;
use crate::secrets::{self, Secrets};
use crate::session::{Store, ago, parse_age};
use crate::setup::{self, Resume};

/// A coding agent in your terminal, private by default: cloud models
/// through your VPN or Tor, local models directly, commands sandboxed,
/// API keys and sessions encrypted in cloak's vault.
#[derive(Parser)]
#[command(
    name = "cloak-code",
    version,
    args_conflicts_with_subcommands = true,
    after_help = "Examples:\n  cloak-code                         start in this folder\n  cloak-code -c                      continue the last session here\n  cloak-code -r                      pick a session to continue\n  cloak-code -c --fork               continue in a copy of the last one\n  cloak-code --ephemeral             leave nothing on disk\n  cloak-code -p \"explain src/main.rs\" one answer, then exit\n  cloak-code --llm anthropic         use another model provider\n  cloak-code login anthropic         save an API key (encrypted)\n\nSettings: ~/.config/cloak/code.toml (see `cloak-code config-example`)."
)]
pub struct Cli {
    #[command(subcommand)]
    command: Option<Command>,

    /// What to ask (with -p, or to start the session with).
    prompt: Vec<String>,

    /// Print one answer and exit (no questions: anything that would ask
    /// is refused). The prompt comes from the arguments, or stdin.
    #[arg(short, long)]
    print: bool,

    /// With -p: text, json (one object at the end) or stream-json (an
    /// object per event).
    #[arg(long, value_enum, default_value = "text")]
    output_format: Format,

    /// Continue the last session in this folder.
    #[arg(short = 'c', long = "continue")]
    continue_: bool,

    /// Continue a session by id, or the start of one (see `cloak-code
    /// sessions`). With no id, pick one from a list you can filter by
    /// typing.
    #[arg(short, long, value_name = "ID", num_args = 0..=1, default_missing_value = "")]
    resume: Option<String>,

    /// With -c or -r: carry on in a copy of the session (a new id, its own
    /// checkpoints), leaving the original as it was.
    #[arg(long)]
    fork: bool,

    /// A name for the session, shown in `/resume` and `sessions` (instead
    /// of its first message).
    #[arg(short = 'n', long, value_name = "NAME")]
    name: Option<String>,

    /// Write nothing to disk: no saved session, no checkpoints, no prompt
    /// history, no audit records (they stay in memory, for this run).
    #[arg(long)]
    ephemeral: bool,

    /// The model provider (from code.toml, or built in: ollama, lmstudio,
    /// llamacpp, vllm, openrouter, openai, anthropic, gemini, bedrock,
    /// claude-cli, codex-cli, gemini-cli).
    /// (`--provider` is the VPN's.)
    #[arg(long, value_name = "PROVIDER", env = "CLOAK_CODE_PROVIDER")]
    llm: Option<String>,

    /// The model.
    #[arg(short, long, env = "CLOAK_CODE_MODEL")]
    model: Option<String>,

    /// Thinking effort: low, medium, high, xhigh, max.
    #[arg(long, value_parser = parse_effort)]
    effort: Option<Effort>,

    /// Permission mode: ask, accept-edits, auto, plan.
    #[arg(long, value_parser = parse_mode)]
    mode: Option<Mode>,

    /// Connect to cloud models directly instead of through the VPN or
    /// Tor: the provider then sees your IP address.
    #[arg(
        long,
        env = "CLOAK_CODE_DIRECT",
        value_parser = clap::builder::FalseyValueParser::new()
    )]
    direct: bool,

    /// Run commands without the sandbox. They still get cloak's proxy and
    /// a clean environment, but nothing keeps them to the proxy, so they
    /// don't run unless the system-wide cloak VPN is on or you add
    /// --direct-commands.
    #[arg(long)]
    no_sandbox: bool,

    /// Where the sandbox can't keep commands' network to cloak's proxy
    /// (Windows, Linux without user namespaces and Landlock 4,
    /// --no-sandbox), run commands, hooks, the status line and CLI agents
    /// anyway: they may connect directly, from your IP address. Not needed
    /// while the system-wide cloak VPN is on.
    #[arg(
        long,
        env = "CLOAK_CODE_DIRECT_COMMANDS",
        value_parser = clap::builder::FalseyValueParser::new()
    )]
    direct_commands: bool,

    /// Computer use: the model sees a screen and drives its mouse and
    /// keyboard. `sandbox` (the default): a virtual desktop of its own
    /// (Linux, with Xvfb or Xephyr), its apps sandboxed and their traffic
    /// through cloak; `browser`: the private headless browser only;
    /// `desktop`: your own screen (asks first, as every screenshot goes to
    /// the model's provider); `off`. See [computer] in code.toml.
    #[arg(
        long,
        value_name = "WHERE",
        num_args = 0..=1,
        default_missing_value = "sandbox",
        value_parser = ["sandbox", "browser", "desktop", "off"]
    )]
    computer: Option<String>,

    /// Work in a git worktree of its own: `.cloak/worktrees/NAME`, on a
    /// new branch `worktree-NAME` from the current commit (NAME: a new
    /// one if not given; an existing worktree of that name is carried on
    /// in). At the end, one with no changes is removed; with changes,
    /// you're asked whether to keep it (with -p, it's kept).
    #[arg(short = 'w', long, value_name = "NAME", num_args = 0..=1, default_missing_value = "")]
    worktree: Option<String>,

    /// Another working folder, read and written like the project
    /// (reads elsewhere outside the project ask). Repeat for more.
    #[arg(long = "add-dir", value_name = "DIR")]
    add_dir: Vec<PathBuf>,

    /// A scripted model instead of a real one: `echo`, or a JSON script
    /// file (for tests and demos).
    #[arg(long, value_name = "SCRIPT")]
    fake_model: Option<String>,

    /// Start the session in the background and return at once: it keeps
    /// running when this terminal closes, and its questions wait for you
    /// (`ps`, `attach ID`, `agents`). A prompt starting with `&` does the
    /// same.
    #[arg(long)]
    bg: bool,

    /// Run as a background session's host (the daemon starts it so).
    #[arg(long, hide = true)]
    bg_host: bool,

    #[command(flatten)]
    run: RunArgs,

    #[command(flatten)]
    vpn: VpnArgs,

    #[command(flatten)]
    tor: TorArgs,
}

/// Flags for scripts and other programs driving cloak-code (Claude
/// Code's, mostly, with cloak's own limits).
#[derive(clap::Args, Default)]
struct RunArgs {
    /// With -p: text (one prompt), or stream-json (user messages as JSON
    /// lines on stdin, a turn each; needs --output-format stream-json).
    #[arg(long, value_enum, default_value = "text")]
    input_format: InputFormat,

    /// With stream-json: the answer's text as it streams, as
    /// `stream_event`s.
    #[arg(long)]
    include_partial_messages: bool,

    /// With -p: don't wait for background subagents before the result
    /// (they're stopped when it's out). By default each finishes and its
    /// report goes to the model first.
    #[arg(long)]
    no_wait_agents: bool,

    /// Stop after this many model requests (the main agent's).
    #[arg(long, value_name = "N")]
    max_turns: Option<u64>,

    /// Stop before the cost passes this many US dollars (the model's
    /// price from cloak-code's list; with no price known it can't
    /// count, and says so).
    #[arg(long, value_name = "USD", alias = "max-budget-usd")]
    max_cost: Option<f64>,

    /// Stop before more than this many bytes would leave: requests to
    /// the model, and what tools, commands and MCP servers send out
    /// (500k, 2M, 1G work too).
    #[arg(long, value_name = "BYTES", value_parser = parse_bytes)]
    max_egress_bytes: Option<u64>,

    /// With -p: the answer must be JSON matching this JSON Schema (a
    /// file, or the JSON itself); the model is asked again when it
    /// doesn't, and the result has it as `structured_output`.
    #[arg(long, value_name = "SCHEMA")]
    json_schema: Option<String>,

    /// Allow these without asking: rules like `shell(git log*)`, `read`,
    /// `Bash(npm test:*)`. Repeat, or separate with commas or spaces.
    #[arg(long = "allowed-tools", alias = "allowedTools", value_name = "RULES")]
    allowed_tools: Vec<String>,

    /// Deny these: rules as above. A tool named without a pattern
    /// (`web_fetch`, `Bash`) is taken away altogether.
    #[arg(
        long = "disallowed-tools",
        alias = "disallowedTools",
        value_name = "RULES"
    )]
    disallowed_tools: Vec<String>,

    /// Exactly these tools: names (`read,edit,shell`, or Claude Code's
    /// `Read,Edit,Bash`), kinds (`web`, `mcp`) or `default` for all.
    /// `--tools ""`: none.
    #[arg(long, value_name = "TOOLS")]
    tools: Option<Vec<String>>,

    /// Replace cloak-code's system prompt with this.
    #[arg(long, value_name = "TEXT")]
    system_prompt: Option<String>,

    /// Add this to the system prompt. Repeat for more.
    #[arg(long, value_name = "TEXT")]
    append_system_prompt: Vec<String>,

    /// Add this file's text to the system prompt. Repeat for more.
    #[arg(long, value_name = "FILE")]
    append_system_prompt_file: Vec<PathBuf>,

    /// MCP servers: Claude Code's {"mcpServers": {...}} (a file, or the
    /// JSON), or a .toml file with [mcp.servers]. Repeat for more.
    #[arg(long, value_name = "CONFIG")]
    mcp_config: Vec<String>,

    /// Only --mcp-config's servers, none from code.toml.
    #[arg(long)]
    strict_mcp_config: bool,

    /// More settings, laid over code.toml: a .toml file like it, or
    /// Claude Code's settings.json (a file, or the JSON).
    #[arg(long, value_name = "FILE|JSON")]
    settings: Option<String>,

    /// More agents, as JSON: {"name": {"description": "...", "prompt":
    /// "...", "tools": [...], "model": "..."}} (or a file).
    #[arg(long, value_name = "JSON")]
    agents: Option<String>,

    /// Run as this agent: its instructions, tools, model and mode.
    #[arg(long, value_name = "NAME")]
    agent: Option<String>,

    /// Load nothing from the project that could act or instruct: no
    /// hooks, commands, skills, agents, MCP servers or instruction
    /// files of the project's, and no plugins.
    #[arg(long)]
    safe_mode: bool,

    /// After untrusted content (web pages, search results, MCP answers),
    /// don't ask before risky actions or odd outgoing data: for runs
    /// nobody watches. Like `untrusted = "allow"` in code.toml; `/taint
    /// on` turns the questions back on.
    #[arg(long)]
    trust_untrusted: bool,

    /// A permission question nobody answers in this long (`5m`, `1h`)
    /// counts as "no", and the run carries on without it. Like
    /// `ask_timeout` in code.toml.
    #[arg(long, value_name = "TIME", value_parser = crate::config::parse_secs)]
    ask_timeout: Option<u64>,

    /// The model's own questions (and plan approvals): unanswered this
    /// long, left to its judgment. Unset, they wait. Like
    /// `question_timeout` in code.toml.
    #[arg(long, value_name = "TIME", value_parser = crate::config::parse_secs)]
    question_timeout: Option<u64>,

    /// Nothing waits for you, for runs nobody watches (overnight):
    /// every permission question is answered "yes, this once", plans are
    /// approved, the model's questions are left to its judgment, and the
    /// session starts in auto mode. Only your deny rules still refuse.
    /// Like `unattended = true` in code.toml; `/unattended off` in the
    /// session turns it off.
    #[arg(long)]
    unattended: bool,

    /// Load the plugin in this folder (Claude Code's layout) for this
    /// session. Its hooks, MCP servers and commands still ask first.
    /// Repeat for more.
    #[arg(long, value_name = "DIR")]
    plugin_dir: Vec<PathBuf>,

    /// Nothing leaves this machine: a local model only, no web tools,
    /// commands, MCP servers and hooks without a network (shift+tab or
    /// `/offline off` ends it, after asking).
    #[arg(
        long,
        env = "CLOAK_CODE_OFFLINE",
        value_parser = clap::builder::FalseyValueParser::new()
    )]
    offline: bool,

    /// Summarize older turns automatically: on (near the limit), off, or
    /// a percentage of the context window (70).
    #[arg(long, value_name = "WHEN", value_parser = parse_compact)]
    autocompact: Option<Compact>,

    /// Write a debug log here (and with -p, every event as JSON): in plain
    /// text, not encrypted.
    #[arg(long, value_name = "FILE")]
    debug_file: Option<PathBuf>,

    /// --debug-file with --ephemeral: write the plain-text log anyway.
    #[arg(long)]
    debug_file_anyway: bool,
}

pub(crate) fn parse_bytes(s: &str) -> Result<u64, String> {
    let t = s.trim().to_ascii_lowercase();
    let t = t.trim_end_matches('b');
    let (num, mult) = match t.chars().last() {
        Some('k') => (&t[..t.len() - 1], 1_000),
        Some('m') => (&t[..t.len() - 1], 1_000_000),
        Some('g') => (&t[..t.len() - 1], 1_000_000_000),
        _ => (t, 1),
    };
    let n: f64 = num
        .trim()
        .parse()
        .map_err(|_| "expected a number of bytes (500k, 2M and 1G work too)".to_string())?;
    if n < 0.0 {
        return Err("a byte count can't be negative".into());
    }
    Ok((n * mult as f64) as u64)
}

fn parse_compact(s: &str) -> Result<Compact, String> {
    Compact::parse(s)
}

/// `--json-schema`: the JSON itself, or a file with it; checked.
fn read_schema(arg: &str) -> Result<serde_json::Value, String> {
    let text = if arg.trim_start().starts_with('{') {
        arg.to_string()
    } else {
        std::fs::read_to_string(crate::tools::expand_home(arg))
            .map_err(|e| format!("{arg}: {e}"))?
    };
    let v: serde_json::Value = serde_json::from_str(&text).map_err(|e| format!("not JSON: {e}"))?;
    crate::schema::usable(&v)?;
    Ok(v)
}

/// `--debug-file`: opened for appending (yours only), with cloak's debug
/// log going to it.
fn debug_log(
    p: &std::path::Path,
) -> Result<std::sync::Arc<std::sync::Mutex<std::fs::File>>, String> {
    let mut o = std::fs::OpenOptions::new();
    o.create(true).append(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    let f = o.open(p).map_err(|e| e.to_string())?;
    let log = f.try_clone().map_err(|e| e.to_string())?;
    let filter = tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| {
        tracing_subscriber::EnvFilter::new(
            "cloak_code=debug,cloak_agents=debug,cloak_reqwest=debug,cloak_web=debug,info",
        )
    });
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_ansi(false)
        .with_writer(std::sync::Mutex::new(log))
        .try_init();
    Ok(std::sync::Arc::new(std::sync::Mutex::new(f)))
}

#[derive(Subcommand)]
enum Command {
    /// Save a provider's API key, encrypted in cloak's vault (read from
    /// stdin, or asked for).
    Login {
        /// The provider (anthropic, openai, openrouter, bedrock...).
        provider: String,
    },
    /// Remove a provider's saved key.
    Logout {
        /// The provider.
        provider: String,
    },
    /// Secrets commands can use as $CLOAK_SECRET_NAME, never shown to the
    /// model.
    Secret {
        #[command(subcommand)]
        action: SecretAction,
    },
    /// MCP servers in code.toml: add, list, get, remove, import.
    Mcp {
        #[command(subcommand)]
        action: McpAction,
    },
    /// Saved sessions: list them (the default), or remove them.
    Sessions {
        #[command(subcommand)]
        action: Option<SessionsAction>,
    },
    /// What each request to a model carried in a saved session (`/audit
    /// sent` for one that's over): the requests, or one in full.
    Audit {
        /// The session (its id, or the start of one): the last in this
        /// folder if not given.
        session: Option<String>,
        /// The request to show in full (from 1).
        n: Option<usize>,
        /// With the system prompt's text.
        #[arg(long)]
        system: bool,
        /// As JSON (with N: that request; else the whole record).
        #[arg(long)]
        json: bool,
    },
    /// Opens a file `/export` sealed (to your key, or with a passphrase,
    /// asked for or read from stdin): the Markdown to stdout, or to OUT.
    ExportOpen {
        /// The sealed file (`.md.age`).
        file: PathBuf,
        /// Where to write it (default: stdout).
        #[arg(short, long)]
        out: Option<PathBuf>,
    },
    /// Background sessions (`--bg`, `/bg`): id, status, age, route, cost,
    /// what each is doing.
    Ps,
    /// Continue a background session in this terminal: live while its
    /// turn runs (answer its questions; esc stops the turn, ctrl+d leaves
    /// it running), then in the terminal UI.
    Attach {
        /// Its id (or the start of it), or a saved session's.
        id: String,
    },
    /// Stop a background session (it saves first), or remove a finished
    /// one from the list.
    Kill {
        /// Its id (or the start of it).
        id: String,
    },
    /// The background sessions, live: status, step, waiting questions,
    /// cost, route. Attach, answer a question, stop one, read one.
    Agents,
    /// The daemon that runs background sessions (started on demand; it
    /// exits when it has had nothing to do for a minute).
    Daemon,
    /// Prompts run on a schedule, headless, by this system's own timer:
    /// add, list, remove, run-now.
    Schedule {
        #[command(subcommand)]
        action: crate::schedule::cli::Action,
    },
    /// Print an example code.toml.
    ConfigExample,
    /// Serve the Agent Client Protocol on stdin and stdout, so an editor
    /// that speaks it (Zed, and others) drives cloak-code: every check,
    /// the sandbox and the route stay as in the terminal.
    #[command(
        after_help = "Examples (an editor's agent settings):\n  command: cloak, args: [\"code\", \"acp\"]\n  command: cloak, args: [\"code\", \"acp\", \"--llm\", \"ollama\", \"--ephemeral\"]\n\nNothing is written to stderr unless --debug asks for it."
    )]
    Acp(Box<AcpArgs>),
    /// Relay MCP to a running session (used by the claude-cli and codex-cli
    /// providers).
    #[command(hide = true)]
    McpServe {
        /// The session's socket.
        #[arg(long)]
        socket: String,
    },
}

/// `acp`'s options: the session's, as for `cloak-code` itself.
#[derive(clap::Args)]
struct AcpArgs {
    /// Write nothing to disk: sessions stay in memory, for this run.
    #[arg(long)]
    ephemeral: bool,

    /// The model provider.
    #[arg(long, value_name = "PROVIDER", env = "CLOAK_CODE_PROVIDER")]
    llm: Option<String>,

    /// The model.
    #[arg(short, long, env = "CLOAK_CODE_MODEL")]
    model: Option<String>,

    /// Thinking effort: low, medium, high, xhigh, max.
    #[arg(long, value_parser = parse_effort)]
    effort: Option<Effort>,

    /// The mode sessions start in: ask, accept-edits, auto, plan.
    #[arg(long, value_parser = parse_mode)]
    mode: Option<Mode>,

    /// Connect to cloud models directly instead of through the VPN or
    /// Tor: the provider then sees your IP address.
    #[arg(
        long,
        env = "CLOAK_CODE_DIRECT",
        value_parser = clap::builder::FalseyValueParser::new()
    )]
    direct: bool,

    /// Run commands without the sandbox (see `cloak-code --help`).
    #[arg(long)]
    no_sandbox: bool,

    /// Where the sandbox can't keep commands' network to cloak's proxy,
    /// run them anyway (see `cloak-code --help`).
    #[arg(
        long,
        env = "CLOAK_CODE_DIRECT_COMMANDS",
        value_parser = clap::builder::FalseyValueParser::new()
    )]
    direct_commands: bool,

    /// Another working folder. Repeat for more.
    #[arg(long = "add-dir", value_name = "DIR")]
    add_dir: Vec<PathBuf>,

    /// Allow these without asking (rules, as for `cloak-code`).
    #[arg(long = "allowed-tools", alias = "allowedTools", value_name = "RULES")]
    allowed_tools: Vec<String>,

    /// Deny these (rules, as for `cloak-code`).
    #[arg(
        long = "disallowed-tools",
        alias = "disallowedTools",
        value_name = "RULES"
    )]
    disallowed_tools: Vec<String>,

    /// Load nothing from the project that could act or instruct.
    #[arg(long)]
    safe_mode: bool,

    /// Nothing leaves this machine (sessions start offline).
    #[arg(
        long,
        env = "CLOAK_CODE_OFFLINE",
        value_parser = clap::builder::FalseyValueParser::new()
    )]
    offline: bool,

    /// A scripted model instead of a real one (for tests and demos).
    #[arg(long, value_name = "SCRIPT")]
    fake_model: Option<String>,

    /// Log what it does, and every message, to stderr (prompts, answers
    /// and tool output among them).
    #[arg(
        long,
        env = "CLOAK_CODE_ACP_DEBUG",
        value_parser = clap::builder::FalseyValueParser::new()
    )]
    debug: bool,

    #[command(flatten)]
    vpn: VpnArgs,

    #[command(flatten)]
    tor: TorArgs,
}

/// `acp`: serves ACP on stdio until stdin ends.
fn acp(a: AcpArgs, self_prefix: &[&str]) -> i32 {
    if a.debug {
        let filter = tracing_subscriber::EnvFilter::new(
            "cloak_code=debug,cloak_agents=debug,cloak_reqwest=debug,cloak_web=debug,info",
        );
        let _ = tracing_subscriber::fmt()
            .with_env_filter(filter)
            .with_ansi(false)
            .with_writer(std::io::stderr)
            .try_init();
    }
    let cwd = std::env::current_dir().unwrap_or_default();
    let options = setup::Options {
        provider: a.llm,
        model: a.model,
        effort: a.effort,
        mode: a.mode,
        direct: a.direct,
        vpn: a.vpn,
        tor: a.tor,
        fake_model: a.fake_model,
        no_sandbox: a.no_sandbox,
        cwd,
        interactive: true,
        resume: Resume::New,
        self_prefix: self_prefix.iter().map(|s| s.to_string()).collect(),
        fork: false,
        name: None,
        ephemeral: {
            if a.ephemeral {
                cloak_reqwest::vault::set_read_only(true);
            }
            a.ephemeral
        },
        settings: None,
        add_dirs: a.add_dir,
        flags: crate::flags::Flags {
            allowed_tools: a.allowed_tools,
            disallowed_tools: a.disallowed_tools,
            safe_mode: a.safe_mode,
            offline: a.offline,
            direct_commands: a.direct_commands,
            ..Default::default()
        },
    };
    let rt = match tokio::runtime::Runtime::new() {
        Ok(rt) => rt,
        Err(e) => {
            tracing::debug!("acp: {e}");
            return 1;
        }
    };
    match rt.block_on(crate::acp::serve(
        options,
        tokio::io::stdin(),
        tokio::io::stdout(),
    )) {
        Ok(()) => 0,
        Err(e) => {
            tracing::debug!("acp: {e}");
            1
        }
    }
}

#[derive(Subcommand)]
enum McpAction {
    /// Add a server: `NAME URL` (reached through the VPN or Tor), or
    /// `NAME -- COMMAND ARGS` (a program, sandboxed).
    #[command(
        after_help = "Examples:\n  cloak code mcp add github --env GITHUB_PERSONAL_ACCESS_TOKEN=GITHUB_TOKEN -- github-mcp-server stdio\n  cloak code mcp add docs https://mcp.example.com/mcp --bearer DOCS_TOKEN\n  cloak code mcp add old http://127.0.0.1:9000/sse --transport sse\n\nSecrets are given by name (`cloak code secret set NAME` saves one), never by value."
    )]
    Add {
        /// Its name: letters, digits, - and _.
        name: String,
        /// `http` (streamable HTTP, the default for a URL) or `sse`.
        #[arg(long)]
        transport: Option<String>,
        /// An environment variable from the vault: `VAR=SECRET` (repeat).
        #[arg(long = "env", value_name = "VAR=SECRET")]
        env: Vec<String>,
        /// A header from the vault: `HEADER=SECRET` (repeat).
        #[arg(long = "header", value_name = "HEADER=SECRET")]
        header: Vec<String>,
        /// A secret sent as `Authorization: Bearer VALUE`.
        #[arg(long, value_name = "SECRET")]
        bearer: Option<String>,
        /// The URL is on your local network: connect directly.
        #[arg(long)]
        local: bool,
        /// Connect to the URL directly, not through the VPN or Tor (it then
        /// sees your IP address).
        #[arg(long)]
        direct: bool,
        /// A program's sandbox: default, workspace-write or off.
        #[arg(long)]
        sandbox: Option<String>,
        /// Seconds a call may take.
        #[arg(long)]
        timeout: Option<u64>,
        /// The URL, or `-- COMMAND ARGS`.
        #[arg(trailing_var_arg = true, allow_hyphen_values = true, required = true)]
        target: Vec<String>,
    },
    /// List your servers and the project's (.mcp.json).
    List,
    /// Show one of your servers.
    Get {
        /// Its name.
        name: String,
    },
    /// Remove one of your servers.
    Remove {
        /// Its name.
        name: String,
    },
    /// Import servers from Claude Code (~/.claude.json and .mcp.json),
    /// Claude Desktop, or a file in that format; shows them and asks first.
    Import {
        /// claude-code, claude-desktop, project (.mcp.json), or a file.
        #[arg(long, default_value = "claude-code")]
        from: String,
        /// Don't ask.
        #[arg(long)]
        yes: bool,
        /// Only these servers.
        names: Vec<String>,
    },
}

#[derive(Subcommand)]
enum SessionsAction {
    /// List them, newest first: id, age, messages, folder, title.
    List {
        /// Only this many.
        #[arg(long, default_value_t = 50)]
        limit: usize,
    },
    /// Remove sessions with their checkpoints: these ids, or the ones
    /// older than an age, or all. With none of those, what `[sessions]
    /// keep_days` and `max` in code.toml let go.
    #[command(
        after_help = "Examples:\n  cloak-code sessions purge --older-than 30d\n  cloak-code sessions purge 3f2a9c1e\n  cloak-code sessions purge --all"
    )]
    Purge {
        /// Sessions by id (or the start of one).
        ids: Vec<String>,
        /// Those unchanged for longer than this: 30d, 12h, 2w.
        #[arg(long, value_name = "AGE")]
        older_than: Option<String>,
        /// Every saved session.
        #[arg(long, conflicts_with_all = ["ids", "older_than"])]
        all: bool,
        /// Only say what would go.
        #[arg(long)]
        dry_run: bool,
    },
}

#[derive(Subcommand)]
enum SecretAction {
    /// Save one (the value is read from stdin, or asked for).
    Set {
        /// Its name: letters, digits and _.
        name: String,
    },
    /// List their names.
    List,
    /// Remove one.
    Remove {
        /// Its name.
        name: String,
    },
}

fn parse_effort(s: &str) -> Result<Effort, String> {
    Effort::parse(s).ok_or_else(|| "expected low, medium, high, xhigh or max".into())
}

fn parse_mode(s: &str) -> Result<Mode, String> {
    Mode::parse(s).ok_or_else(|| "expected ask, accept-edits, auto or plan".into())
}

/// Reads a secret: from stdin when piped, else asked for without echo.
fn read_secret(prompt: &str) -> Result<String, String> {
    let value = if std::io::stdin().is_terminal() {
        rpassword::prompt_password(prompt).map_err(|e| e.to_string())?
    } else {
        let mut s = String::new();
        std::io::stdin()
            .read_to_string(&mut s)
            .map_err(|e| e.to_string())?;
        s
    };
    let value = value.trim().to_string();
    if value.is_empty() {
        return Err("nothing was entered".into());
    }
    Ok(value)
}

fn store() -> Result<std::sync::Arc<Secrets>, String> {
    let dir = secrets::default_dir().ok_or("there's no settings folder (is HOME set?)")?;
    Ok(Secrets::new(&dir))
}

fn login(provider: &str) -> Result<String, String> {
    let s = store()?;
    match provider {
        "claude-cli" => Ok(
            "claude-cli uses the claude CLI's own sign-in: run `claude` once yourself. cloak-code \
             never reads or keeps it."
                .into(),
        ),
        "codex-cli" => Ok(format!(
            "codex-cli uses the codex CLI's own sign-in, kept in a file cloak-code passes on to \
             it: run {}. cloak-code never reads or keeps it.",
            crate::cli_backend::codex::SPEC.sign_in
        )),
        "gemini-cli" => Ok(format!(
            "gemini-cli uses the gemini CLI's own Google sign-in, kept in files cloak-code passes \
             on to it: run {}. cloak-code never reads or keeps it.",
            crate::cli_backend::gemini::SPEC.sign_in
        )),
        "bedrock" => {
            let access = read_secret("AWS access key id: ")?;
            let secret = read_secret("AWS secret access key: ")?;
            let json = serde_json::json!({"access_key": access, "secret_key": secret}).to_string();
            s.set_key("bedrock", &json)?;
            Ok("Saved the AWS credentials for bedrock, encrypted.".into())
        }
        p => {
            let key = read_secret(&format!("API key for {p}: "))?;
            s.set_key(p, &key)?;
            Ok(format!(
                "Saved the key for {p}, encrypted in cloak's vault."
            ))
        }
    }
}

/// `cloak code audit [SESSION] [N]`: a saved session's record of what
/// went to models.
fn audit(
    session: Option<&str>,
    n: Option<usize>,
    system: bool,
    json: bool,
) -> Result<Vec<String>, String> {
    let dir = secrets::default_dir().ok_or("there's no settings folder (is HOME set?)")?;
    let store = Store::new(&dir.join("sessions"));
    let id = match session {
        Some(p) => match store.find(p).as_slice() {
            [one] => one.id.clone(),
            [] => {
                return Err(format!(
                    "there's no session {p} (`cloak code sessions` lists them)"
                ));
            }
            _ => {
                return Err(format!(
                    "{p} could be more than one session: give more of its id"
                ));
            }
        },
        None => {
            let cwd = std::env::current_dir().map_err(|e| e.to_string())?;
            store
                .last_in(&cwd)
                .ok_or(
                    "no saved session in this folder: name one (`cloak code sessions` lists them)",
                )?
                .id
        }
    };
    let s = store.load(&id)?;
    let clean = |v: Vec<String>| v.into_iter().map(|l| safe::line(&l).into_owned()).collect();
    match (n, json) {
        (Some(n), true) => Ok(vec![
            serde_json::to_string_pretty(&s.sent.export(n)?).map_err(|e| e.to_string())?,
        ]),
        (None, true) => Ok(vec![
            serde_json::to_string_pretty(&serde_json::json!({
                "session": s.id,
                "requests": (1..=s.sent.len())
                    .filter_map(|i| s.sent.export(i).ok())
                    .collect::<Vec<_>>(),
            }))
            .map_err(|e| e.to_string())?,
        ]),
        (Some(n), false) => Ok(clean(s.sent.detail_lines(n, &s.placeholders, system)?)),
        (None, false) => {
            let mut v = vec![format!("Session {}: {}", s.id, s.title())];
            v.extend(s.sent.list_lines());
            Ok(clean(v))
        }
    }
}

/// `sessions list` and `sessions purge`.
fn sessions(action: SessionsAction) -> Result<(), String> {
    let dir = secrets::default_dir().ok_or("there's no settings folder (is HOME set?)")?;
    let store = Store::new(&dir.join("sessions")).with_checkpoints(&dir.join("checkpoints"));
    match action {
        SessionsAction::List { limit } => {
            let list = store.list();
            if list.is_empty() {
                println!("No saved sessions.");
            }
            for e in list.iter().take(limit) {
                println!(
                    "{}  {:<12}  {:>4} msgs  {}  {}",
                    e.id,
                    ago(e.updated),
                    e.messages,
                    safe::line(&e.cwd.display().to_string()),
                    safe::line(&e.title)
                );
            }
            if list.len() > limit {
                println!("… and {} more (--limit {})", list.len() - limit, list.len());
            }
        }
        SessionsAction::Purge {
            ids,
            older_than,
            all,
            dry_run,
        } => {
            let list = store.list();
            let gone: Vec<_> = if all {
                list
            } else if !ids.is_empty() || older_than.is_some() {
                let age = older_than.as_deref().map(parse_age).transpose()?;
                let now = crate::session::now();
                let mut picked = Vec::new();
                for id in &ids {
                    match store.find(id).as_slice() {
                        [one] => picked.push(one.clone()),
                        [] => {
                            return Err(format!(
                                "there's no session {id} (`cloak code sessions` lists them)"
                            ));
                        }
                        many => {
                            return Err(format!(
                                "{} sessions start with {id}: give more of the id",
                                many.len()
                            ));
                        }
                    }
                }
                if let Some(age) = age {
                    picked.extend(
                        list.into_iter()
                            .filter(|e| now.saturating_sub(e.updated) > age)
                            .filter(|e| !ids.iter().any(|i| e.id.starts_with(i.as_str()))),
                    );
                }
                picked
            } else {
                let (config, _) =
                    crate::config::load(&std::env::current_dir().unwrap_or_default())?;
                store.expired(config.sessions.keep(), crate::session::now(), None)
            };
            if gone.is_empty() {
                println!("Nothing to remove.");
                return Ok(());
            }
            for e in &gone {
                println!(
                    "{} {}  {:<12}  {}",
                    if dry_run { "would remove" } else { "removing" },
                    &e.id[..8.min(e.id.len())],
                    ago(e.updated),
                    safe::line(&e.title)
                );
            }
            if !dry_run {
                let ids: Vec<String> = gone.iter().map(|e| e.id.clone()).collect();
                let n = store.remove(&ids)?;
                println!(
                    "Removed {n} session{} and {} checkpoints.",
                    if n == 1 { "" } else { "s" },
                    if n == 1 { "its" } else { "their" }
                );
            }
        }
    }
    Ok(())
}

/// Runs a subcommand (`self_prefix`: the words that run this program
/// again).
fn subcommand(c: Command, self_prefix: &[&str]) -> Result<(), String> {
    match c {
        Command::Schedule { action } => {
            let prefix: Vec<String> = self_prefix.iter().map(|s| s.to_string()).collect();
            crate::schedule::cli::run(action, &prefix)?
        }
        Command::Login { provider } => println!("{}", login(&provider)?),
        Command::Logout { provider } => {
            if store()?.remove_key(&provider) {
                println!("Removed the key for {provider}.");
            } else {
                println!("There was no saved key for {provider}.");
            }
        }
        Command::Secret { action } => match action {
            SecretAction::Set { name } => {
                if !secrets::valid_name(&name) {
                    return Err("a secret's name is letters, digits and _".into());
                }
                let v = read_secret(&format!("Value for {name}: "))?;
                store()?.set(&name, &v)?;
                println!("Saved. Commands can use it as $CLOAK_SECRET_{name}.");
            }
            SecretAction::List => {
                let names = store()?.names();
                if names.is_empty() {
                    println!("No secrets. Add one with `cloak-code secret set NAME`.");
                }
                for n in names {
                    println!("$CLOAK_SECRET_{n}");
                }
            }
            SecretAction::Remove { name } => {
                if store()?.remove(&name) {
                    println!("Removed {name}.");
                } else {
                    println!("There was no secret {name}.");
                }
            }
        },
        Command::Mcp { action } => {
            use crate::mcp_cli;
            let path = crate::config::user_path()
                .ok_or("there's no settings folder for code.toml (is HOME set?)")?;
            let said = match action {
                McpAction::Add {
                    name,
                    transport,
                    env,
                    header,
                    bearer,
                    local,
                    direct,
                    sandbox,
                    timeout,
                    target,
                } => mcp_cli::add(
                    &path,
                    &mcp_cli::AddArgs {
                        name,
                        target,
                        transport,
                        env,
                        headers: header,
                        bearer,
                        local,
                        direct,
                        sandbox,
                        timeout,
                    },
                    &*store()?,
                )?,
                McpAction::List => {
                    let cwd = std::env::current_dir().map_err(|e| e.to_string())?;
                    let trust = crate::slash::Trust::named(
                        secrets::default_dir().as_deref(),
                        "trusted-mcp",
                    );
                    mcp_cli::list(&path, &crate::config::project_root(&cwd), &trust)?
                }
                McpAction::Get { name } => mcp_cli::get(&path, &name)?,
                McpAction::Remove { name } => mcp_cli::remove(&path, &name)?,
                McpAction::Import { from, yes, names } => {
                    mcp_cli::import_cmd(&path, &from, &names, yes, &*store()?)?
                }
            };
            println!("{said}");
        }
        Command::Sessions { action } => {
            sessions(action.unwrap_or(SessionsAction::List { limit: 50 }))?
        }
        Command::ExportOpen { file, out } => {
            let dir = cloak_reqwest::envfile::config_dir()
                .ok_or("there's no settings folder (is HOME set?)")?;
            let bytes = std::fs::read(&file).map_err(|e| format!("{}: {e}", file.display()))?;
            let pass = if crate::sealed::needs_passphrase(&bytes) {
                Some(read_secret("Passphrase: ")?)
            } else {
                None
            };
            let plain = crate::sealed::open(&bytes, &dir, pass.as_deref())
                .map_err(|e| format!("{}: {e}", file.display()))?;
            match out {
                Some(o) => {
                    // A conversation: written for the owner alone. The
                    // link-free write needs an absolute path.
                    let o = std::path::absolute(&o).map_err(|e| format!("{}: {e}", o.display()))?;
                    crate::tools::nofollow::write_private(&o, &plain)
                        .map_err(|e| format!("{}: {e}", o.display()))?;
                    eprintln!("Wrote {}.", o.display());
                }
                None => {
                    use std::io::Write as _;
                    // Made safe for the terminal: it's a conversation.
                    let text = String::from_utf8_lossy(&plain);
                    std::io::stdout()
                        .write_all(safe::text(&text).as_bytes())
                        .map_err(|e| e.to_string())?;
                }
            }
        }
        Command::Audit {
            session,
            n,
            system,
            json,
        } => {
            // `audit 3`: request 3 of this folder's last session (an id is
            // longer than a few digits).
            let (session, n) = match (session, n) {
                (Some(s), None) if s.len() <= 4 && s.parse::<usize>().is_ok() => {
                    (None, s.parse().ok())
                }
                other => other,
            };
            for l in audit(session.as_deref(), n, system, json)? {
                println!("{l}");
            }
        }
        Command::Ps => {
            let rt = tokio::runtime::Runtime::new().map_err(|e| e.to_string())?;
            let list = rt.block_on(crate::bg::list())?;
            for l in crate::bg::ps_lines(&list) {
                println!("{l}");
            }
        }
        Command::Kill { id } => {
            let rt = tokio::runtime::Runtime::new().map_err(|e| e.to_string())?;
            println!("{}", safe::line(&rt.block_on(crate::bg::kill(&id))?));
        }
        Command::Daemon => {
            let (program, prefix) = crate::bg::program()?;
            let rt = tokio::runtime::Runtime::new().map_err(|e| e.to_string())?;
            rt.block_on(crate::bg::daemon::run(crate::bg::daemon::Exe {
                program,
                prefix,
            }))?;
        }
        // Run from `main_from`: they may carry on in the terminal UI.
        Command::Attach { .. } | Command::Agents => {}
        Command::ConfigExample => print!("{}", crate::config::EXAMPLE),
        // Handled in `main_from` (it needs the program's own words).
        Command::Acp(_) => {}
        Command::McpServe { socket } => {
            let rt = tokio::runtime::Runtime::new().map_err(|e| e.to_string())?;
            rt.block_on(crate::cli_backend::relay(&socket))?;
        }
    }
    Ok(())
}

/// Runs cloak-code with these arguments (the first is the program's
/// name); returns the exit code. `self_prefix`: the words that run it
/// again (`["code"]` inside `cloak`).
pub fn main_from(args: Vec<OsString>, self_prefix: &[&str]) -> i32 {
    // On Windows, on a thread with room: Windows gives the main thread
    // 1 MiB, which the command line's parser and the session's futures
    // (polled there, by `block_on`) outgrow. Elsewhere it's 8 MiB, and
    // the main thread stays the only one until the program starts its
    // own (a sandbox may need a single-threaded process).
    if !cfg!(windows) {
        return run_main(args, self_prefix);
    }
    let prefix: Vec<String> = self_prefix.iter().map(|s| s.to_string()).collect();
    let run = std::thread::Builder::new()
        .name("main".into())
        .stack_size(MAIN_STACK)
        .spawn(move || {
            let prefix: Vec<&str> = prefix.iter().map(String::as_str).collect();
            run_main(args, &prefix)
        });
    match run {
        Ok(t) => t.join().unwrap_or_else(|e| std::panic::resume_unwind(e)),
        Err(e) => {
            eprintln!("cloak-code: couldn't start: {e}");
            1
        }
    }
}

/// The stack [`main_from`] runs on.
const MAIN_STACK: usize = 16 * 1024 * 1024;

fn run_main(args: Vec<OsString>, self_prefix: &[&str]) -> i32 {
    crate::bg::remember(&args, self_prefix);
    let warnings = cloak_reqwest::envfile::load_default();
    let cli = match Cli::try_parse_from(args) {
        Ok(c) => c,
        Err(e) => e.exit(),
    };
    if let Some(Command::Acp(a)) = cli.command {
        // stdout is the protocol's, stderr quiet: the warnings go to the
        // debug log only.
        for w in warnings {
            tracing::debug!("{w}");
        }
        return acp(*a, self_prefix);
    }
    if let Some(c) = cli.command {
        return match c {
            Command::Attach { id } => attach(&id, self_prefix),
            Command::Agents => agents(self_prefix),
            c => match subcommand(c, self_prefix) {
                Ok(()) => 0,
                Err(e) => {
                    eprintln!("cloak-code: {}", safe::text(&e.to_string()));
                    1
                }
            },
        };
    }
    for w in warnings {
        eprintln!("cloak-code: warning: {}", safe::text(&w.to_string()));
    }
    // A background session's host: the daemon gave it what the command
    // line can't carry on stdin.
    let host_spec = if cli.bg_host {
        match crate::bg::host::read_spec() {
            Ok(s) => Some(s),
            Err(e) => {
                eprintln!("cloak-code: --bg-host: {e}");
                return headless::exit::USAGE;
            }
        }
    } else {
        None
    };
    // A session handed over by `attach`.
    let takeover = crate::bg::take_takeover();
    let carried = host_spec.is_some() || takeover.is_some();
    let tty = std::io::stdin().is_terminal() && std::io::stdout().is_terminal();
    let headless = (cli.print || !tty) && !carried;
    let streaming = cli.run.input_format == InputFormat::StreamJson;
    let mut prompt = if carried {
        String::new()
    } else {
        cli.prompt.join(" ")
    };
    // `--bg`, or `& prompt`: in the background, and back to the shell.
    let background = !carried && (cli.bg || (!cli.print && prompt.trim_start().starts_with('&')));
    if background {
        let p = prompt.trim_start();
        let p = p.strip_prefix('&').unwrap_or(p).trim().to_string();
        if cli.print {
            eprintln!(
                "cloak-code: --bg runs the session in the background, -p prints its answer \
                 here: drop one of them"
            );
            return headless::exit::USAGE;
        }
        if p.is_empty() {
            eprintln!("cloak-code: --bg needs a prompt: cloak code --bg \"what to do\"");
            return headless::exit::USAGE;
        }
        if cli.worktree.is_some() {
            eprintln!(
                "cloak-code: --worktree doesn't go with --bg yet: start the session with -w, \
                 then send it to the background with /bg"
            );
            return headless::exit::USAGE;
        }
        if cli.resume.as_deref().is_some_and(|r| r.trim().is_empty()) {
            eprintln!(
                "cloak-code: -r with --bg needs a session id (there's no list to pick from \
                 in the background): `cloak code sessions` lists them"
            );
            return headless::exit::USAGE;
        }
        let cwd = match std::env::current_dir() {
            Ok(d) => d.canonicalize().unwrap_or(d),
            Err(e) => {
                eprintln!("cloak-code: {}", safe::text(&e.to_string()));
                return 1;
            }
        };
        let spec = crate::bg::spec_for(&p, cwd);
        let rt = match tokio::runtime::Runtime::new() {
            Ok(rt) => rt,
            Err(e) => {
                eprintln!("cloak-code: {e}");
                return 1;
            }
        };
        return match rt.block_on(crate::bg::start(spec)) {
            Ok(id) => {
                println!(
                    "{}",
                    crate::bg::started_note(
                        &id,
                        crate::ui::models::program(&prefix_of(self_prefix))
                    )
                );
                0
            }
            Err(e) => {
                eprintln!("cloak-code: {}", safe::text(&e));
                1
            }
        };
    }
    if headless
        && !streaming
        && (prompt.is_empty() || prompt == "-")
        && !std::io::stdin().is_terminal()
    {
        let mut s = String::new();
        let _ = std::io::stdin().read_to_string(&mut s);
        prompt = s;
    }
    if headless && !streaming && prompt.trim().is_empty() {
        eprintln!("cloak-code: -p needs a prompt (as arguments, or on stdin)");
        return headless::exit::USAGE;
    }
    let run = cli.run;
    if streaming && (!headless || cli.output_format != Format::StreamJson) {
        eprintln!(
            "cloak-code: --input-format stream-json goes with -p --output-format stream-json"
        );
        return headless::exit::USAGE;
    }
    if run.include_partial_messages && cli.output_format != Format::StreamJson {
        eprintln!("cloak-code: --include-partial-messages goes with --output-format stream-json");
        return headless::exit::USAGE;
    }
    let schema = match run.json_schema.as_deref().map(read_schema) {
        Some(Ok(s)) => Some(s),
        Some(Err(e)) => {
            eprintln!("cloak-code: --json-schema: {e}");
            return headless::exit::USAGE;
        }
        None => None,
    };
    if cli.ephemeral {
        // Plaintext settings are read as they are, not encrypted over:
        // nothing in the settings folder changes.
        cloak_reqwest::vault::set_read_only(true);
    }
    if let Some(p) = &run.debug_file {
        if cli.ephemeral && !run.debug_file_anyway {
            eprintln!(
                "cloak-code: --debug-file {} would write your prompts, answers and tool output \
                 to disk in plain text, and --ephemeral promises to write nothing: drop one of \
                 them, or add --debug-file-anyway",
                p.display()
            );
            return headless::exit::USAGE;
        }
        eprintln!(
            "cloak-code: --debug-file {}: the log is plain text, not encrypted (prompts, \
             answers and tool output, with saved secrets redacted); delete it when done.",
            p.display()
        );
    }
    let debug = match &run.debug_file {
        Some(p) => match debug_log(p) {
            Ok(f) => Some(f),
            Err(e) => {
                eprintln!("cloak-code: --debug-file {}: {e}", p.display());
                return headless::exit::USAGE;
            }
        },
        None => None,
    };
    let mut append = run.append_system_prompt.clone();
    match crate::flags::read_prompt_files(&run.append_system_prompt_file) {
        Ok(v) => append.extend(v),
        Err(e) => {
            eprintln!("cloak-code: {}", safe::text(&e.to_string()));
            return headless::exit::USAGE;
        }
    }
    let flags = crate::flags::Flags {
        tools: run.tools.clone(),
        allowed_tools: run.allowed_tools.clone(),
        disallowed_tools: run.disallowed_tools.clone(),
        system_prompt: run.system_prompt.clone(),
        append_system_prompt: append,
        mcp_config: run.mcp_config.clone(),
        strict_mcp_config: run.strict_mcp_config,
        settings: run.settings.clone(),
        agents: run.agents.clone(),
        agent: run.agent.clone(),
        safe_mode: run.safe_mode,
        trust_untrusted: run.trust_untrusted,
        ask_timeout: run.ask_timeout,
        question_timeout: run.question_timeout,
        unattended: run.unattended,
        offline: run.offline,
        plugin_dirs: run.plugin_dir.clone(),
        direct_commands: cli.direct_commands,
        computer: cli.computer.clone(),
    };
    let resume = match (cli.resume, cli.continue_) {
        (Some(id), _) if id.trim().is_empty() => Resume::Pick,
        (Some(id), _) => Resume::Id(id),
        (None, true) => Resume::Last,
        _ => Resume::New,
    };
    let mut cwd = match std::env::current_dir() {
        Ok(d) => d.canonicalize().unwrap_or(d),
        Err(e) => {
            eprintln!("cloak-code: {}", safe::text(&e.to_string()));
            return 1;
        }
    };
    // --worktree: the session runs in a worktree of its own. (A session
    // carried on from elsewhere is already in its folder.)
    let worktree = match cli.worktree.as_deref().filter(|_| !carried) {
        None => None,
        Some(name) => match crate::worktree::create(&cwd, Some(name)) {
            Ok((wt, at)) => {
                eprintln!(
                    "cloak-code: {}: {}",
                    if wt.created {
                        "working in a new worktree"
                    } else {
                        "carrying on in the worktree"
                    },
                    safe::text(&wt.describe())
                );
                cwd = at;
                Some(wt)
            }
            Err(e) => {
                eprintln!("cloak-code: {}", safe::text(&e));
                return 1;
            }
        },
    };
    let mut options = setup::Options {
        provider: cli.llm,
        model: cli.model,
        effort: cli.effort,
        mode: cli.mode,
        direct: cli.direct,
        vpn: cli.vpn,
        tor: cli.tor,
        fake_model: cli.fake_model,
        no_sandbox: cli.no_sandbox,
        cwd,
        interactive: !headless,
        resume,
        self_prefix: self_prefix.iter().map(|s| s.to_string()).collect(),
        fork: cli.fork,
        name: cli.name,
        ephemeral: cli.ephemeral,
        settings: None,
        add_dirs: cli.add_dir,
        flags,
    };
    // Carried on from elsewhere: the session it continues, as it was.
    if let Some(s) = &host_spec {
        crate::bg::host::prepare(
            &mut options,
            s.resume.as_deref().filter(|_| s.adopt.is_none()),
            s.fresh,
            s.state.as_ref(),
        );
        if s.adopt.is_some() {
            options.resume = Resume::New;
            options.fork = false;
        }
    }
    if let Some(t) = &takeover {
        let resume = t.adopt.is_none().then_some(t.session.as_str());
        crate::bg::host::prepare(&mut options, resume, false, t.state.as_ref());
        if t.adopt.is_some() {
            options.resume = Resume::New;
            options.fork = false;
        }
    }
    if options.fork && options.resume == Resume::New {
        eprintln!("cloak-code: --fork goes with -c or -r: it copies the session they continue");
        end_worktree(worktree, false);
        return 2;
    }
    if headless && options.resume == Resume::Pick {
        eprintln!(
            "cloak-code: -r needs a session id here (there's no terminal to pick one in): \
             `cloak-code sessions` lists them"
        );
        end_worktree(worktree, false);
        return 2;
    }
    let rt = match tokio::runtime::Runtime::new() {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("cloak-code: {}", safe::text(&e.to_string()));
            end_worktree(worktree, false);
            return 1;
        }
    };
    // The host's messages go to the daemon on stdout, moved aside first.
    let channel = if host_spec.is_some() {
        match rt.block_on(async { crate::bg::host::channel() }) {
            Ok(c) => Some(c),
            Err(e) => {
                eprintln!("cloak-code: --bg-host: {e}");
                end_worktree(worktree, false);
                return 1;
            }
        }
    } else {
        None
    };
    let code = rt.block_on(async move {
        let mut app = match setup::build(options).await {
            Ok(a) => a,
            Err(e) => {
                if let Some(mut out) = channel {
                    use tokio::io::AsyncWriteExt;
                    let m = crate::bg::proto::FromHost::Ended {
                        stopped: false,
                        error: Some(safe::text(&e.to_string()).into_owned()),
                        state: None,
                    };
                    let _ = out.write_all(crate::bg::proto::line(&m).as_bytes()).await;
                    let _ = out.flush().await;
                }
                eprintln!("cloak-code: {}", safe::text(&e.to_string()));
                return 1;
            }
        };
        let _ = app.agent.host.limits.set(std::sync::Arc::new(
            Limits::new(
                run.max_turns,
                run.max_cost,
                run.max_egress_bytes,
                run.autocompact.unwrap_or_default(),
                &app.price_api(),
            )
            .with_settings(crate::limits::CompactSettings::from_config(&app.config)),
        ));
        if let (Some(spec), Some(out)) = (host_spec, channel) {
            if let Some(s) = spec.adopt {
                app.adopt(*s);
            }
            crate::bg::host::seed_id(&mut app, &spec.id);
            for w in crate::bg::host::restore(&mut app, spec.state.as_ref()) {
                app.warnings.push(w);
            }
            let cmds = crate::bg::host::commands(tokio::io::BufReader::new(tokio::io::stdin()));
            return crate::bg::host::serve(app, spec.prompt, cmds, out).await;
        }
        if let Some(t) = takeover {
            let replay = t.replay;
            if let Some(s) = t.adopt {
                app.adopt(*s);
            }
            for w in crate::bg::host::restore(&mut app, t.state.as_ref()) {
                app.warnings.push(w);
            }
            if replay {
                crate::ui::sessions::print_messages(&app.agent.session.messages);
            }
        }
        if headless {
            let opts = headless::Options {
                format: Some(cli.output_format),
                input: run.input_format,
                schema,
                partial: run.include_partial_messages,
                debug,
                no_wait_agents: run.no_wait_agents,
            };
            return headless::run_with(app, &prompt, opts).await;
        }
        let first = (!prompt.trim().is_empty()).then_some(prompt);
        match crate::ui::run(app, first).await {
            // Ended by SIGTERM or SIGHUP (after saving): say so.
            Ok(()) => crate::ui::term::quit_signal().map_or(0, |s| 128 + s),
            Err(e) => {
                eprintln!("cloak-code: {}", safe::text(&e.to_string()));
                1
            }
        }
    });
    drop(rt);
    // Sent to the background (/bg): it carries on in the worktree.
    match crate::bg::sent() {
        Some(_) => {
            if let Some(wt) = &worktree {
                eprintln!(
                    "cloak-code: the worktree stays, for the session in the background: {}",
                    safe::text(&wt.describe())
                );
            }
        }
        None => end_worktree(worktree, !headless),
    }
    // `/sessions` picked one to attach to.
    if let Some(id) = crate::bg::take_next() {
        return attach(&id, self_prefix);
    }
    code
}

fn prefix_of(p: &[&str]) -> Vec<String> {
    p.iter().map(|s| s.to_string()).collect()
}

/// Carries on with a handed-over session in the terminal UI.
fn foreground(h: crate::ui::sessions::Handover, self_prefix: &[&str]) -> i32 {
    if let Err(e) = std::env::set_current_dir(&h.cwd) {
        eprintln!(
            "cloak-code: the session's folder {}: {e}",
            safe::line(&h.cwd.display().to_string())
        );
        return 1;
    }
    crate::bg::set_takeover(crate::bg::Takeover {
        session: h.session,
        adopt: h.adopt,
        state: h.state,
        replay: h.replay,
    });
    let mut argv = vec![OsString::from("cloak-code")];
    argv.extend(h.args.into_iter().map(OsString::from));
    main_from(argv, self_prefix)
}

/// `cloak code attach ID`.
fn attach(id: &str, self_prefix: &[&str]) -> i32 {
    let rt = match tokio::runtime::Runtime::new() {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("cloak-code: {e}");
            return 1;
        }
    };
    let r = rt.block_on(crate::ui::sessions::attach(id));
    drop(rt);
    match r {
        Ok(Some(h)) => foreground(h, self_prefix),
        Ok(None) => 0,
        Err(e) => {
            eprintln!("cloak-code: {}", safe::text(&e));
            1
        }
    }
}

/// `cloak code agents`: the manager, then maybe a session to attach to.
fn agents(self_prefix: &[&str]) -> i32 {
    let rt = match tokio::runtime::Runtime::new() {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("cloak-code: {e}");
            return 1;
        }
    };
    let r = rt.block_on(crate::ui::sessions::manager_main());
    drop(rt);
    match r {
        Ok(Some(id)) => attach(&id, self_prefix),
        Ok(None) => 0,
        Err(e) => {
            eprintln!("cloak-code: {}", safe::text(&e));
            1
        }
    }
}

/// At the end of a `--worktree` session: a worktree made for it with no
/// changes is removed (with its branch); one with changes is kept, or
/// removed if you say so when `ask` (in a terminal). Its path and branch
/// are said either way.
fn end_worktree(wt: Option<crate::worktree::Worktree>, ask: bool) {
    use crate::worktree::Finish;
    let Some(wt) = wt else { return };
    let what = safe::text(&wt.describe()).to_string();
    match wt.finish_unchanged() {
        Ok(Finish::Removed) => {
            eprintln!("cloak-code: no changes in the worktree, so it was removed: {what}");
        }
        Ok(Finish::Left) => eprintln!("cloak-code: the worktree stays: {what}"),
        Ok(Finish::Changed) => {
            if ask && std::io::stdin().is_terminal() {
                eprint!(
                    "The worktree {what} has changes. Keep it? [Y/n] (n removes it and its \
                     branch, changes and all) "
                );
                let mut line = String::new();
                let _ = std::io::stdin().read_line(&mut line);
                if matches!(line.trim().to_lowercase().as_str(), "n" | "no") {
                    match wt.remove() {
                        Ok(()) => eprintln!("cloak-code: removed the worktree {what}"),
                        Err(e) => eprintln!("cloak-code: {}", safe::text(&e)),
                    }
                    return;
                }
            }
            eprintln!("cloak-code: the worktree has changes, so it was kept: {what}");
        }
        Err(e) => eprintln!(
            "cloak-code: the worktree was kept ({}): {what}",
            safe::text(&e)
        ),
    }
}

/// `cloak-code`'s main.
pub fn main(args: Vec<OsString>) -> i32 {
    main_from(args, &[])
}
