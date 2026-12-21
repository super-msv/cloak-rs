//! Coding agents that are command lines of their own, driven as cloak-code's
//! agent: [`claude`] (`claude-cli`, your Claude subscription), [`codex`]
//! (`codex-cli`, your ChatGPT sign-in) and [`gemini`] (`gemini-cli`, your
//! Google sign-in).
//!
//! What they share, here:
//!
//! - **Their process:** started in a sandbox of its own ([`spawn`]), in its
//!   own process group, with a private home ([`Home`]) holding links to
//!   the few parts of your home it needs and copies of the files it
//!   replaces atomically, put back when it stops.
//! - **Their network:** a proxy of their own (`external::proxy_for`), whose
//!   connections cloak-agents' egress policy decides and logs under the
//!   provider's name ([`Spec::tool`]), with only [`Spec::hosts`] added to
//!   the allow list. Never directly unless you ask (`--direct`).
//! - **Their tools:** their own are turned off where the CLI allows it, and
//!   cloak-code's are offered instead over MCP: a hidden `cloak-code
//!   mcp-serve` ([`relay`]) that reaches this session ([`listen`]), so
//!   every call goes through cloak-code's permissions, sandbox, taint,
//!   secrets and scrubbing. What can't be turned off asks cloak-code's
//!   permission picker first ([`approve`]).
//! - **What you're told:** [`Spec::disclosure`] the first time and in
//!   `/model` (your account identifies you to the vendor whatever the
//!   route), their errors explained, and their own cost estimate said
//!   plainly ([`cost_note`]).
//!
//! Each CLI is a [`Cli`]: an [`External`] agent whose model can be read
//! and changed, and which can be started before the first message
//! ([`Cli::warm`]) so the model is known without a prompt.

pub mod claude;
pub mod codex;
pub mod gemini;

use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;

use serde_json::Value;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::{ChildStdin, ChildStdout};
use tokio::sync::mpsc::UnboundedSender;
use tokio_util::sync::CancellationToken;

use crate::agent::{Answer, Ask, External, ToolHost, UiEvent};
use crate::config::Kind;
use crate::external::{self, Proc};
use crate::permissions::{self, Call, Decision};
use crate::sandbox::Sandbox;

/// What sets one CLI provider apart: names, hosts, what to tell the user.
#[derive(Debug)]
pub struct Spec {
    /// The provider's name (`claude-cli`), also the name its connections
    /// are logged under.
    pub tool: &'static str,
    /// The program (`claude`).
    pub program: &'static str,
    /// What it's called in the UI ("Claude").
    pub product: &'static str,
    /// Who runs the model ("Anthropic").
    pub vendor: &'static str,
    /// What identifies you ("subscription", "ChatGPT sign-in").
    pub account: &'static str,
    /// The variable that says where the program is (`CLOAK_CODE_CLAUDE`).
    pub env_var: &'static str,
    /// The hosts it needs, added to the `code` profile's allow list for
    /// its connections (the deny list still wins).
    pub hosts: &'static [&'static str],
    /// What the user is told the first time they pick it, and in `/model`.
    pub disclosure: &'static str,
    /// The same in one line, after the first time.
    pub short: &'static str,
    /// How to sign in, as a command to run.
    pub sign_in: &'static str,
}

/// Every CLI provider.
pub const ALL: &[&Spec] = &[&claude::SPEC, &codex::SPEC, &gemini::SPEC];

/// The CLI provider of a kind, if it is one.
pub fn spec(kind: Kind) -> Option<&'static Spec> {
    match kind {
        Kind::ClaudeCli => Some(&claude::SPEC),
        Kind::CodexCli => Some(&codex::SPEC),
        Kind::GeminiCli => Some(&gemini::SPEC),
        _ => None,
    }
}

/// The CLI provider whose connections are logged as `tool`.
pub fn by_tool(tool: &str) -> Option<&'static Spec> {
    ALL.iter().copied().find(|s| s.tool == tool)
}

/// A CLI agent cloak-code drives.
#[async_trait::async_trait]
pub trait Cli: External {
    /// Which one.
    fn spec(&self) -> &'static Spec;
    /// Its own id for the conversation (kept with the session to resume).
    fn session_id(&self) -> String;
    /// The model asked for; none: the CLI's own default.
    fn model(&self) -> Option<String>;
    /// The model the CLI says it uses, once known.
    fn model_in_use(&self) -> Option<String>;
    /// Switches the model; the conversation carries on.
    async fn set_model(&self, model: Option<String>);
    /// Stops the process (the next turn starts it again, resuming).
    async fn stop(&self);
    /// Starts it before the first message, without a prompt (nothing
    /// billed), so the model it uses is known. Whether it is known now.
    async fn warm(&self) -> bool;
    /// The models it offers, as (id, note), when it can list them without
    /// a prompt (none: it can't).
    async fn models(&self) -> Vec<(String, String)> {
        Vec::new()
    }
}

/// The CLI's own cost estimate, said plainly: a subscription isn't billed
/// per turn.
pub fn cost_note(spec: &Spec, usd: f64) -> String {
    format!(
        "{} as the {} CLI counts it (a subscription isn't billed per turn)",
        crate::model::prices::dollars(usd),
        spec.program
    )
}

/// Finds the program: the variable ([`Spec::env_var`]), then the
/// configured path, then `PATH`.
pub fn find(spec: &Spec, configured: Option<&Path>) -> Result<PathBuf, String> {
    let program = spec.program;
    let given = |p: PathBuf, from: &str| {
        if p.is_file() {
            Ok(p)
        } else {
            Err(format!(
                "{from} says the {program} CLI is at {}, but it isn't there: install the {program} \
                 CLI, or correct {from}",
                p.display()
            ))
        }
    };
    if let Some(p) = std::env::var_os(spec.env_var) {
        return given(PathBuf::from(p), spec.env_var);
    }
    if let Some(p) = configured {
        return given(
            crate::tools::expand_home(&p.to_string_lossy()).into(),
            &format!("`path` under [providers.{}]", spec.tool),
        );
    }
    let names: Vec<String> = if cfg!(windows) {
        vec![format!("{program}.exe"), format!("{program}.cmd")]
    } else {
        vec![program.to_string()]
    };
    if let Some(path) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path) {
            for n in &names {
                let p = dir.join(n);
                if p.is_file() {
                    return Ok(p);
                }
            }
        }
    }
    Err(format!(
        "the {} provider needs the `{program}` command line, and it isn't on your PATH: install \
         it, or set {} (or `path` under [providers.{}]) to where it is",
        spec.tool, spec.env_var, spec.tool
    ))
}

static OWN_GIT: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Whether the CLIs see your own git settings (`[privacy]
/// cli_git_identity = true`) rather than a neutral identity; set once,
/// at the start.
pub fn share_git_identity(yes: bool) {
    OWN_GIT.store(yes, std::sync::atomic::Ordering::Relaxed);
}

/// The git settings in a home: shown to a CLI only when you share them.
const GIT_FILES: &[&str] = &[".gitconfig", ".config/git"];

/// The `.gitconfig` a CLI gets instead of yours: the persona's name, and
/// an address that names nothing.
pub fn neutral_gitconfig(persona: &cloak_reqwest::persona::Persona) -> String {
    format!(
        "[user]\n\tname = {}\n\temail = {}@{}.invalid\n",
        persona.user, persona.user, persona.hostname
    )
}

/// A part of your home a CLI sees through its private one.
#[derive(Clone, Debug)]
pub struct Link {
    /// The real file or folder.
    pub real: PathBuf,
    /// Where it shows in the private home (relative).
    pub at: PathBuf,
    /// Whether the CLI may write it.
    pub writable: bool,
}

/// A CLI's home for a session: a private folder with links to the parts
/// of your home it needs, and copies of the files it replaces atomically
/// (which a sandbox can't allow on your real home), put back when it
/// stops unless something else changed them meanwhile.
pub struct Home {
    /// The folder.
    pub dir: PathBuf,
    links: Vec<Link>,
    /// (real file, where in the private home).
    copies: Vec<(PathBuf, PathBuf)>,
    /// Each copy as copied in (None: there was none).
    copied: std::sync::Mutex<Vec<Option<Vec<u8>>>>,
}

impl Home {
    /// Makes it in `dir`: the links (to what exists), and the copies.
    ///
    /// Your git settings (`.gitconfig`, `.config/git`) aren't linked unless
    /// [`share_git_identity`] said so: a neutral `.gitconfig` stands in,
    /// so the CLI (which puts your git name and email in what it sends)
    /// doesn't learn them.
    pub fn new(
        dir: &Path,
        mut links: Vec<Link>,
        copies: Vec<(PathBuf, PathBuf)>,
    ) -> Result<Home, String> {
        external::private_dir(dir)?;
        if !OWN_GIT.load(std::sync::atomic::Ordering::Relaxed) {
            links.retain(|l| !GIT_FILES.iter().any(|g| l.at == Path::new(g)));
            write_private(
                &dir.join(".gitconfig"),
                neutral_gitconfig(&crate::sandbox::presented()).as_bytes(),
            )?;
        }
        for l in &links {
            let link = dir.join(&l.at);
            if !l.real.exists() || link.symlink_metadata().is_ok() {
                continue;
            }
            if let Some(parent) = link.parent() {
                external::private_dir(parent)?;
            }
            #[cfg(unix)]
            std::os::unix::fs::symlink(&l.real, &link)
                .map_err(|e| format!("{}: {e}", link.display()))?;
        }
        for (_, at) in &copies {
            if let Some(parent) = dir.join(at).parent() {
                external::private_dir(parent)?;
            }
        }
        let h = Home {
            dir: dir.to_path_buf(),
            copied: std::sync::Mutex::new(vec![None; copies.len()]),
            links,
            copies,
        };
        h.copy_in()?;
        Ok(h)
    }

    /// The real folders it may write (those that exist).
    pub fn writable(&self) -> Vec<PathBuf> {
        self.links
            .iter()
            .filter(|l| l.writable && l.real.exists())
            .map(|l| l.real.clone())
            .collect()
    }

    /// The real files and folders it may read.
    pub fn readable(&self) -> Vec<PathBuf> {
        self.links
            .iter()
            .filter(|l| !l.writable && l.real.exists())
            .map(|l| l.real.clone())
            .collect()
    }

    /// Copies the files in (again).
    pub fn copy_in(&self) -> Result<(), String> {
        let mut copied = self.copied.lock().unwrap();
        for (i, (real, at)) in self.copies.iter().enumerate() {
            let shadow = self.dir.join(at);
            let now = std::fs::read(real).ok();
            match &now {
                Some(bytes) => write_private(&shadow, bytes)?,
                None => {
                    let _ = std::fs::remove_file(&shadow);
                }
            }
            copied[i] = now;
        }
        Ok(())
    }

    /// Puts the CLI's copies back in your home, each if it changed it and
    /// nothing else changed the real one meanwhile (your own CLI, say:
    /// then the session's changes are dropped, not yours). Whether any was
    /// written.
    pub fn sync_back(&self) -> Result<bool, String> {
        let mut any = false;
        let mut copied = self.copied.lock().unwrap();
        for (i, (real, at)) in self.copies.iter().enumerate() {
            let Ok(ours) = std::fs::read(self.dir.join(at)) else {
                continue;
            };
            if copied[i].as_deref() == Some(&ours[..]) {
                continue;
            }
            if std::fs::read(real).ok() != copied[i] {
                continue;
            }
            let (Some(parent), Some(name)) = (real.parent(), real.file_name()) else {
                continue;
            };
            if !parent.is_dir() {
                continue;
            }
            // Atomically, like the CLI.
            let tmp = parent.join(format!(
                "{}.cloak-{:08x}",
                name.to_string_lossy(),
                rand::random::<u32>()
            ));
            write_private(&tmp, &ours)?;
            std::fs::rename(&tmp, real).map_err(|e| {
                let _ = std::fs::remove_file(&tmp);
                format!("{}: {e}", real.display())
            })?;
            copied[i] = Some(ours);
            any = true;
        }
        Ok(any)
    }
}

/// Writes a file only this user can read.
pub fn write_private(path: &Path, bytes: &[u8]) -> Result<(), String> {
    use std::io::Write;
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create(true).truncate(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    let mut f = o
        .open(path)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    // Also when it was there already.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = f.set_permissions(std::fs::Permissions::from_mode(0o600));
    }
    f.write_all(bytes)
        .map_err(|e| format!("{}: {e}", path.display()))
}

/// Takes anything that looks like a key or token out of a CLI's words.
pub fn redact(text: &str) -> String {
    static RE: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    let re = RE.get_or_init(|| {
        regex::Regex::new(
            r"(sk-ant-[A-Za-z0-9_\-]+|sk-[A-Za-z0-9_\-]{16,}|Bearer\s+[A-Za-z0-9._\-]+|[A-Za-z0-9_\-]{40,})",
        )
        .unwrap()
    });
    re.replace_all(text, "[redacted]").into_owned()
}

/// Whether `l` has any of `ws`: words, or status codes standing alone (not
/// inside a timestamp).
pub fn mentions(l: &str, ws: &[&str]) -> bool {
    let l = l.to_ascii_lowercase();
    ws.iter().any(|w| {
        if !w.bytes().all(|b| b.is_ascii_digit()) {
            return l.contains(w);
        }
        l.match_indices(w).any(|(i, _)| {
            let digit = |b: Option<&u8>| b.is_some_and(u8::is_ascii_digit);
            !digit(i.checked_sub(1).and_then(|j| l.as_bytes().get(j)))
                && !digit(l.as_bytes().get(i + w.len()))
        })
    })
}

/// A CLI running: its process, stdin, stdout by line, and its last
/// error lines (kept, not logged, to explain a failure).
pub struct Running {
    /// The process (its whole group stops with it).
    pub proc: Proc,
    /// Its input.
    pub stdin: ChildStdin,
    /// Its output, by line.
    pub stdout: tokio::io::Lines<BufReader<ChildStdout>>,
    /// Its last few error lines.
    pub last_err: Arc<std::sync::Mutex<String>>,
}

impl Running {
    /// Writes a line (adding the newline).
    pub async fn send(&mut self, line: &str) -> Result<(), String> {
        let mut s = line.to_string();
        if !s.ends_with('\n') {
            s.push('\n');
        }
        self.stdin
            .write_all(s.as_bytes())
            .await
            .map_err(|e| e.to_string())?;
        self.stdin.flush().await.map_err(|e| e.to_string())
    }

    /// What it said on stderr last, once it has ended.
    pub async fn ended(&mut self) -> (Option<i32>, String) {
        let status = self.proc.child.wait().await.ok();
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        let said = self.last_err.lock().unwrap().clone();
        (status.and_then(|s| s.code()), said)
    }
}

/// Starts `argv` in the sandbox, in `cwd`, with `env` on top of the
/// sandbox's (which has the proxy): piped, in its own process group.
pub fn spawn(
    spec: &Spec,
    sandbox: &Sandbox,
    argv: &[String],
    cwd: &Path,
    env: &[(String, String)],
) -> Result<Running, String> {
    let mut cmd = sandbox.command_argv(argv, cwd, env)?;
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    external::own_group(&mut cmd);
    let exe = &argv[0];
    let mut child = cmd.spawn().map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            format!(
                "{exe} isn't there: install the {} CLI, or set {} (or `path` under [providers.{}]) \
                 to where it is",
                spec.program, spec.env_var, spec.tool
            )
        } else {
            format!("couldn't start {exe}: {e}")
        }
    })?;
    sandbox.adopt(&child);
    let stdin = child.stdin.take().ok_or("no stdin")?;
    let stdout = BufReader::new(child.stdout.take().ok_or("no stdout")?).lines();
    let last_err = Arc::new(std::sync::Mutex::new(String::new()));
    if let Some(err) = child.stderr.take() {
        let keep = last_err.clone();
        tokio::spawn(async move {
            let mut lines = BufReader::new(err).lines();
            let mut last: Vec<String> = Vec::new();
            while let Ok(Some(l)) = lines.next_line().await {
                if !l.trim().is_empty() && !l.starts_with("note: run with") {
                    last.push(crate::tools::one_line(&l, 200));
                    if last.len() > 3 {
                        last.remove(0);
                    }
                    *keep.lock().unwrap() = last.join(" / ");
                }
            }
        });
    }
    Ok(Running {
        proc: Proc::new(child),
        stdin,
        stdout,
        last_err,
    })
}

/// Decides something a CLI wants to do with its own tools (a command, an
/// edit) the way cloak-code decides its own tool calls: by the mode, the
/// rules and the session's taint, asking in cloak-code's permission picker
/// when they say to ask. `tool` is the cloak-code tool it stands for
/// (`shell`), `input` that tool's input; `who` says whose it is.
pub async fn approve(
    host: &ToolHost,
    who: &str,
    tool: &str,
    input: Value,
    events: &UnboundedSender<UiEvent>,
    cancel: &CancellationToken,
) -> Answer {
    let ctx = host.ctx.clone();
    let (summary, subject, kind, risky, protected, preview) = match host.registry.get(tool) {
        Some(t) => (
            t.summary(&input),
            t.subject(&input, &ctx),
            t.kind(),
            t.risky(&input, &ctx),
            t.protected(&input, &ctx),
            t.preview(&input, &ctx),
        ),
        None => {
            let s = input["command"].as_str().unwrap_or_default().to_string();
            (s.clone(), s, permissions::Kind::Exec, None, None, None)
        }
    };
    let call = Call {
        tool,
        kind,
        subject: &subject,
        risky,
        protected,
    };
    let verdict = permissions::explain(host.mode(), &host.rules_now(), host.taint_asks(), &call);
    match verdict.decision {
        Decision::Allow => Answer::Yes,
        Decision::Deny(why) => Answer::No(Some(why)),
        Decision::Ask(_) if crate::unattended::on() => Answer::Yes,
        Decision::Ask(why) => {
            if !host.interactive {
                let then = if verdict.sticky {
                    "every time"
                } else {
                    "(or a rule)"
                };
                return Answer::No(Some(format!(
                    "it needs the user's approval {then} ({why}), and nobody can answer in this \
                     mode"
                )));
            }
            // A protected path or an ask rule asks every time: no "don't
            // ask again".
            let rule = permissions::suggest(tool, call.kind, &subject);
            let offer = if verdict.sticky {
                String::new()
            } else {
                rule.to_string()
            };
            let (tx, rx) = tokio::sync::oneshot::channel();
            let detail =
                (subject.contains('\n') || subject.chars().count() > 100).then(|| subject.clone());
            let _ = events.send(UiEvent::Ask(Ask {
                tool: tool.into(),
                summary: format!("{who}: {summary}"),
                reason: format!("{who}'s own {tool}: {why}"),
                preview,
                detail,
                rule: offer,
                host: None,
                egress: None,
                reply: tx,
            }));
            let answer = tokio::select! {
                a = rx => a.unwrap_or(Answer::No(None)),
                _ = cancel.cancelled() => Answer::No(Some("interrupted by the user".into())),
            };
            if let Answer::Always(scope) = answer
                && !verdict.sticky
                && let Err(e) = host.remember(permissions::List::Allow, rule.clone(), scope)
            {
                let _ = events.send(UiEvent::Notice {
                    text: format!("Allowed {rule} for this session only: {e}"),
                });
            }
            answer
        }
    }
}

/// `cloak-code mcp-serve --socket S`: relays MCP between a CLI (stdin and
/// stdout) and the cloak-code session that listens on `S`.
pub async fn relay(socket: &str) -> Result<(), String> {
    #[cfg(unix)]
    let stream = tokio::net::UnixStream::connect(socket)
        .await
        .map_err(|e| format!("{socket}: {e}"))?;
    #[cfg(not(unix))]
    let stream = {
        let (addr, token) = socket.split_once('#').ok_or("bad socket")?;
        let mut s = tokio::net::TcpStream::connect(addr)
            .await
            .map_err(|e| format!("{addr}: {e}"))?;
        s.write_all(format!("{token}\n").as_bytes())
            .await
            .map_err(|e| e.to_string())?;
        s
    };
    let (mut rd, mut wr) = tokio::io::split(stream);
    let mut stdin = tokio::io::stdin();
    let mut stdout = tokio::io::stdout();
    let up = async {
        let _ = tokio::io::copy(&mut stdin, &mut wr).await;
        let _ = wr.shutdown().await;
    };
    let down = async {
        let _ = tokio::io::copy(&mut rd, &mut stdout).await;
        let _ = stdout.flush().await;
    };
    tokio::pin!(down);
    // The session closing ends it; stdin closing still lets the last
    // answers through.
    tokio::select! {
        _ = &mut down => {},
        _ = up => down.await,
    }
    Ok(())
}

/// Replaces the path `from` in `text` with `to`, where it stands as a
/// path (not inside a longer name: `/p` in `/p/x` or `/p`, not in `/px`).
pub fn swap_path(text: &str, from: &str, to: &str) -> String {
    if from.is_empty() || !text.contains(from) {
        return text.to_string();
    }
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(i) = rest.find(from) {
        let after = &rest[i + from.len()..];
        let whole = after
            .chars()
            .next()
            .is_none_or(|c| !(c.is_alphanumeric() || matches!(c, '_' | '-' | '.')));
        out.push_str(&rest[..i]);
        out.push_str(if whole { to } else { from });
        rest = after;
    }
    out.push_str(rest);
    out
}

/// cloak-code's tools as a CLI agent sees them when its project shows at
/// a neutral path ([`crate::sandbox::Policy::shown_at`]): paths it sends
/// are moved back to the real project, and the real project (or its
/// `~/...` form) in what comes back is shown at the neutral path. So the
/// vendor's CLI never learns where the project really is.
pub struct ShownPaths {
    inner: Arc<dyn crate::tools::mcp::Handler>,
    real: String,
    tilde: String,
    shown: String,
}

impl ShownPaths {
    /// Over `inner`, for a project at `real` shown at `shown`.
    pub fn new(
        inner: Arc<dyn crate::tools::mcp::Handler>,
        real: &Path,
        shown: &Path,
    ) -> ShownPaths {
        ShownPaths {
            inner,
            real: real.to_string_lossy().into_owned(),
            tilde: crate::privacy::shown_path(real),
            shown: shown.to_string_lossy().into_owned(),
        }
    }

    /// What goes out to the CLI.
    pub fn outward(&self, text: &str) -> String {
        let t = swap_path(text, &self.real, &self.shown);
        if self.tilde.starts_with('~') {
            swap_path(&t, &self.tilde, &self.shown)
        } else {
            t
        }
    }

    /// What comes in from it.
    pub fn inward(&self, text: &str) -> String {
        swap_path(text, &self.shown, &self.real)
    }
}

fn map_strings(v: &mut Value, f: &dyn Fn(&str) -> String) {
    match v {
        Value::String(s) => *s = f(s),
        Value::Array(a) => a.iter_mut().for_each(|x| map_strings(x, f)),
        Value::Object(o) => o.values_mut().for_each(|x| map_strings(x, f)),
        _ => {}
    }
}

#[async_trait::async_trait]
impl crate::tools::mcp::Handler for ShownPaths {
    fn tools(&self) -> Vec<crate::model::ToolSpec> {
        self.inner.tools()
    }

    async fn call(&self, name: &str, mut arguments: Value) -> crate::tools::Output {
        map_strings(&mut arguments, &|s| self.inward(s));
        let mut out = self.inner.call(name, arguments).await;
        out.content = self.outward(&out.content);
        out
    }
}

/// Listens for `mcp-serve` relays and serves the tool host to them.
/// Returns the address to give `mcp-serve --socket`.
pub async fn listen(
    dir: &Path,
    handler: Arc<dyn crate::tools::mcp::Handler>,
) -> Result<String, String> {
    #[cfg(unix)]
    {
        let path = dir.join("mcp.sock");
        let _ = std::fs::remove_file(&path);
        let l = tokio::net::UnixListener::bind(&path)
            .map_err(|e| format!("{}: {e}", path.display()))?;
        tokio::spawn(async move {
            while let Ok((conn, _)) = l.accept().await {
                let h = handler.clone();
                tokio::spawn(async move {
                    let (r, w) = tokio::io::split(conn);
                    let _ = crate::tools::mcp::serve(r, w, h).await;
                });
            }
        });
        Ok(path.to_string_lossy().into_owned())
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
        let token = format!(
            "{:016x}{:016x}",
            rand::random::<u64>(),
            rand::random::<u64>()
        );
        let l = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|e| e.to_string())?;
        let addr = l.local_addr().map_err(|e| e.to_string())?;
        let want = token.clone();
        tokio::spawn(async move {
            while let Ok((conn, _)) = l.accept().await {
                let h = handler.clone();
                let want = want.clone();
                tokio::spawn(async move {
                    let (r, w) = tokio::io::split(conn);
                    let mut r = BufReader::new(r);
                    let mut first = String::new();
                    if r.read_line(&mut first).await.is_err() || first.trim() != want {
                        return;
                    }
                    let _ = crate::tools::mcp::serve(r, w, h).await;
                });
            }
        });
        Ok(format!("{addr}#{token}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn specs() {
        assert_eq!(spec(Kind::ClaudeCli).unwrap().tool, "claude-cli");
        assert_eq!(spec(Kind::CodexCli).unwrap().tool, "codex-cli");
        assert_eq!(spec(Kind::GeminiCli).unwrap().tool, "gemini-cli");
        assert_eq!(by_tool("gemini-cli").unwrap().program, "gemini");
        assert!(spec(Kind::Openai).is_none());
        assert_eq!(by_tool("codex-cli").unwrap().program, "codex");
        assert!(by_tool("model:openai").is_none());
        for s in ALL {
            // Each says the account identifies you, and what the route hides.
            assert!(s.disclosure.contains("identifies you"), "{}", s.tool);
            assert!(s.disclosure.contains("IP address"), "{}", s.tool);
            assert!(s.short.contains("identifies you"), "{}", s.tool);
        }
    }

    #[test]
    fn paths_swap_whole() {
        assert_eq!(swap_path("/p/x and /p", "/p", "/q"), "/q/x and /q");
        assert_eq!(swap_path("/px and /p.rs", "/p", "/q"), "/px and /p.rs");
        assert_eq!(swap_path("\"/p\",/p:", "/p", "/q"), "\"/q\",/q:");
    }

    /// Your git settings go to a CLI only when you share them. (Unix:
    /// Windows makes no links yet.)
    #[cfg(unix)]
    #[test]
    fn git_identity_only_when_shared() {
        let d = std::env::temp_dir().join(format!("cloak-cli-git-{}", std::process::id()));
        let real = d.join("real");
        std::fs::create_dir_all(&real).unwrap();
        std::fs::write(real.join(".gitconfig"), "[user]\n\tname = Ann Real\n").unwrap();
        let link = |at: &str| Link {
            real: real.join(at),
            at: at.into(),
            writable: false,
        };
        let h = Home::new(&d.join("a"), vec![link(".gitconfig")], Vec::new()).unwrap();
        let text = std::fs::read_to_string(h.dir.join(".gitconfig")).unwrap();
        assert!(
            !text.contains("Ann") && text.contains("name = user"),
            "{text}"
        );
        share_git_identity(true);
        let h = Home::new(&d.join("b"), vec![link(".gitconfig")], Vec::new());
        share_git_identity(false);
        let text = std::fs::read_to_string(h.unwrap().dir.join(".gitconfig")).unwrap();
        assert!(text.contains("Ann"), "{text}");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn keys_are_redacted() {
        let s = redact(
            "401 with sk-ant-oat01-AbCdEf_123, sk-proj-abcdefghijklmnopqrstuv and Bearer abc.def",
        );
        assert!(
            !s.contains("AbCdEf_123") && !s.contains("abcdefghijklmnop") && !s.contains("abc.def"),
            "{s}"
        );
        assert!(mentions("API Error: 429", &["429"]));
        assert!(!mentions("limit|1797640136", &["429"]));
    }

    #[test]
    fn finds_programs_by_their_variable() {
        let d = tempfile::tempdir().unwrap();
        let missing = d.path().join("nothing");
        let e = find(
            &Spec {
                env_var: "CLOAK_CODE_TEST_NOT_SET_ANYWHERE",
                ..codex::SPEC
            },
            Some(&missing),
        )
        .unwrap_err();
        assert!(
            e.contains("[providers.codex-cli]") && e.contains("install the codex CLI"),
            "{e}"
        );
    }
}
