//! Background sessions: `cloak code --bg "prompt"` (or `& prompt` in a
//! session), `/bg`, `cloak code ps`, `attach`, `kill`, and the manager
//! view (`cloak code agents`, `/sessions`).
//!
//! A local daemon of yours ([`daemon`]), started on demand, owns them:
//! each runs in a host process of its own ([`host`]) with the settings,
//! folder, environment, route and permission rules of the terminal that
//! started it, so it keeps running when that terminal closes. The daemon
//! listens only on a private socket (a named pipe on Windows) and only
//! talks to your own user ([`transport`]); the messages ([`proto`]) are
//! JSON lines that don't depend on that transport.
//!
//! What holds in the background as in the foreground:
//!
//! - permissions, the sandbox and the egress rules are the same: a
//!   question waits until you answer it (`attach`, the manager), and an
//!   answer is taken only if the terminal's own picker would have
//!   offered it ([`host::Bridge`]); nothing is answered for you;
//! - `--ephemeral` sessions stay in memory (the host's, and the
//!   transcript in the daemon's), never on disk;
//! - the vault is read by each session's host as it needs keys, as in a
//!   terminal; the daemon never opens it;
//! - `--offline` and the route a session was on (`/route`) carry over
//!   with it;
//! - the daemon exits once it has no session running and no client.
//!
//! `attach` shows the session (live while a turn runs: answer its
//! questions, esc stops the turn, ctrl+d leaves it running) and, once
//! its turn is over, carries on with it in the terminal UI, as `-r` does.

pub mod client;
pub mod daemon;
pub mod host;
pub mod proto;
pub mod transport;

use std::ffi::OsString;
use std::path::PathBuf;
use std::sync::{Mutex, OnceLock};

use cloak_reqwest::safe;

use proto::{Info, Request, Response, Spec, State, Status};

/// How the session in this process was started: its arguments (after
/// the program's name) and the words that run cloak-code (`code` inside
/// `cloak`).
static INVOCATION: Mutex<Option<(Vec<String>, Vec<String>)>> = Mutex::new(None);

/// Remembers how this session was started (for `/bg` and `&`, which
/// start it again in the background).
pub fn remember(args: &[OsString], prefix: &[&str]) {
    let a = args
        .iter()
        .skip(1)
        .map(|s| s.to_string_lossy().into_owned())
        .collect();
    let p = prefix.iter().map(|s| s.to_string()).collect();
    *INVOCATION.lock().unwrap() = Some((a, p));
}

/// The arguments this session was started with.
pub fn args() -> Vec<String> {
    INVOCATION
        .lock()
        .unwrap()
        .as_ref()
        .map(|(a, _)| a.clone())
        .unwrap_or_default()
}

/// This program, and the words before cloak-code's arguments.
pub fn program() -> Result<(PathBuf, Vec<String>), String> {
    let exe = std::env::current_exe().map_err(|e| format!("this program's path: {e}"))?;
    let prefix = INVOCATION
        .lock()
        .unwrap()
        .as_ref()
        .map(|(_, p)| p.clone())
        .unwrap_or_default();
    Ok((exe, prefix))
}

/// The session was sent to the background as this id (`/bg`): said when
/// the terminal UI ends, instead of how to continue it.
static SENT: OnceLock<String> = OnceLock::new();

/// Marks the session as sent to the background.
pub fn sent_away(id: &str) {
    let _ = SENT.set(id.to_string());
}

/// The id it was sent to the background as, if it was.
pub fn sent() -> Option<String> {
    SENT.get().cloned()
}

/// The environment, to start a session with as this terminal would.
pub fn env() -> Vec<(String, String)> {
    std::env::vars_os()
        .filter_map(|(k, v)| Some((k.into_string().ok()?, v.into_string().ok()?)))
        .collect()
}

/// A session handed over to this terminal (`attach`): what `main`
/// continues with.
#[derive(Debug)]
pub struct Takeover {
    /// The saved session's id.
    pub session: String,
    /// An ephemeral session's conversation.
    pub adopt: Option<Box<crate::session::Session>>,
    /// What it had switched to (none: as the command line says).
    pub state: Option<State>,
    /// Print its conversation first (it wasn't shown by `attach`).
    pub replay: bool,
}

static TAKEOVER: Mutex<Option<Takeover>> = Mutex::new(None);

/// Sets the session the terminal UI continues with.
pub fn set_takeover(t: Takeover) {
    *TAKEOVER.lock().unwrap() = Some(t);
}

/// The session to continue with, once.
pub fn take_takeover() -> Option<Takeover> {
    TAKEOVER.lock().unwrap().take()
}

/// What to do after the terminal UI ends: attach to this session
/// (picked in `/sessions`).
static NEXT: Mutex<Option<String>> = Mutex::new(None);

/// After this session, attach to `id`.
pub fn attach_next(id: &str) {
    *NEXT.lock().unwrap() = Some(id.to_string());
}

/// The session to attach to next, once.
pub fn take_next() -> Option<String> {
    NEXT.lock().unwrap().take()
}

/// Starts a session in the background. Returns its id.
pub async fn start(spec: Spec) -> Result<String, String> {
    match client::once(Request::Start {
        spec: Box::new(spec),
    })
    .await?
    {
        Response::Started { id } => Ok(id),
        other => Err(format!("the daemon said {other:?}")),
    }
}

/// The background sessions (none when the daemon isn't running).
pub async fn list() -> Result<Vec<Info>, String> {
    let mut c = match client::Conn::open(false).await {
        Ok(c) => c,
        Err(e) if e == client::NOT_RUNNING => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };
    match c.ask(&Request::List).await? {
        Response::Sessions { list } => Ok(list),
        other => Err(format!("the daemon said {other:?}")),
    }
}

/// What to say after starting `id`.
pub fn started_note(id: &str, program: &str) -> String {
    format!(
        "Started in the background: {id}. `{program} ps` lists it, `{program} attach {id}` \
         continues it here, `{program} agents` shows them all."
    )
}

/// How long ago `t` (Unix seconds) was, short.
pub fn age(t: u64) -> String {
    let s = crate::session::now().saturating_sub(t);
    match s {
        0..=59 => format!("{s}s"),
        60..=3599 => format!("{}m", s / 60),
        3600..=86_399 => format!("{}h", s / 3600),
        _ => format!("{}d", s / 86_400),
    }
}

/// A session's cost, short (`$0.04`; nothing when unknown or local).
pub fn cost(i: &Info) -> String {
    match i.cost {
        Some(c) if c >= 0.01 => format!("${c:.2}"),
        Some(c) if c > 0.0 => "<$0.01".into(),
        _ => String::new(),
    }
}

/// What a session is doing, in a line: its question, its step, why it
/// failed, or its last answer.
pub fn doing(i: &Info) -> String {
    let s = if let Some(q) = i.waiting.first() {
        format!("? {}", q.line())
    } else {
        match i.status() {
            Status::Failed => i.error.clone().unwrap_or_default(),
            Status::Done | Status::Idle | Status::Stopped => i
                .last
                .clone()
                .map(|l| format!("“{l}”"))
                .unwrap_or_else(|| i.step.clone()),
            _ => i.step.clone(),
        }
    };
    safe::line(&s).into_owned()
}

/// `cloak code ps`: one line each.
pub fn ps_lines(list: &[Info]) -> Vec<String> {
    if list.is_empty() {
        return vec!["No background sessions.".into()];
    }
    let mut v = vec![format!(
        "{:<8}  {:<8}  {:>4}  {:<10}  {:>6}  {}",
        "ID", "STATUS", "AGE", "ROUTE", "COST", "TITLE · NOW"
    )];
    for i in list {
        let route = if i.direct {
            "DIRECT".to_string()
        } else {
            i.route.clone()
        };
        v.push(format!(
            "{:<8}  {:<8}  {:>4}  {:<10}  {:>6}  {} · {}",
            i.short(),
            i.status().word(),
            age(i.started),
            crate::tools::one_line(&safe::line(&route), 10),
            cost(i),
            crate::tools::one_line(&safe::line(&i.title), 40),
            crate::tools::one_line(&doing(i), 60),
        ));
    }
    v
}

/// The `kill` answer.
pub async fn kill(id: &str) -> Result<String, String> {
    let list = list().await?;
    let was = list.iter().find(|i| i.matches(id)).cloned();
    client::once(Request::Kill { id: id.into() }).await?;
    Ok(match was {
        Some(i) if i.status().live() => format!("Stopping {} ({}).", i.short(), i.title),
        Some(i) => format!("Removed {} from the list.", i.short()),
        None => format!("Stopped {id}."),
    })
}

/// The spec for starting a new session in the background from the
/// command line (`--bg`, `& prompt`).
pub fn spec_for(prompt: &str, cwd: PathBuf) -> Spec {
    Spec {
        args: args(),
        cwd,
        env: env(),
        prompt: Some(prompt.to_string()),
        ..Spec::default()
    }
}
