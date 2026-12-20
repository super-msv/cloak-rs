//! What `cloak code`, the daemon and a session's host process say to each
//! other: JSON, one object a line. Nothing here knows the transport (a
//! Unix socket, a named pipe, a child's stdin and stdout), so the same
//! messages could travel over anything that carries lines.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::model::Usage;
use crate::permissions::Scope;
use crate::session::Session;

/// The protocol's version: a client and a daemon that differ don't talk
/// (the client says to stop the old daemon).
pub const VERSION: u32 = 1;

/// How a session is started in the background.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Spec {
    /// The command line's arguments, after the program's name, as typed
    /// (`--bg` and the prompt among them: the host ignores those).
    pub args: Vec<String>,
    /// The folder it runs in.
    pub cwd: PathBuf,
    /// The environment it runs with (the starting terminal's).
    pub env: Vec<(String, String)>,
    /// The first message.
    pub prompt: Option<String>,
    /// Continue this saved session (instead of `-c`/`-r` in `args`).
    pub resume: Option<String>,
    /// A new session, whatever `-c`/`-r` in `args` say (`& prompt`
    /// from a running session).
    #[serde(default)]
    pub fresh: bool,
    /// An `--ephemeral` session's conversation, carried over in memory.
    pub adopt: Option<Box<Session>>,
    /// What changed during the session it continues: provider, model,
    /// mode, route.
    pub state: Option<State>,
    /// Its background id (set by the daemon): a new session's saved id
    /// starts with it, so `attach ID` finds it once the daemon is gone.
    #[serde(default)]
    pub id: String,
}

/// What a session had switched to (`/model`, shift+tab, `/route`,
/// `/offline`), so it carries on the same way elsewhere.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct State {
    /// The provider.
    pub provider: Option<String>,
    /// The model.
    pub model: Option<String>,
    /// The permission mode's name.
    pub mode: Option<String>,
    /// How cloud traffic goes (none: the command line's way).
    pub route: Option<Plan>,
    /// Offline mode.
    pub offline: bool,
}

/// A route, as `/route` picks it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Plan {
    /// The VPN (in these countries, if any).
    Vpn(Vec<String>),
    /// Tor.
    Tor,
    /// Directly, as the user asked.
    Direct,
}

impl Plan {
    /// From the network's plan.
    pub fn from_cloud(p: &crate::net::CloudPlan) -> Plan {
        use crate::net::CloudPlan;
        match p {
            CloudPlan::Vpn(c) => Plan::Vpn(c.clone()),
            CloudPlan::Tor => Plan::Tor,
            CloudPlan::Direct => Plan::Direct,
        }
    }

    /// The network's plan.
    pub fn cloud(&self) -> crate::net::CloudPlan {
        use crate::net::CloudPlan;
        match self {
            Plan::Vpn(c) => CloudPlan::Vpn(c.clone()),
            Plan::Tor => CloudPlan::Tor,
            Plan::Direct => CloudPlan::Direct,
        }
    }
}

/// Where a background session is.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    /// Its host is starting (the provider, the route).
    Starting,
    /// A turn is running.
    Running,
    /// A question waits for you.
    Waiting,
    /// Its turn ended; an `--ephemeral` one is kept in memory until you
    /// attach or stop it.
    Idle,
    /// Its turn ended and it's saved: attach continues it.
    Done,
    /// Stopped (`kill`, or esc while attached).
    Stopped,
    /// It couldn't start, or its host ended unexpectedly.
    Failed,
}

impl Status {
    /// Its word.
    pub fn word(&self) -> &'static str {
        match self {
            Status::Starting => "starting",
            Status::Running => "running",
            Status::Waiting => "waiting",
            Status::Idle => "idle",
            Status::Done => "done",
            Status::Stopped => "stopped",
            Status::Failed => "failed",
        }
    }

    /// Its host process is still there.
    pub fn live(&self) -> bool {
        matches!(
            self,
            Status::Starting | Status::Running | Status::Waiting | Status::Idle
        )
    }
}

/// A background session, as `ps` and the manager list it.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Info {
    /// The daemon's id for it (8 hex digits).
    pub id: String,
    /// The saved session's id (`-r` takes it), once known.
    pub session: Option<String>,
    /// Its name, or its first message.
    pub title: String,
    /// The folder.
    pub cwd: PathBuf,
    /// Where it is.
    pub status: Option<Status>,
    /// What it's doing now (`Read src/main.rs`, `thinking`).
    pub step: String,
    /// The questions waiting for you.
    pub waiting: Vec<Asked>,
    /// The provider.
    pub provider: String,
    /// The model.
    pub model: String,
    /// How the model is reached (`local`, `VPN ch`, `Tor`, `direct`).
    pub route: String,
    /// In the clear (`--direct`, or `/route direct`).
    pub direct: bool,
    /// Offline mode.
    pub offline: bool,
    /// Kept in memory only.
    pub ephemeral: bool,
    /// The permission mode.
    pub mode: String,
    /// Tokens so far.
    pub usage: Usage,
    /// Dollars so far, when a price is known (or the backend said).
    pub cost: Option<f64>,
    /// When it started (Unix seconds).
    pub started: u64,
    /// When it last changed.
    pub updated: u64,
    /// The start of its last answer.
    pub last: Option<String>,
    /// Why it failed.
    pub error: Option<String>,
    /// Its host process.
    pub pid: Option<u32>,
}

impl Info {
    /// Its status (starting until it says).
    pub fn status(&self) -> Status {
        self.status.clone().unwrap_or(Status::Starting)
    }

    /// The first 8 characters of its id.
    pub fn short(&self) -> &str {
        &self.id[..self.id.len().min(8)]
    }

    /// Whether `id` names it: its id or its saved session's, or the start
    /// of either.
    pub fn matches(&self, id: &str) -> bool {
        !id.is_empty()
            && (self.id.starts_with(id)
                || self.session.as_deref().is_some_and(|s| s.starts_with(id)))
    }
}

/// A question waiting in a background session.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Asked {
    /// A permission question.
    Permission(Ask),
    /// A tool's question (`ask_user`, a plan to approve).
    Question(Question),
}

impl Asked {
    /// Its number in the session.
    pub fn q(&self) -> u64 {
        match self {
            Asked::Permission(a) => a.q,
            Asked::Question(q) => q.q,
        }
    }

    /// What it asks, in a line.
    pub fn line(&self) -> String {
        match self {
            Asked::Permission(a) => match &a.guard {
                Some(g) => g.headline.clone(),
                None => a.summary.clone(),
            },
            Asked::Question(q) => q.title.clone(),
        }
    }
}

/// A permission question, as the terminal shows it.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Ask {
    /// Its number.
    pub q: u64,
    /// The tool.
    pub tool: String,
    /// What it would do, one line.
    pub summary: String,
    /// Why it asks.
    pub reason: String,
    /// What it would change (a diff).
    pub preview: Option<String>,
    /// The whole command or input.
    pub detail: Option<String>,
    /// The rule "don't ask again" would add (empty: not offered).
    pub rule: String,
    /// A connection's host.
    pub host: Option<String>,
    /// The exfiltration guard's question, in its parts.
    pub guard: Option<Guard>,
}

/// The exfiltration guard's question.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Guard {
    /// The host it would send to.
    pub host: String,
    /// The headline.
    pub headline: String,
    /// The lines, each in parts (true: the part that looks off).
    pub lines: Vec<Vec<(String, bool)>>,
}

/// A tool's question.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Question {
    /// Its number.
    pub q: u64,
    /// A plan to approve (else `ask_user`).
    pub plan: bool,
    /// The question.
    pub title: String,
    /// More to read first (the plan, in Markdown).
    pub body: Option<String>,
    /// The choices: label and detail.
    pub choices: Vec<(String, String)>,
    /// The choice that takes typed text.
    pub other: Option<String>,
}

/// An answer to a waiting question.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reply {
    /// Yes.
    Yes,
    /// Yes, and don't ask again, kept so (only where the question offers
    /// it).
    Always(Scope),
    /// No, and maybe why.
    No(Option<String>),
    /// A tool's question: this choice.
    Chose(usize),
    /// A tool's question: typed text.
    Typed(String),
    /// A tool's question: no answer.
    Dismissed,
}

/// What a session shows, as it happens: also its transcript.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Event {
    /// A message you sent.
    User {
        /// Its text.
        text: String,
    },
    /// More of the answer.
    Text {
        /// The text.
        text: String,
    },
    /// More reasoning.
    Thinking {
        /// The text.
        text: String,
    },
    /// A tool started.
    ToolStart {
        /// The call's id.
        id: String,
        /// One line.
        summary: String,
    },
    /// A tool finished.
    ToolDone {
        /// The call's id.
        id: String,
        /// One line.
        summary: String,
        /// Its output (cut short).
        output: String,
        /// A diff to show instead.
        display: Option<String>,
        /// It failed.
        is_error: bool,
    },
    /// A question waits.
    Asked {
        /// The question.
        asked: Asked,
    },
    /// A question was answered.
    Answered {
        /// Its number.
        q: u64,
        /// The answer, in words (`✓ Yes`).
        said: String,
    },
    /// Tokens so far.
    Usage {
        /// The session's total.
        total: Usage,
    },
    /// What a turn cost by the backend's count.
    Cost {
        /// Dollars.
        usd: f64,
    },
    /// Something to tell you.
    Notice {
        /// What.
        text: String,
    },
    /// A failure.
    Error {
        /// What.
        text: String,
    },
    /// A subagent moved on.
    Subagent {
        /// The agent and what it does.
        label: String,
        /// It finished.
        done: bool,
    },
    /// The turn ended.
    Done {
        /// Why (`end_turn`, `interrupted`...).
        stop: String,
    },
}

/// The daemon, to a host: after the [`Spec`] line.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ToHost {
    /// An answer to question `q`.
    Answer {
        /// Its number.
        q: u64,
        /// The answer.
        reply: Reply,
    },
    /// Stop the turn (it saves, then ends).
    Interrupt,
    /// Hand the session over once its turn ends: save it (or send it,
    /// if ephemeral) and end.
    Release,
    /// Stop: end the turn, save, end.
    Stop,
}

/// A host, to the daemon.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum FromHost {
    /// It's up: what it runs.
    Ready {
        /// The saved session's id.
        session: String,
        /// Its title.
        title: String,
        /// The provider.
        provider: String,
        /// The model.
        model: String,
        /// The route.
        route: String,
        /// In the clear.
        direct: bool,
        /// Offline mode.
        offline: bool,
        /// In memory only.
        ephemeral: bool,
        /// The permission mode.
        mode: String,
        /// Tokens used before (a continued session).
        usage: Usage,
    },
    /// Something happened.
    Event {
        /// What.
        event: Event,
        /// Dollars so far, if known.
        cost: Option<f64>,
    },
    /// The turn ended; it's kept in memory (ephemeral) and waits.
    Idle,
    /// It's handed over: saved (`session`), or here (`adopt`, ephemeral).
    Released {
        /// The saved session's id.
        session: String,
        /// The conversation, for an ephemeral one.
        adopt: Option<Box<Session>>,
        /// What it had switched to.
        state: State,
    },
    /// It ended: done (saved), stopped, or failed (`error`).
    Ended {
        /// It was stopped.
        stopped: bool,
        /// Why it failed.
        error: Option<String>,
        /// What it had switched to by then.
        state: Option<State>,
    },
}

/// `cloak code`, to the daemon.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Request {
    /// Which version are you.
    Hello {
        /// The client's.
        version: u32,
    },
    /// Start a session.
    Start {
        /// How.
        spec: Box<Spec>,
    },
    /// The sessions.
    List,
    /// A session's events from number `from`, then live ones, until the
    /// connection closes.
    Watch {
        /// The session.
        id: String,
        /// The first event wanted.
        from: usize,
    },
    /// Answer a waiting question.
    Answer {
        /// The session.
        id: String,
        /// The question.
        q: u64,
        /// The answer.
        reply: Reply,
    },
    /// Stop a session's turn.
    Interrupt {
        /// The session.
        id: String,
    },
    /// Stop a session (or forget a finished one).
    Kill {
        /// The session.
        id: String,
    },
    /// Hand a session over to this terminal, once its turn ends.
    Release {
        /// The session.
        id: String,
    },
}

/// The daemon's answer.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Response {
    /// Its version.
    Hello {
        /// The daemon's.
        version: u32,
        /// Its process.
        pid: u32,
    },
    /// Done.
    Ok,
    /// Refused or failed.
    Error {
        /// Why.
        message: String,
    },
    /// The session started.
    Started {
        /// Its id.
        id: String,
    },
    /// The sessions.
    Sessions {
        /// Them.
        list: Vec<Info>,
    },
    /// A session's event.
    Event {
        /// Its number.
        n: usize,
        /// It.
        event: Event,
    },
    /// The session, as it is now (sent when it changes while watching).
    Status {
        /// It.
        info: Box<Info>,
    },
    /// The session, handed over.
    Handover {
        /// How it was started.
        args: Vec<String>,
        /// Its folder.
        cwd: PathBuf,
        /// The saved session's id.
        session: String,
        /// An ephemeral one's conversation.
        adopt: Option<Box<Session>>,
        /// What it had switched to.
        state: State,
    },
}

/// One message as a line.
pub fn line<T: Serialize>(v: &T) -> String {
    let mut s = serde_json::to_string(v).unwrap_or_default();
    s.push('\n');
    s
}

/// A line read back. Err: it isn't one.
pub fn parse<T: for<'a> Deserialize<'a>>(l: &str) -> Result<T, String> {
    serde_json::from_str(l.trim()).map_err(|e| format!("a bad message: {e}"))
}

/// The most of a tool's output kept in a transcript.
pub const OUTPUT_MAX: usize = 8 * 1024;

/// `s`, cut to `max` bytes at a character boundary.
pub fn cut(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_string();
    }
    let mut i = max;
    while !s.is_char_boundary(i) {
        i -= 1;
    }
    format!("{}\n… (cut)", &s[..i])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips() {
        let e = Event::Asked {
            asked: Asked::Permission(Ask {
                q: 3,
                tool: "shell".into(),
                summary: "Run make".into(),
                reason: "mode ask".into(),
                preview: None,
                detail: None,
                rule: "shell(make*)".into(),
                host: None,
                guard: None,
            }),
        };
        let back: Event = parse(&line(&e)).unwrap();
        assert_eq!(back, e);
        let r: ToHost = parse(&line(&ToHost::Answer {
            q: 3,
            reply: Reply::Always(Scope::Project),
        }))
        .unwrap();
        assert_eq!(
            r,
            ToHost::Answer {
                q: 3,
                reply: Reply::Always(Scope::Project)
            }
        );
        assert!(parse::<Request>("{\"type\":\"nope\"}").is_err());
    }

    #[test]
    fn ids_match_by_prefix() {
        let i = Info {
            id: "1a2b3c4d".into(),
            session: Some("ffee0011aa".into()),
            ..Info::default()
        };
        assert!(i.matches("1a2b"));
        assert!(i.matches("ffee"));
        assert!(!i.matches(""));
        assert!(!i.matches("99"));
    }

    #[test]
    fn cuts_at_a_boundary() {
        let s = "é".repeat(10);
        let c = cut(&s, 5);
        assert!(c.starts_with("éé"));
        assert!(c.ends_with("(cut)"));
        assert_eq!(cut("short", 100), "short");
    }
}
