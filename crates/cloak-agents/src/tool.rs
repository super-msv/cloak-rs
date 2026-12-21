//! Tools, as MCP servers and agents in the same process use them: the
//! [`Tool`] trait, the [`Context`] a call runs in, and the [`Registry`]
//! that holds them.
//!
//! A tool describes itself (name, JSON Schemas, [`Annotations`]) and runs
//! with JSON arguments. The same registry serves `cloak mcp` (see
//! [`crate::mcp`]) and an agent that calls tools directly:
//!
//! ```no_run
//! # async fn run() -> Result<(), cloak_agents::Error> {
//! use std::sync::Arc;
//! use cloak_agents::egress::Egress;
//! use cloak_agents::tool::{Context, Group, Registry};
//! use cloak_agents::Session;
//!
//! let dir = cloak_agents::default_dir().unwrap();
//! let registry = Registry::with_groups(&Group::DEFAULT);
//! let ctx = Context::new(Egress::new(&dir, Arc::new(Session::new("coder")))?);
//! let out = registry
//!     .call("memory_search", serde_json::json!({"query": "release steps"}), &ctx)
//!     .await?;
//! println!("{out}");
//! # Ok(()) }
//! ```

use std::future::Future;
use std::path::Path;
use std::pin::Pin;
use std::sync::Arc;

use serde::Serialize;
use serde_json::{Value, json};

use crate::Error;
use crate::egress::{Approval, Egress, Question};
use crate::session::Session;

/// A boxed future, as the traits here return.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Asks the user a yes-or-no question: an MCP client's elicitation,
/// cloak-code's prompt, a terminal. Answer no when it can't ask.
pub trait Confirm: Send + Sync {
    /// Whether the user said yes to `question`.
    fn confirm<'a>(&'a self, question: &'a str) -> BoxFuture<'a, bool>;

    /// Whether it can ask at all. When it can't, a question is refused
    /// with a note on how to allow it instead.
    fn can_ask(&self) -> bool {
        true
    }

    /// Asks about something the exfiltration guard flagged. The default
    /// asks [`Confirm::confirm`] with [`Question::text`]; a yes then
    /// trusts the host for the rest of the session. A prompt that can
    /// offer "this once" and "this host" overrides it.
    fn confirm_egress<'a>(&'a self, question: &'a Question) -> BoxFuture<'a, Approval> {
        Box::pin(async move {
            if self.confirm(&question.text()).await {
                Approval::Host
            } else {
                Approval::No
            }
        })
    }
}

/// Says no to everything: for hosts that can't ask.
#[derive(Clone, Copy, Debug, Default)]
pub struct Refuse;

impl Confirm for Refuse {
    fn confirm<'a>(&'a self, _question: &'a str) -> BoxFuture<'a, bool> {
        Box::pin(async { false })
    }
    fn can_ask(&self) -> bool {
        false
    }
}

/// Where cloak-send's relay is, and the way to it, made when first needed
/// (so a session that sends nothing starts no tunnel).
pub trait LinkSource: Send + Sync {
    /// The link to the relay.
    fn link(&self) -> BoxFuture<'_, Result<cloak_send::Link, String>>;
}

/// Reports progress: done so far, the total if known, a message.
pub type Progress = Arc<dyn Fn(f64, Option<f64>, Option<&str>) + Send + Sync>;

/// What a tool does, for the client to decide how careful to be (MCP's
/// tool annotations).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Annotations {
    /// It changes nothing.
    #[serde(rename = "readOnlyHint")]
    pub read_only: bool,
    /// It may delete or overwrite something.
    #[serde(rename = "destructiveHint")]
    pub destructive: bool,
    /// Calling it twice with the same arguments does no more than once.
    #[serde(rename = "idempotentHint")]
    pub idempotent: bool,
    /// It reaches outside this machine.
    #[serde(rename = "openWorldHint")]
    pub open_world: bool,
}

impl Annotations {
    /// Changes nothing, stays on this machine.
    pub const READ_ONLY: Annotations = Annotations {
        read_only: true,
        destructive: false,
        idempotent: true,
        open_world: false,
    };
}

/// A tool an agent can call.
pub trait Tool: Send + Sync {
    /// Its name (`memory_search`): letters, digits and `_`.
    fn name(&self) -> &str;
    /// A title for people.
    fn title(&self) -> &str;
    /// What it does and when to use it, for the model.
    fn description(&self) -> &str;
    /// The JSON Schema of its arguments (an object).
    fn input_schema(&self) -> Value;
    /// The JSON Schema of what it returns (an object), if it says.
    fn output_schema(&self) -> Option<Value> {
        None
    }
    /// What it does.
    fn annotations(&self) -> Annotations;
    /// Runs it. Errors are for the model to read.
    fn call<'a>(&'a self, args: Value, ctx: &'a Context) -> BoxFuture<'a, Result<Value, Error>>;
    /// Runs it, with the text the model should read if not the result as
    /// JSON (a fetched page's untrusted envelope, say). By default
    /// [`Tool::call`], and no text of its own.
    fn call_with_text<'a>(
        &'a self,
        args: Value,
        ctx: &'a Context,
    ) -> BoxFuture<'a, Result<(Value, Option<String>), Error>> {
        Box::pin(async move { self.call(args, ctx).await.map(|v| (v, None)) })
    }
}

/// The tool as MCP's `tools/list` describes it.
pub fn describe(tool: &dyn Tool) -> Value {
    let a = tool.annotations();
    let mut v = json!({
        "name": tool.name(),
        "title": tool.title(),
        "description": tool.description(),
        "inputSchema": tool.input_schema(),
        "annotations": {
            "title": tool.title(),
            "readOnlyHint": a.read_only,
            "destructiveHint": a.destructive,
            "idempotentHint": a.idempotent,
            "openWorldHint": a.open_world,
        },
    });
    if let Some(o) = tool.output_schema() {
        v["outputSchema"] = o;
    }
    v
}

/// What a call runs in: the agent's egress policy and session, how to ask
/// the user, how to reach cloak-send's relay, and where progress goes.
/// Cheap to clone.
#[derive(Clone)]
pub struct Context {
    egress: Egress,
    confirm: Arc<dyn Confirm>,
    link: Option<Arc<dyn LinkSource>>,
    progress: Option<Progress>,
    memory: Option<String>,
}

impl Context {
    /// A context for `egress`'s agent and session, that can't ask the user
    /// (risky actions are refused) and can't send.
    pub fn new(egress: Egress) -> Context {
        Context {
            egress,
            confirm: Arc::new(Refuse),
            link: None,
            progress: None,
            memory: None,
        }
    }

    /// Keeps the memory tools' entries in the namespace `name` instead of
    /// the agent's own (a coding agent's per-project memory, say).
    pub fn with_memory(mut self, name: &str) -> Context {
        self.memory = Some(name.to_string());
        self
    }

    /// The namespace the memory tools use: [`Context::with_memory`]'s, or
    /// the agent's name.
    pub fn memory_namespace(&self) -> &str {
        self.memory.as_deref().unwrap_or_else(|| self.agent())
    }

    /// Asks the user with `confirm`.
    pub fn with_confirm(mut self, confirm: Arc<dyn Confirm>) -> Context {
        self.confirm = confirm;
        self
    }

    /// Reaches cloak-send's relay with `link` (for sending).
    pub fn with_link(mut self, link: Arc<dyn LinkSource>) -> Context {
        self.link = Some(link);
        self
    }

    /// Uses `egress` instead (the same session's policy with a host the
    /// user let through added, say: [`Egress::with_allowed`]).
    pub fn with_egress(mut self, egress: Egress) -> Context {
        self.egress = egress;
        self
    }

    /// Reports progress to `progress`.
    pub fn with_progress(mut self, progress: Progress) -> Context {
        self.progress = Some(progress);
        self
    }

    /// The egress policy.
    pub fn egress(&self) -> &Egress {
        &self.egress
    }

    /// The session.
    pub fn session(&self) -> &Arc<Session> {
        self.egress.session()
    }

    /// The agent.
    pub fn agent(&self) -> &str {
        self.egress.agent()
    }

    /// The settings folder.
    pub fn dir(&self) -> &Path {
        self.egress.dir()
    }

    /// Asks the user.
    pub async fn confirm(&self, question: &str) -> bool {
        self.confirm.confirm(question).await
    }

    /// The asker, to hand on.
    pub fn confirmer(&self) -> &dyn Confirm {
        &*self.confirm
    }

    /// Reports progress, if anyone listens.
    pub fn progress(&self, done: f64, total: Option<f64>, message: Option<&str>) {
        if let Some(p) = &self.progress {
            p(done, total, message);
        }
    }

    /// The link to cloak-send's relay.
    pub async fn link(&self) -> Result<cloak_send::Link, Error> {
        match &self.link {
            Some(l) => l.link().await.map_err(Error::Failed),
            None => Err(Error::Failed(
                "this host can't reach cloak-send's relay (no link given)".into(),
            )),
        }
    }
}

/// Groups of tools, turned on together (`cloak mcp --tools web,seal`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Group {
    /// `web_fetch`, `web_search` (cloak-web).
    Web,
    /// `send_message`, `send_file`: to you and allowed contacts.
    Send,
    /// `seal`: encrypt for you or contacts.
    Seal,
    /// `open_sealed`: decrypt what was sealed for you, each time asking.
    Open,
    /// `memory_*`: the agent's encrypted memory.
    Memory,
    /// `secrets_list`: which credentials there are (never their values).
    Secrets,
    /// `egress_status`, `egress_check`, `audit_log`, `exfil_check`:
    /// read-only, always on.
    Policy,
}

impl Group {
    /// The safe set: web, seal, memory (and policy, always on).
    pub const DEFAULT: [Group; 4] = [Group::Web, Group::Seal, Group::Memory, Group::Policy];

    /// Every group.
    pub const ALL: [Group; 7] = [
        Group::Web,
        Group::Send,
        Group::Seal,
        Group::Open,
        Group::Memory,
        Group::Secrets,
        Group::Policy,
    ];

    /// Its name.
    pub fn name(self) -> &'static str {
        match self {
            Group::Web => "web",
            Group::Send => "send",
            Group::Seal => "seal",
            Group::Open => "open",
            Group::Memory => "memory",
            Group::Secrets => "secrets",
            Group::Policy => "policy",
        }
    }

    /// `web,send,seal` (or `all`, `default`); policy is always added.
    pub fn parse_list(text: &str) -> Result<Vec<Group>, String> {
        let mut out = vec![Group::Policy];
        for word in text.split(',').map(str::trim).filter(|w| !w.is_empty()) {
            let add: Vec<Group> = match word {
                "all" => Group::ALL.to_vec(),
                "default" => Group::DEFAULT.to_vec(),
                w => vec![*Group::ALL.iter().find(|g| g.name() == w).ok_or_else(|| {
                    format!(
                        "`{w}` isn't a tool group: web, send, seal, open, memory, secrets (or all)"
                    )
                })?],
            };
            out.extend(add);
        }
        out.sort();
        out.dedup();
        Ok(out)
    }
}

/// A set of tools, by name.
#[derive(Clone, Default)]
pub struct Registry {
    tools: Vec<Arc<dyn Tool>>,
}

impl Registry {
    /// No tools.
    pub fn new() -> Registry {
        Registry::default()
    }

    /// cloak-agents' own tools in these groups.
    pub fn with_groups(groups: &[Group]) -> Registry {
        let mut r = Registry::new();
        for g in groups {
            for t in crate::tools::group(*g) {
                r.add(t);
            }
        }
        r
    }

    /// Adds a tool, replacing any of the same name.
    pub fn add(&mut self, tool: Arc<dyn Tool>) -> &mut Registry {
        self.tools.retain(|t| t.name() != tool.name());
        self.tools.push(tool);
        self
    }

    /// Takes a tool out.
    pub fn remove(&mut self, name: &str) -> bool {
        let n = self.tools.len();
        self.tools.retain(|t| t.name() != name);
        self.tools.len() != n
    }

    /// The tool called `name`.
    pub fn get(&self, name: &str) -> Option<&Arc<dyn Tool>> {
        self.tools.iter().find(|t| t.name() == name)
    }

    /// All of them.
    pub fn tools(&self) -> &[Arc<dyn Tool>] {
        &self.tools
    }

    /// Runs `name` with `args` (an object; `null` is taken as `{}`). Known
    /// credential values are taken out of what it returns.
    pub async fn call(&self, name: &str, args: Value, ctx: &Context) -> Result<Value, Error> {
        self.call_with_text(name, args, ctx).await.map(|(v, _)| v)
    }

    /// Like [`Registry::call`], with the text for the model, if the tool
    /// has one (see [`Tool::call_with_text`]); scrubbed too.
    pub async fn call_with_text(
        &self,
        name: &str,
        args: Value,
        ctx: &Context,
    ) -> Result<(Value, Option<String>), Error> {
        let tool = self
            .get(name)
            .ok_or_else(|| Error::Invalid(format!("no tool called `{name}`")))?;
        let args = match args {
            Value::Null => json!({}),
            Value::Object(_) => args,
            _ => return Err(Error::Invalid("the arguments must be an object".into())),
        };
        let scrubber = ctx.egress().scrubber();
        let (mut out, text) = tool
            .call_with_text(args, ctx)
            .await
            .map_err(|e| e.scrubbed(scrubber))?;
        // What a tool read here (a sealed file, a memory) is this
        // machine's: the guard asks before its distinctive words leave.
        if !tool.annotations().open_world {
            match &text {
                Some(t) => ctx.session().note_local(t),
                None => ctx.session().note_local(&out.to_string()),
            }
        }
        scrubber.scrub_json(&mut out);
        Ok((out, text.map(|t| scrubber.scrub(&t))))
    }
}

/// Reads a tool's arguments into `T`, saying what's wrong for the model.
pub fn parse_args<T: serde::de::DeserializeOwned>(args: Value) -> Result<T, Error> {
    serde_json::from_value(args).map_err(|e| Error::Invalid(format!("bad arguments: {e}")))
}

/// What `cloak mcp`'s extra tools are built for.
pub struct Extra {
    /// The agent.
    pub agent: String,
    /// `--computer`.
    pub computer: bool,
}

/// Builds tools `cloak mcp` adds to its own (cloak's computer tool,
/// which lives in cloak-code).
pub type ExtraTools = Box<dyn FnOnce(&Extra) -> Result<Vec<Arc<dyn Tool>>, String>>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn groups() {
        assert_eq!(
            Group::parse_list("seal, memory").unwrap(),
            [Group::Seal, Group::Memory, Group::Policy]
        );
        assert_eq!(Group::parse_list("").unwrap(), [Group::Policy]);
        assert_eq!(Group::parse_list("all").unwrap().len(), 7);
        assert!(Group::parse_list("shell").is_err());
    }
}
