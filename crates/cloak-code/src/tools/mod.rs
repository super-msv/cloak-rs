//! The tools the model can use, behind one [`Tool`] trait.
//!
//! Other crates plug in here: cloak-agents' tools (cloak-web's fetch and
//! search among them) become [`Tool`]s through a small adapter
//! ([`crate::agents`]); MCP servers arrive through [`mcp`].
//! Everything a tool does still goes through the same host
//! ([`crate::agent::ToolHost`]): permissions, secrets by reference,
//! scrubbing, taint.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use serde_json::Value;
use tokio::sync::mpsc::UnboundedSender;
use tokio_util::sync::CancellationToken;

pub use crate::checkpoint::Journal;
use crate::model::ToolSpec;
use crate::permissions::Kind;
use crate::sandbox::Sandbox;
use crate::secrets::Secrets;
use crate::skills::Skill;

pub mod browser;
pub mod editor;
pub mod fs;
pub mod held;
pub mod interact;
pub mod mcp;
pub mod misc;
pub mod nofollow;
pub mod shell;

/// What a tool gets to work with.
#[derive(Clone)]
pub struct Context {
    /// The project's root: edits outside it ask.
    pub root: PathBuf,
    /// Where relative paths start.
    pub cwd: PathBuf,
    /// How commands run.
    pub sandbox: Arc<Sandbox>,
    /// Secrets, for `$CLOAK_SECRET_NAME` in commands.
    pub secrets: Arc<Secrets>,
    /// Background commands.
    pub jobs: Arc<shell::Jobs>,
    /// The to-do list.
    pub todos: Arc<Mutex<Vec<misc::Todo>>>,
    /// The permission mode, shared with the tool host (`exit_plan`
    /// switches it when a plan is approved).
    pub mode: Arc<Mutex<crate::permissions::Mode>>,
    /// Plans presented with `exit_plan` this turn, moved into the
    /// session when it ends.
    pub plans: Arc<Mutex<Vec<interact::Plan>>>,
    /// File changes, by turn: checkpoints for /rewind and /undo.
    pub journal: Arc<Mutex<Journal>>,
    /// Skills, loaded on demand.
    pub skills: Arc<Vec<Skill>>,
    /// Fires when the user interrupts.
    pub cancel: CancellationToken,
    /// cloak-agents' side: the egress policy, the session (and its
    /// taint), the credentials to scrub.
    pub agents: cloak_agents::tool::Context,
    /// Where the running call's events go, when someone can answer
    /// questions (set for each call).
    pub events: Option<UnboundedSender<crate::agent::UiEvent>>,
    /// More working folders (`--add-dir`): reading and writing there is
    /// like in the project.
    pub dirs: Arc<Vec<PathBuf>>,
    /// Hosts the user let through this session (the egress-approval
    /// question), shared by the web tools and the sandbox's proxy.
    pub hosts: Arc<crate::agents::HostApprovals>,
}

impl Context {
    /// `path` as an absolute, normalized path.
    pub fn resolve(&self, path: &str) -> PathBuf {
        let p = expand_home(path);
        crate::permissions::normalize(&self.cwd, Path::new(&p))
    }

    /// `path` for rules and display: relative to the root when inside it.
    pub fn relative(&self, path: &Path) -> String {
        match path.strip_prefix(&self.root) {
            Ok(r) if !r.as_os_str().is_empty() => r.to_string_lossy().replace('\\', "/"),
            Ok(_) => ".".into(),
            Err(_) => path.to_string_lossy().into_owned(),
        }
    }

    /// The project and the folders added with `--add-dir`.
    pub fn roots(&self) -> Vec<&Path> {
        std::iter::once(self.root.as_path())
            .chain(self.dirs.iter().map(PathBuf::as_path))
            .collect()
    }

    /// Whether `path` is inside the project, or a folder added with
    /// `--add-dir`.
    pub fn inside(&self, path: &Path) -> bool {
        crate::permissions::inside(&self.root, path)
            || self
                .dirs
                .iter()
                .any(|d| crate::permissions::inside(d, path))
    }
}

/// `~/x` with the home folder.
pub fn expand_home(p: &str) -> String {
    match (p.strip_prefix("~/"), std::env::var("HOME")) {
        (Some(rest), Ok(home)) => format!("{home}/{rest}"),
        _ => p.to_string(),
    }
}

/// What a tool returns.
#[derive(Clone, Debug, Default)]
pub struct Output {
    /// For the model.
    pub content: String,
    /// It failed.
    pub is_error: bool,
    /// It came from outside (web, MCP, downloads): taints the session.
    pub untrusted: bool,
    /// For the user, instead of the content (a diff, say).
    pub display: Option<String>,
    /// Images for the model (the read tool's), metadata already off:
    /// they follow the results, for models that take them.
    pub images: Vec<crate::images::Image>,
}

impl Output {
    /// A successful result.
    pub fn ok(content: impl Into<String>) -> Output {
        Output {
            content: content.into(),
            ..Output::default()
        }
    }

    /// A failure.
    pub fn error(content: impl Into<String>) -> Output {
        Output {
            content: content.into(),
            is_error: true,
            ..Output::default()
        }
    }

    /// With images for the model.
    pub fn with_images(mut self, images: Vec<crate::images::Image>) -> Output {
        self.images = images;
        self
    }

    /// With something else to show the user.
    pub fn show(mut self, display: String) -> Output {
        self.display = Some(display);
        self
    }
}

tokio::task_local! {
    /// The call's pinned target ([`Tool::pin`]): kept beside the input,
    /// never in it, so nothing the model or a hook writes can set it.
    static PIN: Option<String>;
}

/// Runs `f` (a permission check, a preview) with `pin` as the call's
/// pinned target ([`pinned_target`]).
pub fn with_pin<R>(pin: Option<String>, f: impl FnOnce() -> R) -> R {
    PIN.sync_scope(pin, f)
}

/// Runs `f` (the call itself) with `pin` as its pinned target.
pub async fn run_pinned<F: std::future::Future>(pin: Option<String>, f: F) -> F::Output {
    PIN.scope(pin, f).await
}

/// The pinned target of the call being checked or run, if any.
pub fn pinned_target() -> Option<String> {
    PIN.try_with(Clone::clone).ok().flatten()
}

/// `input` without the keys that start with `_` and that the tool's
/// schema doesn't name: nothing internal (a pinned target, say) may come
/// from the model or a hook.
pub fn without_internal(input: Value, spec: &ToolSpec) -> Value {
    let mut v = input;
    if let Some(o) = v.as_object_mut() {
        let named = &spec.schema["properties"];
        o.retain(|k, _| !k.starts_with('_') || named.get(k).is_some());
    }
    v
}

/// A tool.
#[async_trait::async_trait]
pub trait Tool: Send + Sync {
    /// Its name and schema, as the model sees them.
    fn spec(&self) -> ToolSpec;

    /// What kind of thing it does, for permissions.
    fn kind(&self) -> Kind;

    /// What a call acts on, for rules: a command, a project-relative path,
    /// a URL. Empty if nothing in particular.
    fn subject(&self, _input: &Value, _ctx: &Context) -> String {
        String::new()
    }

    /// Why a call looks risky, if it does (asks even in auto mode).
    fn risky(&self, _input: &Value, _ctx: &Context) -> Option<String> {
        None
    }

    /// Why a call touches a protected path, if it does
    /// ([`crate::permissions::protected`]): that always asks, in every
    /// mode, and no allow rule or "don't ask again" lifts it.
    fn protected(&self, _input: &Value, _ctx: &Context) -> Option<String> {
        None
    }

    /// Why this call asks every time, if it does, for something a rule
    /// on its subject can't speak for (a command asking for devices the
    /// session doesn't allow): no mode, allow rule, "don't ask again" or
    /// hook lifts it.
    fn always_asks(&self, _input: &Value, _ctx: &Context) -> Option<String> {
        None
    }

    /// What the permission check decides on, pinned for `run` to hold to
    /// (the file a path really leads to now, links followed), so a link
    /// swapped in while the user is asked can't redirect the call. It's
    /// kept beside the input ([`with_pin`], [`run_pinned`]), never in it:
    /// the checks, the preview and the run read it with
    /// [`pinned_target`].
    fn pin(&self, _input: &Value, _ctx: &Context) -> Option<String> {
        None
    }

    /// Why it can't run in offline mode ("nothing leaves this machine"),
    /// if it can't: it reaches the network itself, or runs something the
    /// sandbox can't keep off it. None: it stays on this machine.
    fn offline(&self, _input: &Value, _ctx: &Context) -> Option<String> {
        None
    }

    /// One line for the user: `Read src/main.rs`.
    fn summary(&self, input: &Value) -> String {
        let name = self.spec().name;
        match input.as_object().and_then(|o| o.values().next()) {
            Some(Value::String(s)) => format!("{name} {}", one_line(s, 80)),
            _ => name,
        }
    }

    /// What it would change, shown when asking (a diff).
    fn preview(&self, _input: &Value, _ctx: &Context) -> Option<String> {
        None
    }

    /// The display size, if this is the computer tool and the provider
    /// may offer it as its own computer tool ([`crate::computer`]).
    fn native_computer(&self) -> Option<(u32, u32)> {
        None
    }

    /// How many of its latest screenshots the model is sent again, if
    /// this is the computer tool.
    fn keep_screenshots(&self) -> Option<usize> {
        None
    }

    /// Runs it.
    async fn run(&self, input: Value, ctx: &Context) -> Output;
}

/// The first line of `s`, at most `n` characters.
pub fn one_line(s: &str, n: usize) -> String {
    let line = s.lines().next().unwrap_or("");
    let mut out: String = line.chars().take(n).collect();
    if line.chars().count() > n || s.lines().nth(1).is_some() {
        out.push('…');
    }
    out
}

/// Which tools a session keeps (by name and tool).
pub type Keep = Arc<dyn Fn(&str, &dyn Tool) -> bool + Send + Sync>;

/// The tools of a session.
#[derive(Clone, Default)]
pub struct Registry {
    tools: BTreeMap<String, Arc<dyn Tool>>,
    /// The MCP servers, whose tools come and go during the session.
    mcp: Option<Arc<mcp::hub::Hub>>,
    /// Which of the MCP servers' tools are kept ([`Registry::filter`]).
    keep: Option<Keep>,
}

impl Registry {
    /// The built-in tools.
    pub fn builtin() -> Registry {
        let mut r = Registry::default();
        r.add(Arc::new(fs::Read));
        r.add(Arc::new(fs::Write));
        r.add(Arc::new(fs::Edit));
        r.add(Arc::new(fs::Glob));
        r.add(Arc::new(fs::Grep));
        r.add(Arc::new(shell::Shell));
        r.add(Arc::new(shell::JobsTool));
        r.add(Arc::new(misc::TodoTool));
        r.add(Arc::new(misc::SkillTool));
        r.add(Arc::new(interact::ExitPlan));
        r.add(Arc::new(interact::AskUser));
        r
    }

    /// Adds (or replaces) a tool.
    pub fn add(&mut self, tool: Arc<dyn Tool>) {
        self.tools.insert(tool.spec().name, tool);
    }

    /// Takes the MCP servers' tools from `hub`, as they are at each
    /// moment (servers come, go and change their lists).
    pub fn set_mcp(&mut self, hub: Arc<mcp::hub::Hub>) {
        self.mcp = Some(hub);
    }

    /// The MCP servers, if this registry follows them.
    pub fn mcp(&self) -> Option<&Arc<mcp::hub::Hub>> {
        self.mcp.as_ref()
    }

    /// Every tool now: the fixed ones and the MCP servers'.
    fn all(&self) -> BTreeMap<String, Arc<dyn Tool>> {
        let mut all = self.tools.clone();
        for t in self.mcp_tools() {
            all.entry(t.spec().name).or_insert(t);
        }
        all
    }

    /// The MCP servers' tools now, those kept.
    fn mcp_tools(&self) -> Vec<Arc<dyn Tool>> {
        let Some(h) = &self.mcp else {
            return Vec::new();
        };
        h.tools()
            .into_iter()
            .filter(|t| {
                self.keep
                    .as_ref()
                    .is_none_or(|k| k(&t.spec().name, t.as_ref()))
            })
            .collect()
    }

    /// A tool by name (`agent` finds `task`, the subagent tool, too).
    pub fn get(&self, name: &str) -> Option<Arc<dyn Tool>> {
        if let Some(t) = self.tools.get(name) {
            return Some(t.clone());
        }
        if name.starts_with("mcp__")
            && let Some(t) = self.mcp_tools().into_iter().find(|t| t.spec().name == name)
        {
            return Some(t);
        }
        match name {
            "agent" | "Agent" | "Task" => self.tools.get(crate::subagent::TOOL).cloned(),
            _ => None,
        }
    }

    /// The tools `keep` says yes to (by name and tool), as they are now.
    pub fn subset(&self, keep: impl Fn(&str, &dyn Tool) -> bool) -> Registry {
        Registry {
            tools: self
                .all()
                .into_iter()
                .filter(|(n, t)| keep(n, t.as_ref()))
                .collect(),
            mcp: None,
            keep: None,
        }
    }

    /// The tools `keep` says yes to, still with the MCP servers: their
    /// tools as they come and go, `keep` asked of each (and their
    /// resources and prompts, through [`Registry::mcp`]).
    pub fn filter(&self, keep: Keep) -> Registry {
        let tools = self
            .tools
            .iter()
            .filter(|(n, t)| keep(n, t.as_ref()))
            .map(|(n, t)| (n.clone(), t.clone()))
            .collect();
        let keep = match self.keep.clone() {
            Some(before) => Arc::new(move |n: &str, t: &dyn Tool| before(n, t) && keep(n, t)),
            None => keep,
        };
        Registry {
            tools,
            mcp: self.mcp.clone(),
            keep: Some(keep),
        }
    }

    /// Every tool's spec, in name order (stable for the prompt cache).
    pub fn specs(&self) -> Vec<ToolSpec> {
        self.all().values().map(|t| t.spec()).collect()
    }

    /// The tools' names.
    pub fn names(&self) -> Vec<String> {
        self.all().keys().cloned().collect()
    }
}

/// `text` cut to about `max` characters, keeping the start and the end.
pub fn truncate_middle(text: &str, max: usize) -> String {
    if text.len() <= max {
        return text.to_string();
    }
    let half = max / 2;
    let mut start = half;
    while !text.is_char_boundary(start) {
        start -= 1;
    }
    let mut end = text.len() - half;
    while !text.is_char_boundary(end) {
        end += 1;
    }
    format!(
        "{}\n\n[... {} characters cut ...]\n\n{}",
        &text[..start],
        end - start,
        &text[end..]
    )
}

/// A required string field.
pub fn field<'a>(input: &'a Value, name: &str) -> Result<&'a str, Output> {
    if let Some(raw) = input.get("_invalid_json") {
        return Err(Output::error(format!(
            "the tool call's input wasn't valid JSON (cut off?): {}",
            one_line(&raw.to_string(), 200)
        )));
    }
    input
        .get(name)
        .and_then(Value::as_str)
        .ok_or_else(|| Output::error(format!("missing `{name}`")))
}

#[cfg(test)]
pub(crate) mod testing {
    use super::*;

    /// A context in a temporary folder, with commands unsandboxed.
    pub fn context(dir: &Path) -> Context {
        Context {
            root: dir.to_path_buf(),
            cwd: dir.to_path_buf(),
            sandbox: Arc::new(Sandbox::off("tests")),
            secrets: Secrets::new(&dir.join(".secrets-test")),
            jobs: Arc::new(shell::Jobs::default()),
            todos: Arc::default(),
            mode: Arc::default(),
            plans: Arc::default(),
            journal: Arc::default(),
            skills: Arc::new(Vec::new()),
            cancel: CancellationToken::new(),
            agents: crate::agents::context(crate::agents::test_egress(dir), None),
            events: None,
            dirs: Arc::default(),
            hosts: Arc::default(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn truncation_keeps_both_ends() {
        let t = "a".repeat(100) + &"b".repeat(100);
        let out = truncate_middle(&t, 50);
        assert!(out.starts_with("aaaa") && out.ends_with("bbbb") && out.contains("cut"));
        assert_eq!(truncate_middle("short", 50), "short");
        let multi = "é".repeat(100);
        truncate_middle(&multi, 51);
    }
}
