//! A turn's events as ACP `session/update`s: text and thinking as chunks,
//! tool calls with their kind, locations and diffs, permission questions
//! as `session/request_permission`, mode changes, the to-do list as a
//! plan. And a saved conversation replayed the same way (`session/load`).
//!
//! Every piece of text from elsewhere (the model, a tool, a file) is made
//! safe first, as for the terminal ([`crate::ui::sanitize`]), and always
//! goes as a JSON string: data for the editor to show, never anything it
//! acts on.

use std::sync::Arc;

use cloak_reqwest::safe;
use serde_json::{Value, json};

use super::bridge::Bridge;
use super::permission::Offer;
use super::rpc::Peer;
use crate::agent::{ToolHost, UiEvent};
use crate::model::{Block, Message, Role};
use crate::permissions::{Kind, Mode};
use crate::tools::interact::{Purpose, Reply};

/// Files bigger than this aren't shown as diffs.
const DIFF_MAX: u64 = 1 << 20;

/// A mode's id in ACP.
pub fn mode_id(m: Mode) -> &'static str {
    match m {
        Mode::Ask => "ask",
        Mode::AcceptEdits => "accept-edits",
        Mode::Plan => "plan",
        Mode::Auto => "auto",
        Mode::Offline => "offline",
    }
}

/// The modes, as `session/new` lists them.
pub fn modes(current: Mode) -> Value {
    let all: Vec<Value> = Mode::CYCLE
        .iter()
        .map(|&m| {
            let (name, what) = match m {
                Mode::Ask => ("Ask", "Reads are free; edits and commands ask."),
                Mode::AcceptEdits => (
                    "Accept edits",
                    "Edits in the project are free; commands ask.",
                ),
                Mode::Plan => ("Plan", "Read-only: look around and plan."),
                Mode::Auto => ("Auto", "Everything runs except what looks risky."),
                Mode::Offline => (
                    "Offline",
                    "Nothing leaves this machine: a local model, no web, no network.",
                ),
            };
            json!({"id": mode_id(m), "name": name, "description": what})
        })
        .collect();
    json!({"currentModeId": mode_id(current), "availableModes": all})
}

/// ACP's kind for a tool.
pub fn kind(name: &str, k: Option<Kind>) -> &'static str {
    match name {
        "read" => "read",
        "glob" | "grep" | "web_search" => "search",
        "edit" | "write" => "edit",
        "shell" | "jobs" => "execute",
        "web_fetch" => "fetch",
        "exit_plan" => "switch_mode",
        "task" | "agent" | "todo" | "ask_user" => "think",
        _ => match k {
            Some(Kind::Read) => "read",
            Some(Kind::Edit) => "edit",
            Some(Kind::Exec) => "execute",
            Some(Kind::Network) => "fetch",
            _ => "other",
        },
    }
}

/// The file a call is about, with a line where it has one.
fn location(host: &ToolHost, input: &Value) -> Vec<Value> {
    let Some(p) = input
        .get("path")
        .or_else(|| input.get("file_path"))
        .and_then(Value::as_str)
        .filter(|p| !p.is_empty())
    else {
        return Vec::new();
    };
    let path = for_editor(&host.ctx.resolve(p));
    match input.get("offset").and_then(Value::as_u64) {
        Some(line) => vec![json!({"path": path, "line": line})],
        None => vec![json!({"path": path})],
    }
}

/// A path as editors take it: on Windows without the `\\?\` prefix that
/// resolving adds (`\\?\C:\x` is `C:\x`; network paths keep it).
pub(crate) fn for_editor(p: &std::path::Path) -> std::path::PathBuf {
    let s = p.to_string_lossy();
    match s.strip_prefix(r"\\?\") {
        Some(rest) if rest.as_bytes().get(1) == Some(&b':') => rest.into(),
        _ => p.to_path_buf(),
    }
}

/// A change as ACP's diff content: the whole text before (none for a new
/// file) and after, secrets scrubbed.
fn diff_content(host: &ToolHost, path: &std::path::Path, old: Option<&str>, new: &str) -> Value {
    let _ = host.ctx.secrets.load_all();
    let ours = host.ctx.secrets.scrubber();
    let theirs = host.ctx.agents.egress().scrubber();
    let scrub = |t: &str| theirs.scrub(&ours.scrub(t));
    let path = for_editor(path);
    json!({"type": "diff", "path": path, "oldText": old.map(scrub), "newText": scrub(new)})
}

/// The change an edit or write would make, as it stands now (asked
/// before it runs: the file is as the call will find it). None: not a
/// change it can show (another tool, a big or binary file, an edit that
/// won't apply).
fn proposed(host: &ToolHost, name: &str, input: &Value) -> Option<Value> {
    if !matches!(name, "edit" | "write") {
        return None;
    }
    let path = host.ctx.resolve(input["path"].as_str()?);
    let old = match std::fs::metadata(&path) {
        Ok(m) if m.len() > DIFF_MAX => return None,
        Ok(_) => Some(std::fs::read_to_string(&path).ok()?),
        Err(_) => None,
    };
    let new = match name {
        "write" => input["content"].as_str()?.to_string(),
        _ => crate::tools::fs::Edit::apply(old.as_deref()?, input).ok()?,
    };
    Some(diff_content(host, &path, old.as_deref(), &new))
}

fn text(t: &str) -> Value {
    json!({"type": "content", "content": {"type": "text", "text": t}})
}

/// A known tool call.
struct Call {
    id: String,
    name: String,
    input: Value,
    started: bool,
    asked: bool,
    done: bool,
}

/// One turn's mapping, with what it has sent so far.
pub struct Turn {
    pub(super) peer: Peer,
    pub(super) session: String,
    pub(super) host: Arc<ToolHost>,
    pub(super) bridge: Arc<Bridge>,
    calls: Vec<Call>,
    mode: Mode,
    asks: u32,
    /// Why it stopped (the agent's word).
    pub stop: String,
    /// The error that ended it.
    pub error: Option<String>,
}

impl Turn {
    /// A turn's mapping for `session`, its mode as the editor knows it.
    pub(super) fn new(
        peer: Peer,
        session: String,
        host: Arc<ToolHost>,
        bridge: Arc<Bridge>,
        mode: Mode,
    ) -> Turn {
        Turn {
            peer,
            session,
            host,
            bridge,
            calls: Vec::new(),
            mode,
            asks: 0,
            stop: String::new(),
            error: None,
        }
    }

    fn update(&self, u: Value) {
        self.peer.notify(
            "session/update",
            json!({"sessionId": self.session, "update": u}),
        );
    }

    fn chunk(&self, kind: &str, t: &str) {
        if !t.is_empty() {
            self.update(json!({"sessionUpdate": kind, "content": {"type": "text", "text": t}}));
        }
    }

    fn tool(&self, name: &str) -> Option<Arc<dyn crate::tools::Tool>> {
        self.host.registry.get(name)
    }

    fn title(&self, name: &str, input: &Value) -> String {
        let t = self
            .tool(name)
            .map(|t| t.summary(input))
            .unwrap_or_else(|| name.to_string());
        safe::line(&t).into_owned()
    }

    /// A tool call the model made: shown as pending.
    fn announce(&mut self, id: &str, name: &str, input: &Value) {
        let k = kind(name, self.tool(name).map(|t| t.kind()));
        self.update(json!({"sessionUpdate": "tool_call", "toolCallId": id,
            "title": self.title(name, input), "kind": k, "status": "pending",
            "locations": location(&self.host, input), "rawInput": input}));
        self.calls.push(Call {
            id: id.to_string(),
            name: name.to_string(),
            input: input.clone(),
            started: false,
            asked: false,
            done: false,
        });
    }

    /// The change a finished edit or write made, as the tool reported it.
    fn made(&self, call: &Call) -> Option<Value> {
        if !matches!(call.name.as_str(), "edit" | "write") {
            return None;
        }
        let p = call.input["path"].as_str()?;
        let pinned = crate::permissions::resolve_links(&self.host.ctx.resolve(p));
        let mut changes = self.bridge.changes.lock().unwrap();
        let i = changes
            .iter()
            .rposition(|(path, _, _)| same_file(path, &pinned))?;
        let (path, old, new) = changes.remove(i);
        Some(diff_content(&self.host, &path, old.as_deref(), &new))
    }

    /// The turn is over: calls that never finished (interrupted, or not
    /// run) are shown as failed.
    pub fn finish(&mut self) {
        for c in self.calls.iter().filter(|c| !c.done) {
            self.update(
                json!({"sessionUpdate": "tool_call_update", "toolCallId": c.id,
                "status": "failed"}),
            );
        }
        self.calls.iter_mut().for_each(|c| c.done = true);
    }

    /// Handles one event.
    pub fn event(&mut self, mut ev: UiEvent) {
        crate::ui::sanitize(&mut ev);
        match ev {
            UiEvent::Text { text } => self.chunk("agent_message_chunk", &text),
            UiEvent::Thinking { text } => self.chunk("agent_thought_chunk", &text),
            UiEvent::Message { message } if message.role == Role::Assistant => {
                for (id, name, input) in message.tool_uses() {
                    if !self.calls.iter().any(|c| c.id == id) {
                        self.announce(&id, &name, &input);
                    }
                }
            }
            UiEvent::ToolStart { id, summary } => {
                *self.bridge.running.lock().unwrap() = Some(id.clone());
                match self.calls.iter_mut().find(|c| c.id == id) {
                    Some(c) => {
                        c.started = true;
                        self.update(
                            json!({"sessionUpdate": "tool_call_update", "toolCallId": id,
                            "status": "in_progress"}),
                        );
                    }
                    // A backend running its own loop says only this.
                    None => {
                        self.update(json!({"sessionUpdate": "tool_call", "toolCallId": id,
                            "title": safe::line(&summary), "kind": "other",
                            "status": "in_progress"}));
                        self.calls.push(Call {
                            id,
                            name: String::new(),
                            input: Value::Null,
                            started: true,
                            asked: false,
                            done: false,
                        });
                    }
                }
            }
            UiEvent::ToolDone {
                id,
                summary,
                output,
                is_error,
                ..
            } => {
                {
                    let mut r = self.bridge.running.lock().unwrap();
                    if r.as_deref() == Some(id.as_str()) {
                        *r = None;
                    }
                }
                let call = self.calls.iter().position(|c| c.id == id);
                if let Some(i) = call {
                    self.calls[i].done = true;
                }
                let call = call.map(|i| &self.calls[i]);
                let mut content = Vec::new();
                match call.filter(|_| !is_error).and_then(|c| self.made(c)) {
                    Some(d) => content.push(d),
                    None => content.push(text(&output)),
                }
                for (c, t) in self.bridge.terminals.lock().unwrap().iter() {
                    if c.as_deref() == Some(id.as_str()) {
                        content.push(json!({"type": "terminal", "terminalId": t}));
                    }
                }
                let mut u = json!({"sessionUpdate": "tool_call_update", "toolCallId": id,
                    "status": if is_error { "failed" } else { "completed" },
                    "content": content, "rawOutput": {"output": output, "is_error": is_error}});
                if call.is_none() {
                    u["title"] = safe::line(&summary).into_owned().into();
                }
                self.update(u);
                if call.is_some_and(|c| c.name == "todo") {
                    self.plan();
                }
            }
            UiEvent::Ask(ask) => self.ask(ask),
            UiEvent::Question(q) => self.question(q),
            UiEvent::Notice { text } => {
                self.chunk("agent_message_chunk", &format!("\n\n※ {text}\n\n"))
            }
            UiEvent::Retrying { reason, seconds } => self.chunk(
                "agent_message_chunk",
                &format!("\n\n※ {reason}: trying again in {seconds:.0}s\n\n"),
            ),
            UiEvent::Error { text } => {
                self.chunk("agent_message_chunk", &format!("\n\n✗ {text}\n\n"));
                self.error = Some(text);
            }
            UiEvent::Done { stop } => self.stop = stop,
            UiEvent::Subagent(s) => self.subagent(&s),
            _ => {}
        }
        self.mode_changed();
    }

    /// A subagent moved on: its `task` call's title says what it's doing
    /// (`explore(Find callers) · running Grep x · 3 tools · 12s`).
    fn subagent(&mut self, s: &crate::subagent::Status) {
        if s.depth != 1 || !s.running() {
            return;
        }
        let Some(c) = self.calls.iter().find(|c| {
            crate::subagent::is_task(&c.name)
                && !c.done
                && c.input["description"].as_str().map(str::trim) == Some(s.description.trim())
        }) else {
            return;
        };
        let (doing, _) = crate::ui::agents_view::doing(s, std::time::Instant::now());
        let title = format!(
            "{}({}) · {doing} · {} tool{} · {}",
            s.agent,
            s.description,
            s.calls.len(),
            if s.calls.len() == 1 { "" } else { "s" },
            crate::ui::spinner::elapsed(s.elapsed())
        );
        self.update(
            json!({"sessionUpdate": "tool_call_update", "toolCallId": c.id,
            "title": safe::line(&title), "status": "in_progress"}),
        );
    }

    /// Tells the editor when the mode changed under it (a plan approved,
    /// a hook).
    pub fn mode_changed(&mut self) {
        let now = self.host.mode();
        if now != self.mode {
            self.mode = now;
            self.update(json!({"sessionUpdate": "current_mode_update",
                               "currentModeId": mode_id(now)}));
        }
    }

    /// The mode the editor was last told.
    pub fn mode(&self) -> Mode {
        self.mode
    }

    fn plan(&self) {
        let todos = self.host.ctx.todos.lock().unwrap().clone();
        let entries: Vec<Value> = todos
            .iter()
            .map(|t| {
                let status = match t.status.as_str() {
                    "completed" => "completed",
                    "in_progress" => "in_progress",
                    _ => "pending",
                };
                json!({"content": safe::line(&t.content), "priority": "medium", "status": status})
            })
            .collect();
        self.update(json!({"sessionUpdate": "plan", "entries": entries}));
    }

    /// A permission question: put to the editor, its answer sent back.
    fn ask(&mut self, ask: crate::agent::Ask) {
        let offer = Offer::of(&ask);
        // The call it's about: the next one to run (calls run in order),
        // if it's of that tool. A subagent's question, or one about a
        // connection, has a call of its own.
        let ours =
            ask.host.is_none() && ask.egress.is_none() && !ask.reason.starts_with("subagent ");
        let found = self
            .calls
            .iter_mut()
            .find(|c| !c.started && !c.asked && !c.done)
            .filter(|c| ours && c.name == ask.tool);
        let mut content = vec![text(&ask.reason)];
        let (id, of_call) = match found {
            Some(c) => {
                c.asked = true;
                let (id, name, input) = (c.id.clone(), c.name.clone(), c.input.clone());
                // The change it asks about, shown in the call too.
                if let Some(d) = proposed(&self.host, &name, &input) {
                    self.update(
                        json!({"sessionUpdate": "tool_call_update", "toolCallId": id,
                        "content": [d.clone()]}),
                    );
                    content.push(d);
                }
                (id, true)
            }
            None => {
                // A subagent's call or a connection: a call of its own.
                self.asks += 1;
                let id = format!("cloak-ask-{}", self.asks);
                let k = match &offer.host {
                    Some(_) => "fetch",
                    None => kind(&ask.tool, self.tool(&ask.tool).map(|t| t.kind())),
                };
                self.update(json!({"sessionUpdate": "tool_call", "toolCallId": id,
                    "title": safe::line(&ask.summary), "kind": k, "status": "pending"}));
                (id, false)
            }
        };
        if let Some(p) = &ask.preview
            && content.len() == 1
        {
            content.push(text(&format!("```diff\n{p}\n```")));
        }
        if let Some(d) = &ask.detail {
            content.push(text(d));
        }
        let params = json!({"sessionId": self.session, "toolCall": {
                "toolCallId": id, "title": safe::line(&ask.summary), "content": content},
            "options": offer.options()});
        let peer = self.peer.clone();
        let session = self.session.clone();
        tokio::spawn(async move {
            let r = peer.request("session/request_permission", params).await;
            let answer = offer.answer(r.as_ref().map_err(drop));
            if !of_call {
                let yes = !matches!(answer, crate::agent::Answer::No(_));
                peer.notify(
                    "session/update",
                    json!({"sessionId": session, "update": {"sessionUpdate": "tool_call_update",
                        "toolCallId": id, "status": if yes { "completed" } else { "failed" }}}),
                );
            }
            let _ = ask.reply.send(answer);
        });
    }

    /// A tool's question (`ask_user`, `exit_plan`): its choices as options.
    fn question(&mut self, q: crate::tools::interact::Question) {
        let id = self.bridge.running.lock().unwrap().clone();
        let id = match id {
            Some(id) => id,
            None => {
                self.asks += 1;
                format!("cloak-ask-{}", self.asks)
            }
        };
        if q.choices.is_empty() {
            // ACP has no free-text question: say so, and the tool tells
            // the model nobody answered.
            self.chunk(
                "agent_message_chunk",
                &format!(
                    "\n\n※ {}: the editor can't take a typed answer here; answer in your next \
                     message\n\n",
                    safe::line(&q.title)
                ),
            );
            let _ = q.reply.send(Reply::Dismissed);
            return;
        }
        let mut options: Vec<Value> = q
            .choices
            .iter()
            .enumerate()
            .map(|(i, c)| {
                let name = if c.detail.is_empty() {
                    safe::line(&c.label).into_owned()
                } else {
                    format!("{} — {}", safe::line(&c.label), safe::line(&c.detail))
                };
                let no = q.purpose == Purpose::Plan && c.label.starts_with("No");
                json!({"optionId": format!("choice-{i}"), "name": name,
                       "kind": if no { "reject_once" } else { "allow_once" }})
            })
            .collect();
        options.push(json!({"optionId": "dismiss", "name": "Dismiss", "kind": "reject_once"}));
        let mut content = Vec::new();
        if let Some(b) = &q.body {
            content.push(text(&safe::text(b)));
        }
        let params = json!({"sessionId": self.session, "toolCall": {
                "toolCallId": id, "title": safe::line(&q.title), "content": content},
            "options": options});
        let peer = self.peer.clone();
        let n = q.choices.len();
        tokio::spawn(async move {
            let r = peer.request("session/request_permission", params).await;
            let reply = r
                .ok()
                .filter(|v| v["outcome"]["outcome"] == "selected")
                .and_then(|v| {
                    v["outcome"]["optionId"]
                        .as_str()
                        .and_then(|s| s.strip_prefix("choice-"))
                        .and_then(|i| i.parse::<usize>().ok())
                })
                .filter(|&i| i < n)
                .map_or(Reply::Dismissed, Reply::Chose);
            let _ = q.reply.send(reply);
        });
    }
}

/// A saved conversation as updates: your messages, the answers, the
/// thinking, the tool calls and what they returned.
pub fn replay(host: &ToolHost, messages: &[Message]) -> Vec<Value> {
    let mut out = Vec::new();
    let mut names = std::collections::HashMap::new();
    let clean = |t: &str| safe::text(t).into_owned();
    for m in messages {
        for b in &m.content {
            match (m.role, b) {
                (Role::User, Block::Text { text }) => {
                    // cloak's own notes to the model aren't yours.
                    if text.starts_with("<system-note>") || text.starts_with("<hook-output") {
                        continue;
                    }
                    out.push(json!({"sessionUpdate": "user_message_chunk",
                        "content": {"type": "text", "text": clean(text)}}));
                }
                (Role::Assistant, Block::Text { text }) => out
                    .push(json!({"sessionUpdate": "agent_message_chunk",
                        "content": {"type": "text", "text": clean(text)}})),
                (Role::Assistant, Block::Thinking { text, .. }) => out
                    .push(json!({"sessionUpdate": "agent_thought_chunk",
                        "content": {"type": "text", "text": clean(text)}})),
                (_, Block::ToolUse { id, name, input }) => {
                    names.insert(id.clone(), name.clone());
                    let t = host.registry.get(name);
                    let title = t
                        .as_ref()
                        .map_or_else(|| name.clone(), |t| t.summary(input));
                    out.push(json!({"sessionUpdate": "tool_call", "toolCallId": id,
                        "title": safe::line(&title), "kind": kind(name, t.map(|t| t.kind())),
                        "status": "pending", "locations": location(host, input),
                        "rawInput": input}));
                }
                (
                    _,
                    Block::ToolResult {
                        id,
                        content,
                        is_error,
                    },
                ) => out.push(
                    json!({"sessionUpdate": "tool_call_update", "toolCallId": id,
                    "status": if *is_error { "failed" } else { "completed" },
                    "content": [text(&clean(content))]}),
                ),
                _ => {}
            }
        }
    }
    out
}

/// The route and privacy facts the editor can show for a session (in
/// `_meta["com.cloak-rs/session_info"]` of `session/new` and
/// `session/load`, and `_com.cloak-rs/session_info`).
pub fn info(app: &crate::setup::App) -> Value {
    let pconf = app.config.provider(&app.provider).unwrap_or_default();
    let local = app.route.starts_with("local");
    let direct = app.network.is_direct() && !local;
    let offline = app.network.is_offline();
    json!({
        "provider": app.provider,
        "model": app.agent.session.model,
        "route": if offline { "local only: nothing leaves this machine (offline mode)".to_string() }
                 else { app.route.clone() },
        "direct": app.tone == crate::net::Tone::Warning,
        "privacy": crate::config::privacy_label(&app.provider, &pconf, direct),
        "sandbox": app.sandbox.label(),
        "offline": offline,
        "ephemeral": app.ephemeral,
        "cwd": app.agent.host.ctx.cwd,
    })
}

/// The same file, however each path names it (Windows' short names and
/// `\\?\` prefixes, macOS's /var link).
fn same_file(a: &std::path::Path, b: &std::path::Path) -> bool {
    a == b
        || match (a.canonicalize(), b.canonicalize()) {
            (Ok(a), Ok(b)) => a == b,
            _ => false,
        }
}
