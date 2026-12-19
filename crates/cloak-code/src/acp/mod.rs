//! `cloak code acp`: cloak-code as an [Agent Client Protocol] agent, so an
//! editor that speaks ACP (Zed, and others) can drive it over stdio.
//!
//! JSON-RPC 2.0, one message per line (see [`rpc`]). What's implemented,
//! of protocol version 1:
//!
//! - `initialize`: the version (cloak-code speaks 1 only: asked for
//!   another, it answers 1, and the editor decides whether to go on), the
//!   capabilities (`loadSession`, images and embedded context in prompts;
//!   no audio; no MCP servers from the editor) and no authentication;
//! - `session/new`, `session/load`: a cloak session each (`--ephemeral`
//!   keeps them in memory only); loading replays the conversation as
//!   updates first;
//! - `session/prompt`: a turn, streamed as `session/update`s (text,
//!   thinking, tool calls with their kind, locations and diffs, the to-do
//!   list as a plan), ending with the stop reason;
//! - `session/cancel`: stops the turn (the prompt then ends `cancelled`);
//! - `session/set_mode`: ask, accept-edits, plan, auto, offline (leaving
//!   offline asks first, as in the terminal);
//! - `session/request_permission` to the editor, for every question the
//!   terminal would ask (see [`permission`]);
//! - the editor's `fs/read_text_file`, `fs/write_text_file` and
//!   `terminal/*`, when it offers them, behind all of cloak's checks (see
//!   [`crate::tools::editor`]);
//! - `_com.cloak-rs/session_info` (a request, and a notification when it
//!   changes): the route, the privacy label, the sandbox, offline and
//!   ephemeral, for the editor to show. `session/new` and `session/load`
//!   carry the same in `_meta["com.cloak-rs/session_info"]`. Named in the
//!   reverse-DNS form the protocol recommends for extensions, and
//!   advertised in `agentCapabilities._meta`; the older names
//!   (`_cloak/session_info`, `_meta.cloak`) are still answered.
//!
//! Nothing goes to stderr unless `--debug` asks for it (and stdout is the
//! protocol's). Untrusted text (the model's, tools', files') is only ever
//! data in a JSON string, cleaned as for the terminal.
//!
//! [Agent Client Protocol]: https://agentclientprotocol.com

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use base64::Engine;
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite};
use tokio::sync::mpsc::unbounded_channel;
use tokio_util::sync::CancellationToken;

use crate::agent::ToolHost;
use crate::permissions::Mode;
use crate::setup::{self, App, Resume};

mod bridge;
pub mod permission;
pub mod rpc;
pub mod updates;

use bridge::Bridge;
pub use bridge::Offered;
use rpc::{Error, Incoming, Peer, code};

/// The ACP version cloak-code speaks.
pub const PROTOCOL_VERSION: u64 = 1;

/// cloak-code's extension: the session's route and privacy facts, as a
/// `_meta` key (and capability) and, with a leading `_`, as a method.
pub const SESSION_INFO: &str = "com.cloak-rs/session_info";

/// [`SESSION_INFO`]'s method name.
pub const SESSION_INFO_METHOD: &str = "_com.cloak-rs/session_info";

/// The method's name before it took the reverse-DNS form, still answered.
const LEGACY_SESSION_INFO_METHOD: &str = "_cloak/session_info";

/// The `_meta` of `session/new` and `session/load`: the session info,
/// under its name and under the older `cloak`.
fn session_meta(app: &App) -> Value {
    let info = updates::info(app);
    json!({SESSION_INFO: info.clone(), "cloak": info})
}

/// One session.
struct Session {
    app: tokio::sync::Mutex<App>,
    host: Arc<ToolHost>,
    /// The running prompt's, to cancel it.
    cancel: Mutex<Option<CancellationToken>>,
    /// Notes for the model and the editor, from a mode switch while a
    /// prompt ran.
    notes: Mutex<Vec<String>>,
    /// Things to tell the editor with the next prompt (start-up warnings).
    notices: Mutex<Vec<String>>,
    /// The mode the editor knows.
    mode: Mutex<Mode>,
}

/// The server.
struct Server {
    base: setup::Options,
    peer: Peer,
    offered: Mutex<Option<Offered>>,
    sessions: Mutex<HashMap<String, Arc<Session>>>,
    /// Ids for the questions it makes up (leaving offline).
    asks: std::sync::atomic::AtomicU32,
}

/// Serves ACP on `r` and `w` until `r` ends: sessions built from `base`
/// (its `cwd` and `resume` are each session's own).
pub async fn serve<R, W>(base: setup::Options, r: R, w: W) -> Result<(), String>
where
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin + Send + 'static,
{
    let peer = Peer::new(w);
    let server = Arc::new(Server {
        base,
        peer: peer.clone(),
        offered: Mutex::default(),
        sessions: Mutex::default(),
        asks: Default::default(),
    });
    let mut lines = tokio::io::BufReader::new(r).lines();
    let mut tasks = tokio::task::JoinSet::new();
    loop {
        let line = match lines.next_line().await {
            Ok(Some(l)) => l,
            Ok(None) => break,
            Err(e) => {
                // Not UTF-8, say: answered like any other bad line.
                tracing::debug!("acp: reading: {e}");
                peer.respond(
                    Value::Null,
                    Err(Error::new(code::PARSE, "parse error: not UTF-8 text")),
                );
                continue;
            }
        };
        if line.trim().is_empty() {
            continue;
        }
        match peer.receive(&line) {
            Some(Incoming::Request { id, method, params }) => {
                // Each in its own task: a prompt runs while cancels and the
                // editor's answers come in.
                let s = server.clone();
                tasks.spawn(async move {
                    let r = s.request(&method, params).await;
                    s.peer.respond(id, r);
                });
            }
            Some(Incoming::Notification { method, params }) => {
                server.notification(&method, &params)
            }
            None => {}
        }
        while tasks.try_join_next().is_some() {}
    }
    // The editor went: stop what runs, end and save the sessions.
    let sessions: Vec<Arc<Session>> = server.sessions.lock().unwrap().values().cloned().collect();
    for s in &sessions {
        if let Some(c) = s.cancel.lock().unwrap().as_ref() {
            c.cancel();
        }
    }
    peer.close();
    while tasks.join_next().await.is_some() {}
    for s in sessions {
        let mut app = s.app.lock().await;
        app.agent.end("other").await;
        if let Some(c) = &app.cli {
            c.stop().await;
        }
        if let Err(e) = app.save() {
            tracing::debug!("acp: saving the session: {e}");
        }
    }
    Ok(())
}

/// A string param.
fn string<'a>(p: &'a Value, key: &str) -> Result<&'a str, Error> {
    p.get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| Error::params(format!("`{key}` (a string) is missing")))
}

/// A prompt's content as the message's text, the part of it that is
/// the editor's context (files, selections: this machine's, not typed),
/// and its images.
fn input(blocks: &[Value]) -> Result<(String, String, Vec<crate::images::Image>), Error> {
    let mut text = String::new();
    let mut context = String::new();
    let mut images = Vec::new();
    let add = |t: &str, text: &mut String| {
        if !text.is_empty() && !text.ends_with('\n') {
            text.push('\n');
        }
        text.push_str(t);
    };
    for b in blocks {
        match b["type"].as_str() {
            Some("text") => add(b["text"].as_str().unwrap_or(""), &mut text),
            // A file named, not sent: the model can read it with its tools
            // (asking where it must).
            Some("resource_link") => {
                let uri = b["uri"].as_str().unwrap_or("");
                let name = b["name"].as_str().unwrap_or(uri);
                add(&format!("[attached: {name} ({uri})]"), &mut text);
            }
            Some("resource") => {
                let r = &b["resource"];
                let uri = r["uri"].as_str().unwrap_or("");
                match r["text"].as_str() {
                    Some(t) => {
                        let block = format!("<context uri={:?}>\n{t}\n</context>", uri);
                        context.push_str(t);
                        add(&block, &mut text);
                    }
                    None => {
                        return Err(Error::params(format!(
                            "{uri}: only text resources can go in a prompt"
                        )));
                    }
                }
            }
            Some("image") => {
                let data = b["data"].as_str().unwrap_or("");
                let bytes = base64::engine::general_purpose::STANDARD
                    .decode(data)
                    .map_err(|e| Error::params(format!("an image isn't base64: {e}")))?;
                let name = b["uri"]
                    .as_str()
                    .and_then(|u| u.rsplit('/').next())
                    .unwrap_or("image");
                images.push(crate::images::prepare(&bytes, name).map_err(Error::params)?);
            }
            Some("audio") => return Err(Error::params("audio isn't supported")),
            Some(other) => {
                return Err(Error::params(format!(
                    "a content block of type `{}` isn't supported",
                    cloak_reqwest::safe::line(other)
                )));
            }
            None => return Err(Error::params("a content block has a `type`")),
        }
    }
    Ok((text, context, images))
}

impl Server {
    async fn request(&self, method: &str, p: Value) -> Result<Value, Error> {
        if method != "initialize" && self.offered.lock().unwrap().is_none() {
            return Err(Error::new(code::INVALID_REQUEST, "call `initialize` first"));
        }
        match method {
            "initialize" => self.initialize(&p),
            "authenticate" => Err(Error::params(
                "cloak-code needs no authentication (it offers no methods)",
            )),
            "session/new" => self.new_session(&p).await,
            "session/load" => self.load_session(&p).await,
            "session/prompt" => self.prompt(&p).await,
            "session/set_mode" => self.set_mode(&p).await,
            SESSION_INFO_METHOD | LEGACY_SESSION_INFO_METHOD => {
                let s = self.session(&p)?;
                let app = s.app.lock().await;
                Ok(json!({"cloak": updates::info(&app)}))
            }
            _ => Err(Error::new(
                code::METHOD_NOT_FOUND,
                format!("there's no method `{}`", cloak_reqwest::safe::line(method)),
            )),
        }
    }

    fn notification(&self, method: &str, p: &Value) {
        if method == "session/cancel"
            && let Ok(s) = self.session(p)
            && let Some(c) = s.cancel.lock().unwrap().as_ref()
        {
            c.cancel();
        }
        // Others (extensions included) are ignored, as the protocol says.
    }

    fn initialize(&self, p: &Value) -> Result<Value, Error> {
        let Some(asked) = p.get("protocolVersion").and_then(Value::as_u64) else {
            return Err(Error::params("`protocolVersion` (a number) is missing"));
        };
        if asked != PROTOCOL_VERSION {
            tracing::debug!(
                "acp: the editor asked for version {asked}; answering {PROTOCOL_VERSION}"
            );
        }
        *self.offered.lock().unwrap() = Some(Offered::from(&p["clientCapabilities"]));
        Ok(json!({
            // The one it speaks, whatever was asked: the editor decides.
            "protocolVersion": PROTOCOL_VERSION,
            "agentCapabilities": {
                "loadSession": true,
                "promptCapabilities": {"image": true, "audio": false, "embeddedContext": true},
                "mcpCapabilities": {"http": false, "sse": false},
                "_meta": {SESSION_INFO: true},
            },
            "authMethods": [],
            "agentInfo": {"name": "cloak-code", "title": "cloak-code",
                          "version": env!("CARGO_PKG_VERSION")},
        }))
    }

    fn session(&self, p: &Value) -> Result<Arc<Session>, Error> {
        let id = string(p, "sessionId")?;
        self.sessions
            .lock()
            .unwrap()
            .get(id)
            .cloned()
            .ok_or_else(|| Error::new(code::NOT_FOUND, "there's no such session"))
    }

    /// Builds a session's app in `cwd`.
    async fn build(&self, p: &Value, resume: Resume) -> Result<App, Error> {
        let cwd = std::path::PathBuf::from(string(p, "cwd")?);
        if !cwd.is_absolute() {
            return Err(Error::params("`cwd` is an absolute path"));
        }
        if !cwd.is_dir() {
            return Err(Error::params(format!("{} isn't a folder", cwd.display())));
        }
        let mut o = self.base.clone();
        o.cwd = cwd.canonicalize().unwrap_or(cwd);
        o.resume = resume;
        o.interactive = true;
        let app = setup::build(o).await.map_err(Error::internal)?;
        let _ = app.agent.host.limits.set(Arc::new(
            crate::limits::Limits::new(None, None, None, Default::default(), &app.price_api())
                .with_settings(crate::limits::CompactSettings::from_config(&app.config)),
        ));
        Ok(app)
    }

    /// Keeps `app` as a session; returns `session/new`'s answer.
    fn adopt(&self, app: App, p: &Value) -> (Arc<Session>, Value) {
        let mut notices = app.warnings.clone();
        if p["mcpServers"].as_array().is_some_and(|a| !a.is_empty()) {
            notices.push(
                "The editor's MCP servers aren't used: cloak-code runs its own, with their \
                 approvals (`cloak code mcp add`, or the project's .mcp.json)."
                    .into(),
            );
        }
        let id = app.agent.session.id.clone();
        let mode = app.agent.host.mode();
        let reply = json!({"sessionId": id, "modes": updates::modes(mode),
                           "_meta": session_meta(&app)});
        let s = Arc::new(Session {
            host: app.agent.host.clone(),
            app: tokio::sync::Mutex::new(app),
            cancel: Mutex::default(),
            notes: Mutex::default(),
            notices: Mutex::new(notices),
            mode: Mutex::new(mode),
        });
        self.sessions.lock().unwrap().insert(id, s.clone());
        (s, reply)
    }

    async fn new_session(&self, p: &Value) -> Result<Value, Error> {
        let app = self.build(p, Resume::New).await?;
        Ok(self.adopt(app, p).1)
    }

    async fn load_session(&self, p: &Value) -> Result<Value, Error> {
        let id = string(p, "sessionId")?.to_string();
        let known = self.sessions.lock().unwrap().get(&id).cloned();
        let s = match known {
            Some(s) => s,
            None => {
                let app = self.build(p, Resume::Id(id.clone())).await?;
                if app.agent.session.id != id {
                    return Err(Error::new(code::NOT_FOUND, "there's no such session"));
                }
                self.adopt(app, p).0
            }
        };
        let Ok(app) = s.app.try_lock() else {
            return Err(Error::new(
                code::INVALID_REQUEST,
                "the session is running a prompt",
            ));
        };
        for u in updates::replay(&s.host, &app.agent.session.messages) {
            self.peer
                .notify("session/update", json!({"sessionId": id, "update": u}));
        }
        let mode = s.host.mode();
        *s.mode.lock().unwrap() = mode;
        Ok(json!({"modes": updates::modes(mode), "_meta": session_meta(&app)}))
    }

    async fn prompt(&self, p: &Value) -> Result<Value, Error> {
        let s = self.session(p)?;
        let blocks = p["prompt"]
            .as_array()
            .ok_or_else(|| Error::params("`prompt` (a list of content blocks) is missing"))?;
        let (text, context, images) = input(blocks)?;
        let Ok(mut app) = s.app.try_lock() else {
            return Err(Error::new(
                code::INVALID_REQUEST,
                "a prompt is already running in this session",
            ));
        };
        let token = CancellationToken::new();
        *s.cancel.lock().unwrap() = Some(token.clone());
        let id = app.agent.session.id.clone();
        let offered = self.offered.lock().unwrap().unwrap_or_default();
        let bridge = Arc::new(Bridge {
            peer: self.peer.clone(),
            session: id.clone(),
            offered,
            running: Arc::default(),
            terminals: Arc::default(),
            changes: Mutex::default(),
        });
        let mut turn = updates::Turn::new(
            self.peer.clone(),
            id,
            s.host.clone(),
            bridge.clone(),
            *s.mode.lock().unwrap(),
        );
        // What waited for this prompt.
        let notices = std::mem::take(&mut *s.notices.lock().unwrap());
        for n in notices {
            turn.event(crate::agent::UiEvent::Notice { text: n });
        }
        app.agent
            .notes
            .extend(std::mem::take(&mut *s.notes.lock().unwrap()));
        // Your words go out; the editor's context is this machine's.
        let session = app.agent.host.ctx.agents.session().clone();
        session.note_user(&text);
        if !context.is_empty() {
            session.note_local(&context);
        }
        for r in app.include_mentioned(&text) {
            if let Err(e) = r {
                turn.event(crate::agent::UiEvent::Notice { text: e });
            }
        }
        crate::checkpoint::begin(&app.agent, &text);
        let (tx, mut rx) = unbounded_channel();
        let agent = &mut app.agent;
        let cancel = token.clone();
        let run = crate::tools::editor::scope(bridge, async move {
            agent.turn_with(&text, images, &tx, &cancel).await;
        });
        let show = async {
            while let Some(ev) = rx.recv().await {
                turn.event(ev);
            }
        };
        // Polled in this order every time (no rotation): whatever the turn
        // sent before it waits (on the editor, say) is shown first, so a
        // call is announced before the editor is asked to act for it.
        futures_util::future::join(run, show).await;
        turn.finish();
        *s.mode.lock().unwrap() = turn.mode();
        *s.cancel.lock().unwrap() = None;
        if let Err(e) = app.save() {
            tracing::debug!("acp: saving the session: {e}");
        }
        let stop = match turn.stop.as_str() {
            _ if token.is_cancelled() => "cancelled",
            "interrupted" => "cancelled",
            "end_turn" => "end_turn",
            "max_tokens" => "max_tokens",
            "refusal" => "refusal",
            s if crate::limits::Stop::from_code(s).is_some() => "max_turn_requests",
            _ => match turn.error {
                Some(e) => return Err(Error::internal(e)),
                None => "end_turn",
            },
        };
        Ok(json!({"stopReason": stop}))
    }

    async fn set_mode(&self, p: &Value) -> Result<Value, Error> {
        let s = self.session(p)?;
        let want = string(p, "modeId")?;
        let mode = Mode::CYCLE
            .iter()
            .copied()
            .find(|&m| updates::mode_id(m) == want)
            .ok_or_else(|| {
                Error::params("no such mode: ask, accept-edits, plan, auto or offline")
            })?;
        let now = s.host.mode();
        if mode == now {
            return Ok(json!({}));
        }
        if mode != Mode::Offline && now != Mode::Offline {
            match s.app.try_lock() {
                Ok(mut app) => app.agent.set_mode(mode),
                // Mid-prompt: from the next call on; the model reads why
                // with the next message.
                Err(_) => {
                    *s.host.mode.lock().unwrap() = mode;
                    s.notes.lock().unwrap().push(mode.note().to_string());
                }
            }
            *s.mode.lock().unwrap() = mode;
            return Ok(json!({}));
        }
        let Ok(mut app) = s.app.try_lock() else {
            return Err(Error::new(
                code::INVALID_REQUEST,
                "offline mode switches between prompts: wait for this one, or cancel it",
            ));
        };
        let id = app.agent.session.id.clone();
        if mode == Mode::Offline {
            let notes = app.go_offline().await.map_err(Error::internal)?;
            s.notices.lock().unwrap().extend(notes);
        } else {
            // As in the terminal: letting traffic out again asks first.
            let route = match app.network.plan_online() {
                Ok(p) => crate::net::plan_label(&p),
                Err(e) => format!("no route ({e})"),
            };
            let n = self.asks.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
            let call = format!("cloak-mode-{n}");
            let title = "Allow traffic out of this machine again?";
            self.peer.notify(
                "session/update",
                json!({"sessionId": id, "update": {"sessionUpdate": "tool_call",
                    "toolCallId": call, "title": title, "kind": "switch_mode",
                    "status": "pending"}}),
            );
            let r = self
                .peer
                .request(
                    "session/request_permission",
                    json!({"sessionId": id, "toolCall": {"toolCallId": call, "title": title,
                        "content": [{"type": "content", "content": {"type": "text", "text":
                            format!("Web tools, commands' connections and cloud models would go via {route}.")}}]},
                        "options": [
                            {"optionId": "leave", "name": "Allow traffic out again", "kind": "allow_once"},
                            {"optionId": "stay", "name": "Stay offline", "kind": "reject_once"},
                        ]}),
                )
                .await;
            let yes = r.is_ok_and(|v| {
                v["outcome"]["outcome"] == "selected" && v["outcome"]["optionId"] == "leave"
            });
            self.peer.notify(
                "session/update",
                json!({"sessionId": id, "update": {"sessionUpdate": "tool_call_update",
                    "toolCallId": call, "status": if yes { "completed" } else { "failed" }}}),
            );
            if !yes {
                return Err(Error::new(
                    code::INVALID_REQUEST,
                    "still offline: nothing leaves this machine",
                ));
            }
            if let Some(n) = app.leave_offline(mode) {
                s.notices.lock().unwrap().push(n);
            }
        }
        *s.mode.lock().unwrap() = app.agent.host.mode();
        // The route changed: the editor can show it.
        self.peer.notify(
            SESSION_INFO_METHOD,
            json!({"sessionId": id, "cloak": updates::info(&app)}),
        );
        Ok(json!({}))
    }
}

#[cfg(test)]
mod tests;
