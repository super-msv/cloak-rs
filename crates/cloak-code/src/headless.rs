//! `-p`: no questions (anything that would ask is refused), output as
//! text, one JSON object, or JSON lines as it happens, in Claude Code's
//! shapes so its consumers work unchanged:
//!
//! - `{"type":"system","subtype":"init",...}` first: the session, model,
//!   tools, MCP servers, permission mode, and cloak's own fields (route,
//!   sandbox, provider, limits), which other consumers ignore;
//! - `{"type":"assistant","message":{...}}` for each model reply;
//! - `{"type":"user","message":{"content":[{"type":"tool_result",...}]}}`
//!   for the tool results going back;
//! - `{"type":"result",...}` at the end of each message's turn.
//!
//! cloak's other events come as `{"type":"system","subtype":...}`
//! (`notice`, `subagent`, `api_retry`). With `--input-format
//! stream-json`, user messages come on stdin as JSON lines
//! (`{"type":"user","message":{"role":"user","content":"..."}}`), one
//! turn each, until stdin ends.
//!
//! The exit code says how it ended: see [`exit`].

use std::io::Write;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use cloak_reqwest::safe;
use serde_json::{Value, json};
use tokio::io::AsyncBufReadExt;
use tokio::sync::mpsc::{UnboundedReceiver, unbounded_channel};
use tokio_util::sync::CancellationToken;

use crate::agent::UiEvent;
use crate::limits::Stop;
use crate::model::{Block, Message, Role, Usage};
use crate::setup::App;
use crate::slash::{self, Part, Source};

/// How `-p` prints.
#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
pub enum Format {
    /// The answer's text.
    Text,
    /// One JSON object at the end.
    Json,
    /// A JSON object per event, as they happen.
    StreamJson,
}

/// How `-p` reads its messages.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, clap::ValueEnum)]
pub enum InputFormat {
    /// One prompt: the arguments, or all of stdin.
    #[default]
    Text,
    /// User messages as JSON lines on stdin, a turn each.
    StreamJson,
}

/// `-p`'s exit codes.
pub mod exit {
    /// It went through.
    pub const OK: i32 = 0;
    /// Something else failed (the settings, the provider couldn't be
    /// set up).
    pub const ERROR: i32 = 1;
    /// The command line was wrong.
    pub const USAGE: i32 = 2;
    /// `--max-turns` stopped it.
    pub const MAX_TURNS: i32 = 3;
    /// `--max-cost` stopped it.
    pub const MAX_COST: i32 = 4;
    /// `--max-egress-bytes` stopped it.
    pub const MAX_EGRESS: i32 = 5;
    /// A tool call was refused for permission (a deny rule, a hook, or a
    /// question nobody could answer); the turn went on without it.
    pub const PERMISSION: i32 = 6;
    /// The model failed (its API, or the agent loop).
    pub const MODEL: i32 = 7;
    /// `--json-schema`: no answer matched, after the retries.
    pub const SCHEMA: i32 = 8;
    /// Interrupted (Ctrl+C, or an `interrupt` control request).
    pub const INTERRUPTED: i32 = 130;
}

/// How many times the model is asked again when its answer doesn't
/// match `--json-schema`.
pub const SCHEMA_RETRIES: usize = 2;

/// `-p`'s options.
#[derive(Default)]
pub struct Options {
    /// Output.
    pub format: Option<Format>,
    /// Input.
    pub input: InputFormat,
    /// `--json-schema`: the answer must be JSON matching it.
    pub schema: Option<Value>,
    /// `--include-partial-messages`: stream text as it comes
    /// (`stream_event`s).
    pub partial: bool,
    /// `--debug-file`: every event, as JSON lines.
    pub debug: Option<Arc<Mutex<std::fs::File>>>,
    /// `--no-wait-agents`: the result doesn't wait for background
    /// subagents (they stop with the run).
    pub no_wait_agents: bool,
}

/// Runs one prompt. Returns the exit code.
pub async fn run(app: App, prompt: &str, format: Format) -> i32 {
    run_with(
        app,
        prompt,
        Options {
            format: Some(format),
            ..Default::default()
        },
    )
    .await
}

/// Where events go.
struct Out {
    format: Format,
    partial: bool,
    debug: Option<Arc<Mutex<std::fs::File>>>,
    session: String,
}

impl Out {
    fn emit(&self, v: &Value) {
        if self.format == Format::StreamJson {
            let mut o = std::io::stdout().lock();
            let _ = writeln!(o, "{v}");
            let _ = o.flush();
        }
        self.debug(v);
    }

    fn debug(&self, v: &Value) {
        if let Some(f) = &self.debug {
            let _ = writeln!(f.lock().unwrap(), "{v}");
        }
    }

    fn system(&self, subtype: &str, mut fields: Value) {
        if let Value::Object(m) = &mut fields {
            m.insert("type".into(), "system".into());
            m.insert("subtype".into(), subtype.into());
            m.insert("session_id".into(), self.session.clone().into());
        }
        self.emit(&fields);
    }
}

/// A message's content as Claude Code's blocks.
fn blocks(m: &Message) -> Vec<Value> {
    m.content
        .iter()
        .map(|b| match b {
            Block::Text { text } => json!({"type": "text", "text": text}),
            Block::Thinking { text, signature } => {
                json!({"type": "thinking", "thinking": text, "signature": signature})
            }
            Block::ToolUse { id, name, input } => {
                json!({"type": "tool_use", "id": id, "name": name, "input": input})
            }
            Block::ToolResult {
                id,
                content,
                is_error,
            } => json!({"type": "tool_result", "tool_use_id": id, "content": content,
                        "is_error": is_error}),
            Block::Image {
                media_type, data, ..
            } => json!({"type": "image", "source": {
                "type": "base64", "media_type": media_type, "data": data,
            }}),
        })
        .collect()
}

fn usage_json(u: &Usage) -> Value {
    json!({"input_tokens": u.input, "output_tokens": u.output,
           "cache_read_input_tokens": u.cache_read, "cache_creation_input_tokens": u.cache_write})
}

fn minus(a: &Usage, b: &Usage) -> Usage {
    Usage {
        input: a.input.saturating_sub(b.input),
        output: a.output.saturating_sub(b.output),
        cache_read: a.cache_read.saturating_sub(b.cache_read),
        cache_write: a.cache_write.saturating_sub(b.cache_write),
    }
}

/// What one turn came to.
#[derive(Default)]
struct Turn {
    /// All the text, as streamed.
    streamed: String,
    /// The last reply's text.
    last: Option<String>,
    error: Option<String>,
    stop: String,
    /// Model replies.
    replies: u64,
}

impl Turn {
    fn answer(&self) -> String {
        self.last.clone().unwrap_or_else(|| self.streamed.clone())
    }
}

/// Background subagents finish, and their reports go to the model in
/// turns of their own, before the result: the last turn is the one
/// returned (with every turn's replies counted).
async fn wait_for_agents(
    app: &mut App,
    hub: &crate::subagent::Hub,
    mut t: Turn,
    out: &Out,
    token: &CancellationToken,
    cost: &mut Option<f64>,
) -> Turn {
    while t.error.is_none() && !token.is_cancelled() {
        tokio::select! {
            _ = hub.wait_all() => {}
            _ = token.cancelled() => {
                hub.cancel_all();
                break;
            }
        }
        if !hub.has_reports() {
            break;
        }
        let before = t.replies;
        t = turn(app, crate::subagent::WAKE, out, token, cost).await;
        t.replies += before;
    }
    t
}

/// Runs one turn and shows it.
async fn turn(
    app: &mut App,
    text: &str,
    out: &Out,
    cancel: &CancellationToken,
    cost: &mut Option<f64>,
) -> Turn {
    let (tx, mut rx) = unbounded_channel();
    crate::checkpoint::begin(&app.agent, text);
    let cli_spec = app.cli.as_ref().map(|c| c.spec());
    let limits = app.agent.host.limits();
    let model = app.agent.session.model.clone();
    let mut t = Turn::default();
    let mut total = app.agent.session.usage;
    let mut reply = Usage::default();
    let agent = &mut app.agent;
    let run = async move {
        agent.turn(text, &tx, cancel).await;
        drop(tx);
    };
    let show = async {
        let mut stdout = std::io::stdout();
        let mut stderr = std::io::stderr();
        let text_out = out.format == Format::Text;
        while let Some(ev) = rx.recv().await {
            if out.debug.is_some()
                && let Ok(v) = serde_json::to_value(&ev)
            {
                out.debug(&json!({"debug": v}));
            }
            match &ev {
                UiEvent::Text { text } => {
                    t.streamed.push_str(text);
                    if text_out {
                        let _ = write!(stdout, "{}", safe::text(text));
                        let _ = stdout.flush();
                    }
                    if out.partial {
                        out.emit(&json!({"type": "stream_event", "session_id": out.session,
                            "parent_tool_use_id": null,
                            "event": {"type": "content_block_delta", "index": 0,
                                      "delta": {"type": "text_delta", "text": text}}}));
                    }
                }
                UiEvent::ToolStart { summary, .. } if text_out => {
                    let _ = writeln!(stderr, "● {}", safe::line(summary));
                }
                // A refusal (a question -p can't ask, a rule) says why,
                // and how to allow it, under its tool.
                UiEvent::ToolDone {
                    output,
                    is_error: true,
                    ..
                } if text_out => {
                    for l in output.trim().lines().take(3) {
                        let _ = writeln!(stderr, "  ⎿ {}", safe::line(l));
                    }
                }
                UiEvent::Message { message } => match message.role {
                    Role::Assistant => {
                        t.replies += 1;
                        t.last = Some(message.text());
                        out.emit(&json!({"type": "assistant", "session_id": out.session,
                            "parent_tool_use_id": null,
                            "message": {"type": "message", "role": "assistant", "model": model,
                                        "content": blocks(message), "stop_reason": null,
                                        "usage": usage_json(&reply)}}));
                    }
                    Role::User => out.emit(&json!({"type": "user", "session_id": out.session,
                        "parent_tool_use_id": null,
                        "message": {"role": "user", "content": blocks(message)}})),
                },
                UiEvent::Usage { total: u, .. } => {
                    // The assistant event that follows carries this reply's.
                    reply = minus(u, &total);
                    total = *u;
                }
                UiEvent::Error { text } => {
                    t.error = Some(text.clone());
                    out.system("error", json!({"text": text}));
                }
                UiEvent::Notice { text } => {
                    if text_out {
                        let _ = writeln!(stderr, "※ {}", safe::text(text));
                    }
                    out.system("notice", json!({"text": text}));
                }
                UiEvent::Retrying { reason, seconds } => {
                    out.system(
                        "api_retry",
                        json!({"reason": reason, "retry_delay_ms": (seconds * 1000.0) as u64}),
                    );
                }
                UiEvent::Subagent(s) => {
                    if !s.running() {
                        if text_out {
                            let _ = writeln!(
                                stderr,
                                "  ⎿ {} {:?} ({} tool uses · {} tokens · {:.0}s · {})",
                                safe::line(&s.agent),
                                s.phase,
                                s.calls.len(),
                                s.tokens(),
                                s.elapsed().as_secs_f64(),
                                safe::line(&s.route)
                            );
                        }
                        if let Ok(v) = serde_json::to_value(s) {
                            out.system("subagent", json!({"status": v}));
                        }
                    }
                }
                UiEvent::Cost { usd } => {
                    *cost = Some(cost.unwrap_or(0.0) + usd);
                    if let Some(l) = &limits {
                        l.add_reported(*usd);
                    }
                    if text_out {
                        let _ = writeln!(
                            stderr,
                            "※ {}",
                            cli_spec
                                .map(|s| format!(
                                    "{}: {}",
                                    s.tool,
                                    crate::cli_backend::cost_note(s, *usd)
                                ))
                                .unwrap_or_default()
                        );
                    }
                }
                UiEvent::Done { stop } => t.stop = stop.clone(),
                _ => {}
            }
        }
    };
    tokio::join!(run, show);
    t
}

/// A user message from `--input-format stream-json`: its text, or why
/// the line isn't one (None: not a user message, skipped).
fn user_text(line: &str) -> Option<Result<String, String>> {
    let v: Value = match serde_json::from_str(line) {
        Ok(v) => v,
        Err(e) => return Some(Err(format!("not JSON: {e}"))),
    };
    if v["type"] != "user" {
        return None;
    }
    let content = &v["message"]["content"];
    Some(match content {
        Value::String(s) => Ok(s.clone()),
        Value::Array(a) => Ok(a
            .iter()
            .filter(|b| b["type"] == "text")
            .filter_map(|b| b["text"].as_str())
            .collect::<Vec<_>>()
            .join("\n")),
        _ => Err("a user message has message.content".into()),
    })
}

/// `-p "/name args"`: a custom command's text. None: not one. Err: it
/// can't run here (a project's not approved yet, or one that runs
/// commands, which -p can't approve).
fn command(app: &App, text: &str) -> Result<Option<String>, String> {
    let Some(rest) = text.trim_start().strip_prefix('/') else {
        return Ok(None);
    };
    let (name, args) = rest
        .split_once(char::is_whitespace)
        .unwrap_or((rest.trim(), ""));
    let dirs: Vec<_> = slash::dirs(&app.root)
        .into_iter()
        .filter(|(_, s, _)| !(app.config.safe_mode && *s == Source::Project))
        .collect();
    let all = app.plugins.with_commands(
        slash::load(&dirs, &app.agent.host.ctx.skills, &app.root, &[]),
        &[],
    );
    let Some(c) = all.iter().find(|c| c.name == name) else {
        return Ok(None);
    };
    let (file, body) = c.read()?;
    if c.source == Source::Project
        && !slash::Trust::new(crate::secrets::default_dir().as_deref())
            .trusted(&c.path, &c.trust_text(&file))
    {
        let from = match &c.plugin {
            Some(p) => format!("plugin {}", p.name),
            None => "this project".to_string(),
        };
        return Err(format!(
            "/{name} comes with {from} ({}) and isn't approved yet: run it once in `cloak \
             code` here, which shows what it does and asks",
            c.path.display()
        ));
    }
    let mut message = String::new();
    for p in slash::with_arguments(&slash::parts(&body), args) {
        match p {
            Part::Text(t) => message.push_str(&t),
            Part::Shell(_) => {
                return Err(format!(
                    "/{name} runs commands (!`...`), which -p can't approve: run it in `cloak code`"
                ));
            }
        }
    }
    Ok(Some(message.trim().to_string()))
}

/// The `init` event's fields.
fn init(app: &App, opts: &Options) -> Value {
    let host = &app.agent.host;
    let limits = host.limits();
    use crate::tools::mcp::hub::Status;
    let mcp: Vec<Value> = app
        .mcp
        .views()
        .into_iter()
        .map(|v| match &v.status {
            Status::Connected => json!({"name": v.name, "status": "connected"}),
            Status::Failed(e) => json!({"name": v.name, "status": "failed", "error": e}),
            // Claude Code's word for one waiting for approval.
            Status::Pending => json!({"name": v.name, "status": "needs-approval"}),
            s => json!({"name": v.name, "status": s.word()}),
        })
        .collect();
    let agents: Vec<String> = host
        .subagents
        .get()
        .map(|s| s.hub.defs().into_iter().map(|d| d.name).collect())
        .unwrap_or_default();
    let level = format!("{:?}", app.sandbox.level());
    let level = level.split('(').next().unwrap_or("").to_ascii_lowercase();
    json!({
        "cwd": app.agent.host.ctx.cwd,
        "model": app.agent.session.model,
        "tools": host.registry.names(),
        "mcp_servers": mcp,
        "permissionMode": crate::hooks::mode_name(host.mode()),
        "slash_commands": [],
        "agents": agents,
        "apiKeySource": "none",
        "output_style": "default",
        // cloak's own.
        "provider": app.provider,
        "route": app.route,
        "direct": app.tone == crate::net::Tone::Warning,
        "sandbox": app.sandbox.label(),
        "sandbox_level": level,
        "offline": app.config.offline,
        "safe_mode": app.config.safe_mode,
        "json_schema": opts.schema.is_some(),
        "limits": {
            "max_turns": limits.as_ref().and_then(|l| l.max_turns),
            "max_cost_usd": limits.as_ref().and_then(|l| l.max_cost),
            "max_egress_bytes": limits.as_ref().and_then(|l| l.max_egress),
        },
    })
}

/// The exit code for a turn that ended so.
fn code(t: &Turn, schema_failed: bool, refused: bool) -> i32 {
    if let Some(s) = Stop::from_code(&t.stop) {
        return match s {
            Stop::Turns => exit::MAX_TURNS,
            Stop::Cost => exit::MAX_COST,
            Stop::Egress => exit::MAX_EGRESS,
            // Goals run in the terminal UI only.
            Stop::Goal => exit::ERROR,
        };
    }
    if t.stop == "interrupted" {
        return exit::INTERRUPTED;
    }
    if t.error.is_some() {
        return exit::MODEL;
    }
    if schema_failed {
        return exit::SCHEMA;
    }
    if refused {
        return exit::PERMISSION;
    }
    exit::OK
}

fn subtype(code: i32) -> &'static str {
    match code {
        exit::OK | exit::PERMISSION => "success",
        exit::MAX_TURNS => "error_max_turns",
        exit::MAX_COST => "error_max_budget_usd",
        exit::MAX_EGRESS => "error_max_egress",
        exit::SCHEMA => "error_max_structured_output_retries",
        _ => "error_during_execution",
    }
}

/// Runs `-p`. Returns the exit code.
pub async fn run_with(mut app: App, prompt: &str, opts: Options) -> i32 {
    let format = opts.format.unwrap_or(Format::Text);
    // `/spec …`: runs a spec's tasks (see crate::specs::headless).
    if let Some(rest) = prompt.trim().strip_prefix("/spec")
        && (rest.is_empty() || rest.starts_with(char::is_whitespace))
    {
        return crate::specs::headless(app, rest.trim(), format).await;
    }
    // Subagents run in the background here too: each finishes, and its
    // report reaches the model, before the result (unless
    // --no-wait-agents).
    let hub = app.agent.host.subagents.get().map(|s| s.hub.clone());
    if let Some(h) = &hub {
        h.allow_background(true);
    }
    let cancel = Arc::new(Mutex::new(CancellationToken::new()));
    {
        let c = cancel.clone();
        tokio::spawn(async move {
            if tokio::signal::ctrl_c().await.is_ok() {
                c.lock().unwrap().cancel();
            }
        });
    }
    let out = Out {
        format,
        partial: opts.partial,
        debug: opts.debug.clone(),
        session: app.agent.session.id.clone(),
    };
    let mut stderr = std::io::stderr();
    for w in &app.warnings {
        let _ = writeln!(stderr, "cloak-code: {}", safe::text(&w.to_string()));
    }
    // Which session carries on (`-c`, `--resume`), and whether its last
    // turn was cut off.
    if app.options.resume != crate::setup::Resume::New && !app.agent.session.messages.is_empty() {
        let s = &app.agent.session;
        let _ = writeln!(
            stderr,
            "cloak-code: {}",
            safe::text(&crate::session::continuing(s))
        );
        if let Some(c) = &s.cut {
            let _ = writeln!(stderr, "cloak-code: {}", c.notice());
        }
    }
    // SIGTERM, SIGHUP (the window closing, on Windows): the turn stops
    // and the session saves, then it ends.
    crate::quit::watch(|| {});
    if let Some(c) = &app.cli {
        let _ = writeln!(stderr, "cloak-code: {}", c.spec().disclosure);
    }
    if let Some(l) = app.agent.host.limits()
        && l.max_cost.is_some()
        && app.cli.is_none()
        && crate::model::prices::find(&l.price_api, &app.agent.session.model).is_none()
    {
        let _ = writeln!(
            stderr,
            "cloak-code: warning: there's no price for {} at {}, so --max-cost can't be counted \
             and doesn't limit this run (cloak-code's price list: `cloak code` then /usage)",
            app.agent.session.model, app.provider
        );
    }
    out.system("init", init(&app, &opts));
    if let Some(s) = &opts.schema {
        app.agent.system.push_str(&format!(
            "\n\n# Answer format\n\nWhen you're done, your final message must be only a JSON \
             value matching this JSON Schema, with nothing before or after it:\n\n{s}"
        ));
    }

    // The messages: the prompt, then stdin's with stream-json.
    let mut lines: Option<UnboundedReceiver<String>> = None;
    if opts.input == InputFormat::StreamJson {
        let (tx, rx) = unbounded_channel();
        let c = cancel.clone();
        let session = out.session.clone();
        let echo = format == Format::StreamJson;
        tokio::spawn(async move {
            let mut r = tokio::io::BufReader::new(tokio::io::stdin()).lines();
            while let Ok(Some(line)) = r.next_line().await {
                if line.trim().is_empty() {
                    continue;
                }
                // Control requests act now, even mid-turn.
                if let Ok(v) = serde_json::from_str::<Value>(&line)
                    && v["type"] == "control_request"
                {
                    let sub = v["request"]["subtype"].as_str().unwrap_or("");
                    let ok = sub == "interrupt";
                    if ok {
                        c.lock().unwrap().cancel();
                    }
                    if echo {
                        let resp = if ok {
                            json!({"type": "control_response", "session_id": session,
                                   "response": {"subtype": "success", "request_id": v["request_id"]}})
                        } else {
                            json!({"type": "control_response", "session_id": session,
                                   "response": {"subtype": "error", "request_id": v["request_id"],
                                                "error": format!("`{sub}` isn't supported")}})
                        };
                        let mut o = std::io::stdout().lock();
                        let _ = writeln!(o, "{resp}");
                        let _ = o.flush();
                    }
                    continue;
                }
                if tx.send(line).is_err() {
                    break;
                }
            }
        });
        lines = Some(rx);
    }
    let mut first = (!prompt.trim().is_empty()).then(|| prompt.to_string());
    let mut cost: Option<f64> = None;
    let mut result_code = exit::OK;
    let mut last_json: Option<Value> = None;
    loop {
        let text = match first.take() {
            Some(t) => t,
            None => match &mut lines {
                None => break,
                Some(rx) => match tokio::select! {
                    l = rx.recv() => l,
                    // Asked to stop: no more messages.
                    () = crate::quit::quitting() => None,
                } {
                    None => break,
                    Some(line) => match user_text(&line) {
                        None => continue,
                        Some(Ok(t)) => t,
                        Some(Err(e)) => {
                            let _ = writeln!(
                                stderr,
                                "cloak-code: a line on stdin: {}",
                                safe::text(&e.to_string())
                            );
                            continue;
                        }
                    },
                },
            },
        };
        let text = match command(&app, &text) {
            Ok(Some(t)) => t,
            Ok(None) => text,
            Err(e) => {
                let _ = writeln!(stderr, "cloak-code: {}", safe::text(&e.to_string()));
                let r = json!({"type": "result", "subtype": "error_during_execution",
                    "is_error": true, "error": e, "result": "", "session_id": out.session,
                    "num_turns": 0, "duration_ms": 0, "permission_denials": [],
                    "exit_code": exit::ERROR});
                out.emit(&r);
                last_json = Some(r);
                if result_code == exit::OK {
                    result_code = exit::ERROR;
                }
                continue;
            }
        };
        // A fresh token per turn: an interrupt stops this one only.
        let token = {
            let mut c = cancel.lock().unwrap();
            if c.is_cancelled() {
                *c = CancellationToken::new();
            }
            c.clone()
        };
        let started = Instant::now();
        let denied_before = app.agent.host.limits().map_or(0, |l| l.denials().len());
        // The message is yours (the prompt, or a stream-json user turn):
        // the exfiltration guard lets its words out.
        app.agent.host.ctx.agents.session().note_user(&text);
        // `#name` in it: those rules go with it.
        for r in app.include_mentioned(&text) {
            if let Err(e) = r {
                let _ = writeln!(stderr, "cloak-code: {}", safe::text(&e.to_string()));
            }
        }
        let mut t = turn(&mut app, &text, &out, &token, &mut cost).await;
        if let Some(h) = hub.as_ref().filter(|_| !opts.no_wait_agents) {
            t = wait_for_agents(&mut app, h, t, &out, &token, &mut cost).await;
        }
        let mut replies = t.replies;
        // `--json-schema`: check, and ask again.
        let mut structured = None;
        let mut schema_failed = false;
        if let Some(schema) = &opts.schema
            && t.error.is_none()
            && t.stop == "end_turn"
        {
            let mut tries = 0;
            loop {
                let problems = match crate::schema::extract(&t.answer()) {
                    Some(v) => {
                        let p = crate::schema::validate(schema, &v);
                        if p.is_empty() {
                            structured = Some(v);
                            break;
                        }
                        p
                    }
                    None => vec!["the answer has no JSON value".to_string()],
                };
                if tries >= SCHEMA_RETRIES {
                    schema_failed = true;
                    t.error = None;
                    let _ = writeln!(
                        stderr,
                        "cloak-code: the answer didn't match --json-schema after {} tries: {}",
                        tries + 1,
                        safe::text(&problems.join("; "))
                    );
                    break;
                }
                tries += 1;
                out.system(
                    "structured_output_retry",
                    json!({"attempt": tries, "problems": problems}),
                );
                let again = format!(
                    "Your answer doesn't match the required JSON Schema:\n- {}\n\nReply again \
                     with only the JSON value, nothing else.",
                    problems.join("\n- ")
                );
                let next = turn(&mut app, &again, &out, &token, &mut cost).await;
                replies += next.replies;
                t = next;
                if t.error.is_some() || t.stop != "end_turn" {
                    break;
                }
            }
        }
        let limits = app.agent.host.limits();
        let denials: Vec<_> = limits
            .as_ref()
            .map(|l| l.denials().split_off(denied_before))
            .unwrap_or_default();
        let c = code(&t, schema_failed, !denials.is_empty());
        if result_code == exit::OK || c == exit::INTERRUPTED {
            result_code = c;
        }
        let u = app.agent.session.usage;
        let total_cost = match &limits {
            Some(l) if cost.is_none() => l.cost(&app.agent.session.model, &u),
            _ => cost.or_else(|| {
                crate::model::prices::cost(&app.price_api(), &app.agent.session.model, &u)
            }),
        };
        let mut r = json!({
            "type": "result",
            "subtype": subtype(c),
            "is_error": !matches!(c, exit::OK | exit::PERMISSION),
            "duration_ms": started.elapsed().as_millis() as u64,
            "duration_api_ms": started.elapsed().as_millis() as u64,
            "num_turns": replies,
            "result": t.answer(),
            "session_id": out.session,
            "total_cost_usd": total_cost,
            "usage": usage_json(&u),
            "permission_denials": denials,
            // cloak's own.
            "stop": t.stop,
            "error": t.error,
            "exit_code": c,
            "route": app.route,
            "egress_bytes": limits.as_ref().map(|l| l.egress(app.agent.host.ctx.agents.session())),
        });
        if let Some(v) = structured {
            r["structured_output"] = v;
        }
        out.emit(&r);
        last_json = Some(r);
        if format == Format::Text {
            let mut stdout = std::io::stdout();
            if !t.streamed.ends_with('\n') && !t.streamed.is_empty() {
                let _ = writeln!(stdout);
            }
            if let Some(e) = &t.error {
                let _ = writeln!(stderr, "cloak-code: {}", safe::text(&e.to_string()));
            }
        }
        // A limit ends the run; so does an interrupt.
        if Stop::from_code(&t.stop).is_some()
            || t.stop == "interrupted"
            || crate::quit::signal().is_some()
        {
            break;
        }
    }
    app.agent.end("other").await;
    if let Some(c) = &app.cli {
        c.stop().await;
    }
    let _ = app.save();
    if format == Format::Json
        && let Some(r) = &last_json
    {
        let _ = writeln!(std::io::stdout(), "{r}");
    }
    // Asked to stop: saved, and ended as the signal would have.
    if let Some(sig) = crate::quit::signal() {
        return 128 + sig;
    }
    result_code
}
