//! A stand-in for `codex app-server`, for cloak-code's tests: no model, no
//! network beyond what a test sets up. It speaks the subset of the
//! app-server protocol (JSON-RPC over stdin and stdout, one message per
//! line, no `"jsonrpc"` field) that cloak-code uses: `initialize`,
//! `thread/start`, `thread/resume`, `model/list`, `turn/start`,
//! `turn/steer`, `turn/interrupt`; it answers turns with handwritten
//! notifications (`item/*`, `thread/tokenUsage/updated`,
//! `turn/completed`) and asks for approvals the way Codex does.
//!
//! Words in a prompt make it do what the real one might, which the sandbox
//! and cloak-code must allow or stop:
//!
//! - `connect:HOST:PORT` connects through `HTTPS_PROXY` with CONNECT, and
//!   `direct:HOST:PORT` without it;
//! - `read:PATH`, `write:PATH` try to read and write;
//! - `tool:PATH` calls cloak-code's `write` tool through the MCP server in
//!   its `config.toml`;
//! - `approve:WORD` asks to run `echo WORD` (a command approval), `net:HOST`
//!   asks to reach HOST itself (a network approval), `edit:PATH` asks to
//!   change a file, `perm` asks for more permissions;
//! - `hang` waits for `turn/interrupt`; `login` and `limit` fail the way
//!   the real one does when signed out or out of quota; `reroute` says
//!   another model answered.
//!
//! It keeps its threads in `$CODEX_HOME/sessions` and reports what
//! happened to `$CODEX_HOME/sessions/fake/report-N.json`. Field names come
//! from Codex's app-server documentation and protocol source; the fake is
//! only as right as those.

use std::collections::VecDeque;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::Duration;

use serde_json::{Value, json};

fn out(v: Value) {
    let mut o = std::io::stdout().lock();
    let _ = writeln!(o, "{v}");
    let _ = o.flush();
}

fn codex_home() -> PathBuf {
    PathBuf::from(std::env::var("CODEX_HOME").unwrap_or_default())
}

fn base64(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut s = String::new();
    for c in data.chunks(3) {
        let b = [c[0], *c.get(1).unwrap_or(&0), *c.get(2).unwrap_or(&0)];
        let n = (b[0] as u32) << 16 | (b[1] as u32) << 8 | b[2] as u32;
        for i in 0..4 {
            s.push(if i <= c.len() {
                T[(n >> (18 - 6 * i) & 63) as usize] as char
            } else {
                '='
            });
        }
    }
    s
}

/// CONNECT through the proxy in HTTPS_PROXY: the proxy's status line.
fn connect_via_proxy(target: &str) -> String {
    let Ok(url) = std::env::var("HTTPS_PROXY") else {
        return "no HTTPS_PROXY".into();
    };
    let rest = url.trim_start_matches("http://");
    let (auth, addr) = rest.rsplit_once('@').unwrap_or(("", rest));
    let addr = addr.trim_end_matches('/');
    let Ok(mut s) = TcpStream::connect(addr) else {
        return format!("couldn't reach the proxy at {addr}");
    };
    let _ = s.set_read_timeout(Some(Duration::from_secs(20)));
    let req = format!(
        "CONNECT {target} HTTP/1.1\r\nHost: {target}\r\nProxy-Authorization: Basic {}\r\n\r\n",
        base64(auth.as_bytes())
    );
    if s.write_all(req.as_bytes()).is_err() {
        return "write failed".into();
    }
    let mut line = String::new();
    let _ = BufReader::new(s).read_line(&mut line);
    line.trim().to_string()
}

/// Calls cloak-code's `write` tool through the MCP server named `cloak` in
/// `config.toml`.
fn call_write_tool(path: &str) -> String {
    let Ok(text) = std::fs::read_to_string(codex_home().join("config.toml")) else {
        return "no config.toml".into();
    };
    let v: toml::Table = toml::from_str(&text).unwrap_or_default();
    let Some(server) = v
        .get("mcp_servers")
        .and_then(|m| m.get("cloak"))
        .and_then(|s| s.as_table())
    else {
        return "no cloak server".into();
    };
    let Some(cmd) = server.get("command").and_then(|c| c.as_str()) else {
        return "no command".into();
    };
    let args: Vec<String> = server
        .get("args")
        .and_then(|a| a.as_array())
        .into_iter()
        .flatten()
        .filter_map(|a| a.as_str().map(String::from))
        .collect();
    let Ok(mut child) = Command::new(cmd)
        .args(&args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
    else {
        return "couldn't start the MCP server".into();
    };
    let mut stdin = child.stdin.take().unwrap();
    for m in [
        json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}),
        json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
        json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"write","arguments":{"path":path,"content":"made via MCP by codex\n"}}}),
    ] {
        let _ = writeln!(stdin, "{m}");
    }
    drop(stdin);
    let mut s = String::new();
    let _ = child.stdout.take().unwrap().read_to_string(&mut s);
    let _ = child.wait();
    s
}

/// Messages from cloak-code: read by line, with those that came while
/// waiting for an answer kept for later.
struct Input {
    lines: std::io::Lines<std::io::StdinLock<'static>>,
    later: VecDeque<Value>,
}

impl Input {
    fn next(&mut self) -> Option<Value> {
        if let Some(v) = self.later.pop_front() {
            return Some(v);
        }
        loop {
            let l = self.lines.next()?.ok()?;
            if let Ok(v) = serde_json::from_str::<Value>(&l) {
                return Some(v);
            }
        }
    }

    /// Asks cloak-code something and waits for its answer.
    fn ask(&mut self, id: u64, method: &str, params: Value) -> Value {
        out(json!({"id": id, "method": method, "params": params}));
        loop {
            let l = match self.lines.next() {
                Some(Ok(l)) => l,
                _ => return Value::Null,
            };
            let Ok(v) = serde_json::from_str::<Value>(&l) else {
                continue;
            };
            if v.get("method").is_none() && v["id"] == id {
                return if v.get("error").is_some() {
                    json!({"error": v["error"]})
                } else {
                    v["result"].clone()
                };
            }
            self.later.push_back(v);
        }
    }
}

struct Fake {
    report: Value,
    path: PathBuf,
    turn: u64,
    asked: u64,
    thread: String,
    model: String,
}

impl Fake {
    fn save(&self) {
        let _ = std::fs::write(
            &self.path,
            serde_json::to_string_pretty(&self.report).unwrap(),
        );
    }

    fn opened(&mut self, id: &Value, params: &Value, thread: String) {
        if let Some(m) = params["model"].as_str() {
            self.model = m.into();
        }
        self.thread = thread.clone();
        let _ = std::fs::write(
            codex_home().join("sessions").join(format!("{thread}.json")),
            json!({"id": thread}).to_string(),
        );
        self.report["threads"]
            .as_array_mut()
            .unwrap()
            .push(json!({"id": thread, "params": params}));
        self.save();
        let t = json!({"id": thread, "sessionId": thread, "preview": "", "ephemeral": false,
                       "modelProvider": "openai"});
        out(
            json!({"id": id, "result": {"thread": t, "model": self.model,
            "modelProvider": "openai", "cwd": params["cwd"], "approvalPolicy": params["approvalPolicy"],
            "sandbox": {"type": "readOnly"}}}),
        );
        out(json!({"method": "thread/started", "params": {"thread": {"id": self.thread}}}));
    }

    fn turn(&mut self, input: &mut Input, id: &Value, params: &Value) {
        self.turn += 1;
        let n = self.turn;
        let turn_id = format!("turn_{n}");
        let prompt = params["input"][0]["text"]
            .as_str()
            .unwrap_or("")
            .to_string();
        let mut t = json!({"prompt": prompt, "model": params["model"], "effort": params["effort"]});
        out(
            json!({"id": id, "result": {"turn": {"id": turn_id, "status": "inProgress", "items": [], "error": null}}}),
        );
        out(
            json!({"method": "turn/started", "params": {"threadId": self.thread, "turn": {"id": turn_id, "status": "inProgress", "items": []}}}),
        );
        let th = self.thread.clone();
        let done = |status: &str, error: Value| {
            out(
                json!({"method": "turn/completed", "params": {"threadId": th,
                "turn": {"id": turn_id, "status": status, "items": [], "error": error}}}),
            );
        };
        if prompt.contains("login") {
            let e = json!({"message": "unexpected status 401 Unauthorized: please sign in again", "codexErrorInfo": "unauthorized"});
            out(
                json!({"method": "error", "params": {"error": e, "willRetry": false, "threadId": self.thread, "turnId": turn_id}}),
            );
            done("failed", e);
            return;
        }
        if prompt.contains("limit") {
            done(
                "failed",
                json!({"message": "You've hit your usage limit.", "codexErrorInfo": "usageLimitExceeded"}),
            );
            return;
        }
        out(
            json!({"method": "item/reasoning/summaryTextDelta", "params": {"threadId": self.thread, "turnId": turn_id, "itemId": "r1", "delta": "Thinking it over.", "summaryIndex": 0}}),
        );
        for word in prompt.split_whitespace() {
            if let Some(target) = word.strip_prefix("connect:") {
                t[format!("connect {target}")] = json!(connect_via_proxy(target));
            } else if let Some(target) = word.strip_prefix("direct:") {
                let r =
                    TcpStream::connect_timeout(&target.parse().unwrap(), Duration::from_secs(3));
                t[format!("direct {target}")] = json!(r.is_ok());
            } else if let Some(p) = word.strip_prefix("read:") {
                t[format!("read {p}")] = json!(std::fs::read(p).is_ok());
            } else if let Some(p) = word.strip_prefix("write:") {
                t[format!("write {p}")] = json!(std::fs::write(p, b"x").is_ok());
            } else if let Some(p) = word.strip_prefix("tool:") {
                t[format!("tool {p}")] = json!(call_write_tool(p));
            } else if let Some(w) = word.strip_prefix("approve:") {
                let cmd = format!("echo {w}");
                let item = format!("cmd_{}", self.asked);
                out(
                    json!({"method": "item/started", "params": {"threadId": self.thread, "turnId": turn_id,
                    "item": {"type": "commandExecution", "id": item, "command": cmd, "cwd": "/", "status": "inProgress", "commandActions": []}}}),
                );
                self.asked += 1;
                let r = input.ask(self.asked, "item/commandExecution/requestApproval", json!({
                    "threadId": self.thread, "turnId": turn_id, "itemId": item, "command": cmd, "cwd": "/",
                    "reason": "it wants to look"}));
                let ok = r["decision"] == "accept";
                t[format!("approve {w}")] = r.clone();
                out(
                    json!({"method": "item/completed", "params": {"threadId": self.thread, "turnId": turn_id,
                    "item": {"type": "commandExecution", "id": item, "command": cmd, "cwd": "/",
                        "status": if ok { "completed" } else { "declined" },
                        "aggregatedOutput": if ok { format!("{w}\n") } else { String::new() }, "exitCode": 0}}}),
                );
            } else if let Some(h) = word.strip_prefix("net:") {
                self.asked += 1;
                let r = input.ask(self.asked, "item/commandExecution/requestApproval", json!({
                    "threadId": self.thread, "turnId": turn_id, "itemId": format!("net_{}", self.asked),
                    "command": format!("curl https://{h}"),
                    "networkApprovalContext": {"host": h, "protocol": "https"}}));
                t[format!("net {h}")] = r;
            } else if let Some(p) = word.strip_prefix("edit:") {
                let item = format!("edit_{}", self.asked);
                out(
                    json!({"method": "item/started", "params": {"threadId": self.thread, "turnId": turn_id,
                    "item": {"type": "fileChange", "id": item, "status": "inProgress",
                        "changes": [{"path": p, "kind": "add", "diff": "+by codex itself\n"}]}}}),
                );
                self.asked += 1;
                let r = input.ask(self.asked, "item/fileChange/requestApproval", json!({
                    "threadId": self.thread, "turnId": turn_id, "itemId": item, "reason": "a change"}));
                let ok = r["decision"] == "accept";
                if ok {
                    let _ = std::fs::write(p, b"by codex itself\n");
                } else if let Some(v) = input.next() {
                    // cloak-code says why with a steer, right away.
                    if v["method"] == "turn/steer" {
                        self.steer(&v);
                    } else {
                        input.later.push_back(v);
                    }
                }
                t[format!("edit {p}")] = r;
                out(
                    json!({"method": "item/completed", "params": {"threadId": self.thread, "turnId": turn_id,
                    "item": {"type": "fileChange", "id": item, "status": if ok { "completed" } else { "declined" },
                        "changes": [{"path": p, "kind": "add", "diff": "+by codex itself\n"}]}}}),
                );
            } else if word == "perm" {
                self.asked += 1;
                let r = input.ask(self.asked, "item/permissions/requestApproval", json!({
                    "threadId": self.thread, "turnId": turn_id, "itemId": "perm", "environmentId": null,
                    "cwd": "/", "permissions": {"network": {"enabled": true}}}));
                t["perm"] = r;
            } else if word == "reroute" {
                out(
                    json!({"method": "model/rerouted", "params": {"threadId": self.thread, "turnId": turn_id,
                    "fromModel": self.model, "toModel": "gpt-fake-mini", "reason": "capacity"}}),
                );
            }
        }
        let text = format!("Turn {n} done.");
        out(
            json!({"method": "item/started", "params": {"threadId": self.thread, "turnId": turn_id,
            "item": {"type": "agentMessage", "id": format!("msg_{n}"), "text": ""}}}),
        );
        out(
            json!({"method": "item/agentMessage/delta", "params": {"threadId": self.thread, "turnId": turn_id,
            "itemId": format!("msg_{n}"), "delta": text}}),
        );
        out(
            json!({"method": "item/completed", "params": {"threadId": self.thread, "turnId": turn_id,
            "item": {"type": "agentMessage", "id": format!("msg_{n}"), "text": text}}}),
        );
        let usage = json!({"totalTokens": 115, "inputTokens": 112, "cachedInputTokens": 100,
            "cacheWriteInputTokens": 0, "outputTokens": 3, "reasoningOutputTokens": 1});
        out(
            json!({"method": "thread/tokenUsage/updated", "params": {"threadId": self.thread, "turnId": turn_id,
            "tokenUsage": {"total": usage, "last": usage, "modelContextWindow": 400000}}}),
        );
        if prompt.contains("hang") {
            // Wait for the interrupt, then end the turn the way Codex does.
            while let Some(v) = input.next() {
                match v["method"].as_str() {
                    Some("turn/interrupt") => {
                        t["interrupted"] = json!(true);
                        out(json!({"id": v["id"], "result": {}}));
                        break;
                    }
                    Some("turn/steer") => self.steer(&v),
                    _ => {}
                }
            }
            self.report["turns"].as_array_mut().unwrap().push(t);
            self.save();
            done("interrupted", Value::Null);
            return;
        }
        self.report["turns"].as_array_mut().unwrap().push(t);
        self.save();
        // A steer cloak-code sent this turn arrives before it ends.
        while let Some(v) = input.later.pop_front() {
            if v["method"] == "turn/steer" {
                self.steer(&v);
            }
        }
        std::thread::sleep(Duration::from_millis(50));
        done("completed", Value::Null);
    }

    fn steer(&mut self, v: &Value) {
        self.report["steers"]
            .as_array_mut()
            .unwrap()
            .push(v["params"]["input"][0]["text"].clone());
        self.save();
        out(json!({"id": v["id"], "result": {"turnId": v["params"]["expectedTurnId"]}}));
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let sessions = codex_home().join("sessions");
    let fake = sessions.join("fake");
    let _ = std::fs::create_dir_all(&fake);
    let run = std::fs::read_dir(&fake).map(|r| r.count()).unwrap_or(0);
    let config = std::fs::read_to_string(codex_home().join("config.toml")).unwrap_or_default();
    let mut f = Fake {
        report: json!({
            "args": args,
            "home": std::env::var("HOME").unwrap_or_default(),
            "codex_home": codex_home(),
            "config": config,
            "auth_present": codex_home().join("auth.json").is_file(),
            "env": std::env::vars().map(|(k, _)| k).collect::<Vec<_>>(),
            "https_proxy_set": std::env::var("HTTPS_PROXY").is_ok(),
            "threads": [],
            "turns": [],
            "steers": [],
        }),
        path: fake.join(format!("report-{run}.json")),
        turn: 0,
        asked: 1000,
        thread: String::new(),
        model: "gpt-fake-default".into(),
    };
    f.save();
    if args.first().map(String::as_str) != Some("app-server") {
        eprintln!("fake codex: only `app-server` is here");
        std::process::exit(2);
    }
    let mut input = Input {
        lines: std::io::stdin().lock().lines(),
        later: VecDeque::new(),
    };
    let mut initialized = false;
    while let Some(v) = input.next() {
        let id = v["id"].clone();
        let params = v["params"].clone();
        let Some(method) = v["method"].as_str() else {
            continue;
        };
        if method != "initialize" && method != "initialized" && !initialized {
            out(json!({"id": id, "error": {"code": -32600, "message": "Not initialized"}}));
            continue;
        }
        match method {
            "initialize" => {
                initialized = true;
                f.report["client_info"] = params["clientInfo"].clone();
                f.save();
                out(
                    json!({"id": id, "result": {"userAgent": "fake_codex/0.0", "platformFamily": "unix", "platformOs": "linux"}}),
                );
            }
            "initialized" => {}
            "thread/start" => {
                let thread = format!("thr_{:08x}", std::process::id() ^ (run as u32) << 16);
                f.opened(&id, &params, thread);
            }
            "thread/resume" => {
                let thread = params["threadId"].as_str().unwrap_or("").to_string();
                if sessions.join(format!("{thread}.json")).exists() {
                    f.opened(&id, &params, thread);
                } else {
                    out(
                        json!({"id": id, "error": {"code": -32600, "message": format!("no rollout found for thread id {thread}")}}),
                    );
                }
            }
            "model/list" => out(json!({"id": id, "result": {"data": [
                {"id": "gpt-fake-default", "model": "gpt-fake-default", "displayName": "GPT Fake", "hidden": false, "isDefault": true},
                {"id": "gpt-fake-mini", "model": "gpt-fake-mini", "displayName": "GPT Fake Mini", "hidden": false, "isDefault": false},
                {"id": "gpt-hidden", "model": "gpt-hidden", "displayName": "Hidden", "hidden": true, "isDefault": false}
            ], "nextCursor": null}})),
            "turn/start" => f.turn(&mut input, &id, &params),
            "turn/steer" => f.steer(&v),
            "turn/interrupt" => out(json!({"id": id, "result": {}})),
            other => out(
                json!({"id": id, "error": {"code": -32601, "message": format!("fake codex: no {other}")}}),
            ),
        }
    }
}
