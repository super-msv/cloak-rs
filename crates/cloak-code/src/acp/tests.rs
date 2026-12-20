//! A scripted editor talking ACP to the server over in-memory pipes, with
//! the fake model. `CLOAK_ACP_TRANSCRIPT=FILE` writes the exchange there.

use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::sync::Once;

use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, DuplexStream, Lines};

use crate::setup::{Options, Resume};

#[derive(clap::Parser)]
struct NetArgs {
    #[command(flatten)]
    vpn: cloak_reqwest::cli::VpnArgs,
    #[command(flatten)]
    tor: cloak_reqwest::cli::TorArgs,
}

fn options(d: &Path, script: &Value, ephemeral: bool) -> Options {
    static ENV: Once = Once::new();
    // SAFETY: tests in this crate set it to the same value.
    ENV.call_once(|| unsafe { std::env::set_var("CLOAK_KEYCHAIN", "off") });
    let path = d.join("script.json");
    std::fs::write(&path, script.to_string()).unwrap();
    std::fs::create_dir_all(d.join("settings")).unwrap();
    std::fs::create_dir_all(d.join("work/.git")).unwrap();
    let net = <NetArgs as clap::Parser>::parse_from(["test"]);
    Options {
        provider: None,
        model: None,
        effort: None,
        mode: None,
        direct: false,
        vpn: net.vpn,
        tor: net.tor,
        fake_model: Some(path.to_string_lossy().into_owned()),
        no_sandbox: true,
        cwd: d.join("work"),
        interactive: true,
        resume: Resume::New,
        self_prefix: Vec::new(),
        fork: false,
        name: None,
        ephemeral,
        settings: Some(d.join("settings")),
        add_dirs: Vec::new(),
        flags: crate::flags::Flags {
            direct_commands: true,
            ..Default::default()
        },
    }
}

/// How the editor answers a permission question.
#[derive(Clone, Copy, Debug)]
enum Say {
    Kind(&'static str),
    /// Cancels the prompt, then answers `cancelled`.
    Cancel,
}

/// The scripted editor.
struct Editor {
    w: DuplexStream,
    r: Lines<BufReader<DuplexStream>>,
    next: i64,
    /// Every line, both ways (`>` to the agent, `<` from it).
    transcript: Vec<String>,
    /// Notifications seen.
    updates: Vec<Value>,
    /// Permission questions asked, with their option kinds.
    asked: Vec<(String, Vec<String>)>,
    answers: VecDeque<Say>,
    /// The editor's unsaved text, by path, for fs/read_text_file.
    buffers: Vec<(PathBuf, String)>,
    /// fs/write_text_file calls.
    written: Vec<(PathBuf, String)>,
    session: String,
}

impl Editor {
    fn start(o: Options) -> (Editor, tokio::task::JoinHandle<Result<(), String>>) {
        let (ours, theirs_w) = tokio::io::duplex(1 << 20);
        let (theirs_r, ours_r) = tokio::io::duplex(1 << 20);
        let server = tokio::spawn(super::serve(o, ours_r, ours));
        (
            Editor {
                w: theirs_r,
                r: BufReader::new(theirs_w).lines(),
                next: 0,
                transcript: Vec::new(),
                updates: Vec::new(),
                asked: Vec::new(),
                answers: VecDeque::new(),
                buffers: Vec::new(),
                written: Vec::new(),
                session: String::new(),
            },
            server,
        )
    }

    async fn send_line(&mut self, line: &str) {
        self.transcript.push(format!("> {line}"));
        self.w.write_all(line.as_bytes()).await.unwrap();
        self.w.write_all(b"\n").await.unwrap();
    }

    async fn send(&mut self, v: Value) {
        self.send_line(&v.to_string()).await;
    }

    async fn line(&mut self) -> Value {
        let l = tokio::time::timeout(std::time::Duration::from_secs(60), self.r.next_line())
            .await
            .expect("an answer in time")
            .unwrap()
            .expect("the agent is still there");
        self.transcript.push(format!("< {l}"));
        serde_json::from_str(&l).unwrap()
    }

    /// Sends a request; handles what comes meanwhile; returns its
    /// response (with `result` or `error`).
    async fn call(&mut self, method: &str, params: Value) -> Value {
        self.next += 1;
        let id = self.next;
        self.send(json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params}))
            .await;
        self.until(id).await
    }

    async fn until(&mut self, id: i64) -> Value {
        loop {
            let v = self.line().await;
            if v.get("method").is_none() {
                if v["id"] == id {
                    return v;
                }
                continue;
            }
            if v.get("id").is_none() {
                self.updates.push(v);
                continue;
            }
            let result = self.handle(&v).await;
            self.send(json!({"jsonrpc": "2.0", "id": v["id"], "result": result}))
                .await;
        }
    }

    async fn handle(&mut self, v: &Value) -> Value {
        let p = &v["params"];
        match v["method"].as_str().unwrap() {
            "session/request_permission" => {
                let kinds: Vec<String> = p["options"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|o| o["kind"].as_str().unwrap().to_string())
                    .collect();
                self.asked
                    .push((p["toolCall"]["title"].as_str().unwrap().to_string(), kinds));
                match self.answers.pop_front().expect("an answer scripted") {
                    Say::Kind(k) => {
                        let o = p["options"]
                            .as_array()
                            .unwrap()
                            .iter()
                            .find(|o| o["kind"] == k)
                            .or_else(|| p["options"].as_array().unwrap().first())
                            .unwrap();
                        json!({"outcome": {"outcome": "selected", "optionId": o["optionId"]}})
                    }
                    Say::Cancel => {
                        let s = self.session.clone();
                        self.send(json!({"jsonrpc": "2.0", "method": "session/cancel",
                                         "params": {"sessionId": s}}))
                            .await;
                        json!({"outcome": {"outcome": "cancelled"}})
                    }
                }
            }
            "fs/read_text_file" => {
                let path = PathBuf::from(p["path"].as_str().unwrap());
                let text = self
                    .buffers
                    .iter()
                    .find(|(b, _)| same(b, &path))
                    .map(|(_, t)| t.clone())
                    .unwrap_or_else(|| std::fs::read_to_string(&path).unwrap());
                json!({"content": text})
            }
            "fs/write_text_file" => {
                let path = PathBuf::from(p["path"].as_str().unwrap());
                let text = p["content"].as_str().unwrap().to_string();
                std::fs::write(&path, &text).unwrap();
                self.buffers.retain(|(b, _)| !same(b, &path));
                self.written.push((path, text));
                Value::Null
            }
            m => panic!("the editor got {m}"),
        }
    }

    fn save_transcript(&self, name: &str) {
        if let Ok(f) = std::env::var("CLOAK_ACP_TRANSCRIPT") {
            let mut t = format!("## {name}\n\n");
            for l in &self.transcript {
                t.push_str(l);
                t.push('\n');
            }
            t.push('\n');
            let mut old = std::fs::read_to_string(&f).unwrap_or_default();
            old.push_str(&t);
            std::fs::write(f, old).unwrap();
        }
    }

    /// The updates of one kind.
    fn of(&self, kind: &str) -> Vec<&Value> {
        self.updates
            .iter()
            .filter(|u| u["params"]["update"]["sessionUpdate"] == kind)
            .map(|u| &u["params"]["update"])
            .collect()
    }

    async fn initialize(&mut self, fs: bool) -> Value {
        self.call(
            "initialize",
            json!({"protocolVersion": 1, "clientCapabilities": {
                "fs": {"readTextFile": fs, "writeTextFile": fs}, "terminal": false},
                "clientInfo": {"name": "scripted", "version": "0"}}),
        )
        .await
    }

    async fn new_session(&mut self, cwd: &Path) -> Value {
        let r = self
            .call("session/new", json!({"cwd": cwd, "mcpServers": []}))
            .await;
        self.session = r["result"]["sessionId"].as_str().unwrap().to_string();
        r
    }

    async fn prompt(&mut self, text: &str) -> Value {
        let s = self.session.clone();
        self.call(
            "session/prompt",
            json!({"sessionId": s, "prompt": [{"type": "text", "text": text}]}),
        )
        .await
    }

    async fn close(self, server: tokio::task::JoinHandle<Result<(), String>>) {
        drop(self.w);
        server.await.unwrap().unwrap();
    }
}

/// The same file, however the path names it.
fn same(a: &Path, b: &Path) -> bool {
    a == b || matches!((a.canonicalize(), b.canonicalize()), (Ok(a), Ok(b)) if a == b)
}

fn tool(name: &str, input: Value) -> Value {
    json!({"name": name, "input": input})
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_session_from_start_to_load() {
    let d = tempfile::tempdir().unwrap();
    let d = crate::permissions::resolve_links(d.path());
    let script = json!([
        {"text": "Looking.", "tools": [tool("read", json!({"path": "a.txt"}))]},
        {"tools": [tool("edit", json!({"path": "a.txt", "old_string": "buffer", "new_string": "edited"}))]},
        {"tools": [tool("write", json!({"path": "b.txt", "content": "one\n"}))]},
        {"tools": [tool("write", json!({"path": "b.txt", "content": "two\n"}))]},
        {"tools": [tool("shell", json!({"command": "echo no > c.txt"}))]},
        {"tools": [tool("write", json!({"path": ".git/x", "content": "x"}))]},
        {"text": "Done."},
        // The second prompt: cancelled while it asks.
        {"tools": [tool("shell", json!({"command": "echo late > late.txt"}))]},
        // The third, in accept-edits: no question.
        {"tools": [tool("write", json!({"path": "d.txt", "content": "d\n"}))]},
        {"text": "Wrote d."},
    ]);
    let o = options(&d, &script, false);
    let work = d.join("work");
    std::fs::write(work.join("a.txt"), "on disk\n").unwrap();
    let (mut ed, server) = Editor::start(o.clone());

    // initialize: the version, and what's offered.
    let init = ed.initialize(true).await;
    let r = &init["result"];
    assert_eq!(r["protocolVersion"], 1);
    assert_eq!(r["agentCapabilities"]["loadSession"], true);
    assert_eq!(r["agentCapabilities"]["promptCapabilities"]["audio"], false);
    // The extension, advertised under its reverse-DNS name.
    assert_eq!(r["agentCapabilities"]["_meta"][super::SESSION_INFO], true);
    assert_eq!(r["authMethods"], json!([]));

    // session/new: modes, and the route and privacy facts.
    let new = ed.new_session(&work).await;
    let r = &new["result"];
    assert_eq!(r["modes"]["currentModeId"], "ask");
    let ids: Vec<&str> = r["modes"]["availableModes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["id"].as_str().unwrap())
        .collect();
    assert_eq!(ids, ["ask", "accept-edits", "plan", "auto", "offline"]);
    let info = &r["_meta"]["com.cloak-rs/session_info"];
    assert_eq!(info["route"], "local");
    assert!(
        info["privacy"]
            .as_str()
            .unwrap()
            .contains("nothing leaves this machine")
    );
    assert_eq!(info["ephemeral"], false);
    // The older name, still there.
    assert_eq!(&r["_meta"]["cloak"], info);

    // The editor has unsaved text in a.txt.
    ed.buffers
        .push((work.join("a.txt"), "the buffer\n".to_string()));
    ed.answers.extend([
        Say::Kind("allow_once"),   // edit a.txt
        Say::Kind("allow_always"), // write b.txt, and don't ask again
        Say::Kind("reject_once"),  // the shell command
        Say::Kind("allow_once"),   // .git/x: protected
    ]);
    let r = ed.prompt("change the files").await;
    assert_eq!(r["result"]["stopReason"], "end_turn", "{r}");

    // Text streamed, tool calls with kinds, locations and diffs.
    let text: String = ed
        .of("agent_message_chunk")
        .iter()
        .filter_map(|u| u["content"]["text"].as_str())
        .collect();
    assert!(
        text.contains("Looking.") && text.contains("Done."),
        "{text}"
    );
    let calls = ed.of("tool_call");
    let kinds: Vec<&str> = calls.iter().map(|c| c["kind"].as_str().unwrap()).collect();
    assert_eq!(kinds, ["read", "edit", "edit", "edit", "execute", "edit"]);
    // Where it really is (Windows' temporary folder may be named by its
    // short name), as editors take it.
    let real = super::updates::for_editor(&work.canonicalize().unwrap().join("a.txt"));
    assert_eq!(calls[0]["locations"][0]["path"], json!(real));
    let done = ed.of("tool_call_update");
    let update = |id: &Value, status: Option<&str>| -> Value {
        done.iter()
            .find(|u| {
                u["toolCallId"] == *id
                    && status.is_none_or(|s| u["status"] == s)
                    && (status.is_some() || u["content"][0]["type"] == "diff")
            })
            .map(|u| (*u).clone())
            .unwrap_or(Value::Null)
    };
    // The change it asks about is shown before it runs...
    let asked_diff = update(&calls[2]["toolCallId"], None);
    assert_eq!(
        asked_diff["content"][0]["oldText"],
        Value::Null,
        "a new file"
    );
    assert_eq!(asked_diff["content"][0]["newText"], "one\n");
    // ...and what each did after: the edit made to the editor's text, and
    // the second write over the first.
    let edited = update(&calls[1]["toolCallId"], Some("completed"));
    assert_eq!(edited["content"][0]["type"], "diff", "{edited}");
    assert_eq!(edited["content"][0]["oldText"], "the buffer\n");
    assert_eq!(edited["content"][0]["newText"], "the edited\n");
    let second = update(&calls[3]["toolCallId"], Some("completed"));
    assert_eq!(second["content"][0]["oldText"], "one\n", "{second}");
    assert_eq!(second["content"][0]["newText"], "two\n");
    // The read got the editor's text, not the disk's.
    let read = done
        .iter()
        .find(|u| u["toolCallId"] == calls[0]["toolCallId"] && u["status"] == "completed")
        .unwrap();
    assert!(
        read["content"][0]["content"]["text"]
            .as_str()
            .unwrap()
            .contains("the buffer")
    );

    // The questions: edit once, b.txt always (asked once for two writes),
    // the shell command refused, .git/x without "always".
    let asked: Vec<(&str, Vec<&str>)> = ed
        .asked
        .iter()
        .map(|(t, k)| (t.as_str(), k.iter().map(String::as_str).collect()))
        .collect();
    assert_eq!(
        asked,
        vec![
            (
                "Edit a.txt",
                vec!["allow_once", "allow_always", "reject_once"]
            ),
            (
                "Write b.txt",
                vec!["allow_once", "allow_always", "reject_once"]
            ),
            (
                "Shell echo no > c.txt",
                vec!["allow_once", "allow_always", "reject_once"]
            ),
            ("Write .git/x", vec!["allow_once", "reject_once"]),
        ]
    );
    assert_eq!(
        std::fs::read_to_string(work.join("a.txt")).unwrap(),
        "the edited\n"
    );
    assert_eq!(
        std::fs::read_to_string(work.join("b.txt")).unwrap(),
        "two\n"
    );
    assert!(!work.join("c.txt").exists(), "refused");
    assert_eq!(std::fs::read_to_string(work.join(".git/x")).unwrap(), "x");
    // Writes of files that were there went through the editor.
    assert!(
        ed.written
            .iter()
            .any(|(p, t)| same(p, &work.join("a.txt")) && t == "the edited\n")
    );
    let failed: Vec<_> = done.iter().filter(|u| u["status"] == "failed").collect();
    assert_eq!(failed.len(), 1);
    assert!(
        failed[0]["content"][0]["content"]["text"]
            .as_str()
            .unwrap()
            .contains("the user said no")
    );

    // Cancelled while it asks: the prompt ends `cancelled`, nothing ran.
    ed.answers.push_back(Say::Cancel);
    let r = ed.prompt("one more").await;
    assert_eq!(r["result"]["stopReason"], "cancelled", "{r}");
    assert!(!work.join("late.txt").exists());
    // Its call is closed before the prompt's answer.
    let last = ed
        .of("tool_call_update")
        .last()
        .map(|u| (*u).clone())
        .unwrap();
    assert_eq!(last["status"], "failed", "{last}");

    // A mode switch: accept-edits, then a write doesn't ask.
    let s = ed.session.clone();
    let r = ed
        .call(
            "session/set_mode",
            json!({"sessionId": s, "modeId": "accept-edits"}),
        )
        .await;
    assert_eq!(r["result"], json!({}), "{r}");
    let asked_before = ed.asked.len();
    let r = ed.prompt("write d").await;
    assert_eq!(r["result"]["stopReason"], "end_turn");
    assert_eq!(ed.asked.len(), asked_before, "accept-edits doesn't ask");
    assert_eq!(std::fs::read_to_string(work.join("d.txt")).unwrap(), "d\n");
    for method in ["_com.cloak-rs/session_info", "_cloak/session_info"] {
        let r = ed.call(method, json!({"sessionId": s})).await;
        assert_eq!(r["result"]["cloak"]["route"], "local", "{method}");
    }
    ed.save_transcript("a session: initialize, new, prompt with questions, cancel, mode");
    ed.close(server).await;

    // Another run of the editor loads it from disk: the conversation
    // comes back as updates first.
    let (mut ed2, server) = Editor::start(o);
    ed2.initialize(false).await;
    let r = ed2
        .call(
            "session/load",
            json!({"sessionId": s, "cwd": work, "mcpServers": []}),
        )
        .await;
    assert_eq!(r["result"]["modes"]["currentModeId"], "ask", "{r}");
    let users: Vec<&str> = ed2
        .of("user_message_chunk")
        .iter()
        .filter_map(|u| u["content"]["text"].as_str())
        .collect();
    assert_eq!(users, ["change the files", "one more", "write d"]);
    assert!(ed2.of("tool_call").len() >= 7);
    assert!(
        ed2.of("agent_message_chunk")
            .iter()
            .any(|u| u["content"]["text"] == "Wrote d.")
    );
    ed2.save_transcript("load");
    ed2.close(server).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ephemeral_sessions_stay_in_memory() {
    let d = tempfile::tempdir().unwrap();
    let d = crate::permissions::resolve_links(d.path());
    let o = options(&d, &json!([{"text": "Hi."}]), true);
    let work = d.join("work");
    let (mut ed, server) = Editor::start(o.clone());
    ed.initialize(false).await;
    let r = ed.new_session(&work).await;
    assert_eq!(
        r["result"]["_meta"]["com.cloak-rs/session_info"]["ephemeral"],
        true
    );
    assert_eq!(ed.prompt("hello").await["result"]["stopReason"], "end_turn");
    let s = ed.session.clone();
    // Loaded again in the same run: from memory.
    let r = ed
        .call(
            "session/load",
            json!({"sessionId": s, "cwd": work, "mcpServers": []}),
        )
        .await;
    assert!(r.get("result").is_some(), "{r}");
    ed.close(server).await;
    let saved = d.join("settings/code/sessions");
    assert!(
        std::fs::read_dir(&saved).map_or(true, |mut e| e.next().is_none()),
        "nothing saved"
    );
    // Not in the next run.
    let (mut ed, server) = Editor::start(o);
    ed.initialize(false).await;
    let r = ed
        .call(
            "session/load",
            json!({"sessionId": s, "cwd": work, "mcpServers": []}),
        )
        .await;
    assert!(r.get("error").is_some(), "{r}");
    ed.close(server).await;
}

/// The editor's terminal, as the shell tool uses it: the command made,
/// shown in the running call, waited for, read and released; killed when
/// the turn is cancelled.
#[tokio::test]
async fn commands_run_in_the_editors_terminal() {
    use crate::tools::editor::{Command, Editor as _};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;
    let (ours, theirs_w) = tokio::io::duplex(1 << 16);
    let peer = super::rpc::Peer::new(ours);
    let bridge = Arc::new(super::Bridge {
        peer: peer.clone(),
        session: "s".into(),
        offered: super::Offered {
            read: false,
            write: false,
            terminal: true,
        },
        running: Arc::new(Mutex::new(Some("call_1".into()))),
        terminals: Arc::default(),
        changes: Mutex::default(),
    });
    let cmd = Command {
        argv: vec!["/bin/sh".into(), "-c".into(), "echo hi".into()],
        env: vec![("CLOAK_CODE_ENV_0".into(), "v".into())],
        cwd: "/work".into(),
        output_limit: 1000,
        timeout: Duration::from_secs(60),
    };
    let cancel = tokio_util::sync::CancellationToken::new();
    let (b, c, cl) = (bridge.clone(), cmd.clone(), cancel.clone());
    let ran = tokio::spawn(async move { b.run(c, &cl).await });
    let mut lines = BufReader::new(theirs_w).lines();
    let mut methods = Vec::new();
    loop {
        let v: Value = serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
        let m = v["method"].as_str().unwrap().to_string();
        methods.push(m.clone());
        let result = match m.as_str() {
            "terminal/create" => {
                let p = &v["params"];
                assert_eq!(p["command"], "/bin/sh");
                assert_eq!(p["args"], json!(["-c", "echo hi"]));
                assert_eq!(
                    p["env"],
                    json!([{"name": "CLOAK_CODE_ENV_0", "value": "v"}])
                );
                assert_eq!(p["outputByteLimit"], 1000);
                json!({"terminalId": "t1"})
            }
            "session/update" => {
                let u = &v["params"]["update"];
                assert_eq!(u["toolCallId"], "call_1");
                assert_eq!(
                    u["content"][0],
                    json!({"type": "terminal", "terminalId": "t1"})
                );
                continue;
            }
            "terminal/wait_for_exit" => json!({"exitCode": 3, "signal": null}),
            "terminal/output" => json!({"output": "hi\n", "truncated": false}),
            "terminal/release" => Value::Null,
            other => panic!("{other}"),
        };
        peer.receive(&json!({"jsonrpc": "2.0", "id": v["id"], "result": result}).to_string());
        if m == "terminal/release" {
            break;
        }
    }
    let r = ran.await.unwrap().unwrap();
    assert_eq!((r.output.as_str(), r.code), ("hi\n", Some(3)));
    assert_eq!(
        methods,
        [
            "terminal/create",
            "session/update",
            "terminal/wait_for_exit",
            "terminal/output",
            "terminal/release"
        ]
    );
    assert_eq!(
        *bridge.terminals.lock().unwrap(),
        [(Some("call_1".to_string()), "t1".to_string())]
    );

    // Cancelled while it runs: killed, then read and released.
    let (b, cl) = (bridge.clone(), cancel.clone());
    let ran = tokio::spawn(async move { b.run(cmd, &cl).await });
    let mut methods = Vec::new();
    loop {
        let v: Value = serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
        let m = v["method"].as_str().unwrap().to_string();
        methods.push(m.clone());
        let result = match m.as_str() {
            "terminal/create" => json!({"terminalId": "t2"}),
            "session/update" => continue,
            // Never answered: the user cancels instead.
            "terminal/wait_for_exit" => {
                cancel.cancel();
                continue;
            }
            "terminal/kill" => Value::Null,
            "terminal/output" => {
                json!({"output": "", "exitStatus": {"exitCode": null, "signal": "SIGKILL"}})
            }
            "terminal/release" => Value::Null,
            other => panic!("{other}"),
        };
        peer.receive(&json!({"jsonrpc": "2.0", "id": v["id"], "result": result}).to_string());
        if m == "terminal/release" {
            break;
        }
    }
    let r = ran.await.unwrap().unwrap();
    assert!(r.interrupted);
    assert_eq!(r.signal.as_deref(), Some("SIGKILL"));
    assert!(methods.contains(&"terminal/kill".to_string()));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn malformed_messages_get_protocol_errors() {
    let d = tempfile::tempdir().unwrap();
    let d = crate::permissions::resolve_links(d.path());
    let o = options(&d, &json!([{"text": "Hi."}]), true);
    let work = d.join("work");
    let (mut ed, server) = Editor::start(o);
    let mut errors = Vec::new();
    // Before initialize.
    let r = ed
        .call("session/new", json!({"cwd": work, "mcpServers": []}))
        .await;
    errors.push(r["error"]["code"].as_i64().unwrap());
    // Not JSON, a batch, not JSON-RPC: answered with a null id.
    for bad in [
        "{\"jsonrpc\": \"2.0\", \"id\": 7, \"method\"",
        "[{\"jsonrpc\": \"2.0\", \"id\": 8, \"method\": \"initialize\"}]",
        "{\"id\": 9, \"method\": \"initialize\", \"params\": {}}",
    ] {
        ed.send_line(bad).await;
        let v = ed.line().await;
        errors.push(v["error"]["code"].as_i64().unwrap());
    }
    // initialize without a version; then with one it doesn't speak: it
    // answers with its own.
    let r = ed.call("initialize", json!({})).await;
    errors.push(r["error"]["code"].as_i64().unwrap());
    let r = ed
        .call(
            "initialize",
            json!({"protocolVersion": 99, "clientCapabilities": {}}),
        )
        .await;
    assert_eq!(r["result"]["protocolVersion"], 1);
    for (method, params) in [
        ("no/such", json!({})),
        (
            "session/new",
            json!({"cwd": "relative/path", "mcpServers": []}),
        ),
        ("session/new", json!({"mcpServers": []})),
        ("session/prompt", json!({"sessionId": "nope", "prompt": []})),
        (
            "session/set_mode",
            json!({"sessionId": "nope", "modeId": "auto"}),
        ),
    ] {
        let r = ed.call(method, params).await;
        errors.push(r["error"]["code"].as_i64().unwrap());
    }
    ed.new_session(&work).await;
    let s = ed.session.clone();
    for params in [
        json!({"sessionId": s, "prompt": [{"type": "audio", "data": "", "mimeType": "audio/wav"}]}),
        json!({"sessionId": s, "prompt": [{"type": "hologram"}]}),
        json!({"sessionId": s, "prompt": "not a list"}),
        json!({"sessionId": s, "prompt": [{"type": "image", "data": "%%%", "mimeType": "image/png"}]}),
    ] {
        let r = ed.call("session/prompt", params).await;
        errors.push(r["error"]["code"].as_i64().unwrap());
    }
    let r = ed
        .call(
            "session/set_mode",
            json!({"sessionId": s, "modeId": "yolo"}),
        )
        .await;
    errors.push(r["error"]["code"].as_i64().unwrap());
    // An unknown notification is ignored; the session still works.
    ed.send(json!({"jsonrpc": "2.0", "method": "_zed/whatever", "params": {}}))
        .await;
    assert_eq!(ed.prompt("hi").await["result"]["stopReason"], "end_turn");
    assert_eq!(
        errors,
        [
            -32600, -32700, -32600, -32600, -32602, -32601, -32602, -32602, -32002, -32002, -32602,
            -32602, -32602, -32602, -32602
        ]
    );
    ed.save_transcript("protocol errors");
    ed.close(server).await;
}

/// Editors get `C:\x`, not `\\?\C:\x`; network paths and others as they are.
#[test]
fn paths_for_editors() {
    use super::updates::for_editor;
    use std::path::Path;
    assert_eq!(
        for_editor(Path::new(r"\\?\C:\w\a.txt")),
        Path::new(r"C:\w\a.txt")
    );
    assert_eq!(
        for_editor(Path::new(r"\\?\UNC\srv\share\a")),
        Path::new(r"\\?\UNC\srv\share\a")
    );
    assert_eq!(for_editor(Path::new("/w/a.txt")), Path::new("/w/a.txt"));
}
