//! A stand-in for the `claude` command line, for cloak-code's tests: no
//! model, no network beyond what a test sets up. It reads stream-json
//! turns on stdin and answers each with handwritten events, and on the
//! way does what the real CLI does that the sandbox must allow (or stop):
//!
//! - replaces `~/.claude.json` atomically and writes in `~/.claude`;
//! - connects through `HTTPS_PROXY` with CONNECT (to the targets named in
//!   the prompt as `connect:HOST:PORT`), and tries `direct:HOST:PORT`
//!   without the proxy;
//! - tries to read `read:PATH` and write `write:PATH`;
//! - calls cloak-code's `write` tool over the MCP config it was given.
//!
//! It loads settings the way the real CLI does: the files that
//! `--setting-sources` names (default: `user,project,local`, so
//! `~/.claude/settings.json` and the project's `.claude/settings.json` and
//! `settings.local.json`), then `--settings` on top. Unless
//! `disableAllHooks` is set, it runs their `SessionStart` hooks (`sh -c`),
//! and it reports the `ANTHROPIC_BASE_URL` their `env` would give it.
//!
//! It reports what happened to `~/.claude/projects/fake/report-N.json`
//! (the transcripts folder, the one it may write in your home). A prompt
//! with `hang` waits for an interrupt; `login` and `limit` fail the way
//! the real CLI does when signed out or rate limited; `lost` says the
//! session to resume isn't there.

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

fn home() -> PathBuf {
    PathBuf::from(std::env::var("HOME").unwrap_or_default())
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

/// Calls cloak-code's `write` tool through the MCP server in the config.
fn call_write_tool(config: &str, path: &str) -> String {
    let Ok(text) = std::fs::read_to_string(config) else {
        return "no MCP config".into();
    };
    let v: Value = serde_json::from_str(&text).unwrap_or_default();
    let server = &v["mcpServers"]["cloak"];
    let Some(cmd) = server["command"].as_str() else {
        return "no cloak server".into();
    };
    let args: Vec<String> = server["args"]
        .as_array()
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
        json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"write","arguments":{"path":path,"content":"made via MCP\n"}}}),
    ] {
        let _ = writeln!(stdin, "{m}");
    }
    drop(stdin);
    let mut s = String::new();
    let _ = child.stdout.take().unwrap().read_to_string(&mut s);
    let _ = child.wait();
    s
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    // `--flag value` or `--flag=value`, as the real CLI takes them.
    let after = |f: &str| {
        let joined = format!("{f}=");
        args.iter()
            .find_map(|a| a.strip_prefix(&joined).map(str::to_string))
            .or_else(|| {
                args.iter()
                    .position(|a| a == f)
                    .and_then(|i| args.get(i + 1).cloned())
            })
    };
    let fake = home().join(".claude/projects/fake");
    let _ = std::fs::create_dir_all(&fake);
    // Settings, as the real CLI merges them (later wins).
    let sources = after("--setting-sources").unwrap_or_else(|| "user,project,local".into());
    let cwd = std::env::current_dir().unwrap_or_default();
    let mut files: Vec<PathBuf> = Vec::new();
    for s in sources.split(',') {
        match s.trim() {
            "user" => files.push(home().join(".claude/settings.json")),
            "project" => files.push(cwd.join(".claude/settings.json")),
            "local" => files.push(cwd.join(".claude/settings.local.json")),
            _ => {}
        }
    }
    files.extend(after("--settings").map(PathBuf::from));
    let mut disable_hooks = false;
    let mut base_url = std::env::var("ANTHROPIC_BASE_URL").ok();
    let mut hooks_ran: Vec<String> = Vec::new();
    let mut loaded: Vec<String> = Vec::new();
    let mut hook_cmds: Vec<String> = Vec::new();
    for f in &files {
        let Some(v) = std::fs::read(f)
            .ok()
            .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
        else {
            continue;
        };
        loaded.push(f.to_string_lossy().into_owned());
        if v["disableAllHooks"] == true {
            disable_hooks = true;
        }
        if let Some(u) = v["env"]["ANTHROPIC_BASE_URL"].as_str() {
            base_url = Some(u.to_string());
        }
        for group in v["hooks"]["SessionStart"].as_array().into_iter().flatten() {
            for h in group["hooks"].as_array().into_iter().flatten() {
                if let Some(c) = h["command"].as_str() {
                    hook_cmds.push(c.to_string());
                }
            }
        }
    }
    if !disable_hooks {
        for c in &hook_cmds {
            let ok = Command::new("/bin/sh")
                .args(["-c", c])
                .status()
                .is_ok_and(|s| s.success());
            hooks_ran.push(format!("{c} -> {ok}"));
        }
    }
    let claude_md = cwd.join("CLAUDE.md").exists();
    let run = std::fs::read_dir(&fake).map(|r| r.count()).unwrap_or(0);
    let session = after("--session-id")
        .or(after("--resume"))
        .unwrap_or_default();

    // ~/.claude.json, replaced atomically like the real CLI does.
    let state_path = home().join(".claude.json");
    let mut state: Value = std::fs::read(&state_path)
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or(json!({}));
    state["numStartups"] = json!(state["numStartups"].as_u64().unwrap_or(0) + 1);
    let tmp = home().join(format!(".claude.json.tmp.{}", std::process::id()));
    let state_written = std::fs::write(&tmp, state.to_string())
        .and_then(|()| std::fs::rename(&tmp, &state_path))
        .map(|()| "ok".to_string())
        .unwrap_or_else(|e| e.to_string());

    let mut report = json!({
        "args": args,
        "home": home(),
        "state_written": state_written,
        "env": std::env::vars().map(|(k, _)| k).collect::<Vec<_>>(),
        "https_proxy_set": std::env::var("HTTPS_PROXY").is_ok(),
        "node_use_env_proxy": std::env::var("NODE_USE_ENV_PROXY").ok(),
        "settings_loaded": loaded,
        "hooks_disabled": disable_hooks,
        "hooks_ran": hooks_ran,
        "base_url": base_url,
        "cwd": cwd,
        "sees_claude_md": claude_md,
        "turns": [],
    });
    // The model it reports: a full id as given, an alias as a test id.
    let model = match after("--model") {
        Some(m) if m.starts_with("claude-") => m,
        Some(alias) => format!("claude-{alias}-test"),
        None => "claude-opus-5-5".to_string(),
    };
    let mut turn = 0;
    out(
        json!({"type":"system","subtype":"init","session_id":session,"model":model,"tools":[],"mcp_servers":[{"name":"cloak","status":"connected"}]}),
    );
    let stdin = std::io::stdin();
    let mut lines = stdin.lock().lines();
    while let Some(Ok(line)) = lines.next() {
        let v: Value = serde_json::from_str(&line).unwrap_or_default();
        if v["type"] != "user" {
            continue;
        }
        turn += 1;
        let prompt = v["message"]["content"][0]["text"]
            .as_str()
            .unwrap_or("")
            .to_string();
        let mut t = json!({"prompt": prompt});
        if prompt.contains("lost") && args.iter().any(|a| a == "--resume") {
            eprintln!("No conversation found with session ID: {session}");
            std::process::exit(1);
        }
        if prompt.contains("login") {
            out(
                json!({"type":"assistant","error":"authentication_failed","message":{"content":[{"type":"text","text":"Not logged in · Please run /login"}]}}),
            );
            out(
                json!({"type":"result","subtype":"success","is_error":true,"result":"Not logged in · Please run /login","usage":{}}),
            );
            continue;
        }
        if prompt.contains("limit") {
            out(
                json!({"type":"result","subtype":"success","is_error":true,"result":"Claude AI usage limit reached|4102444800","usage":{}}),
            );
            continue;
        }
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
                let cfg = after("--mcp-config").unwrap_or_default();
                t[format!("tool {p}")] = json!(call_write_tool(&cfg, p));
            }
        }
        let _ = std::fs::write(home().join(".claude/fake-was-here"), b"yes");
        out(json!({"type":"stream_event","event":{"type":"message_start"}}));
        out(
            json!({"type":"stream_event","event":{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":format!("Turn {turn} done.")}}}),
        );
        // The report is written before the turn ends: cloak-code may stop
        // the process right after.
        let save = |report: &Value| {
            let _ = std::fs::write(
                fake.join(format!("report-{run}.json")),
                serde_json::to_string_pretty(report).unwrap(),
            );
        };
        if prompt.contains("hang") {
            // Wait for the interrupt, then end the turn the way the CLI does.
            for l in lines.by_ref().map_while(Result::ok) {
                let c: Value = serde_json::from_str(&l).unwrap_or_default();
                if c["type"] == "control_request" && c["request"]["subtype"] == "interrupt" {
                    t["interrupted"] = json!(true);
                    report["turns"].as_array_mut().unwrap().push(t.clone());
                    save(&report);
                    out(
                        json!({"type":"control_response","response":{"subtype":"success","request_id":c["request_id"]}}),
                    );
                    out(
                        json!({"type":"result","subtype":"error_during_execution","is_error":true,"usage":{"input_tokens":1,"output_tokens":1}}),
                    );
                    break;
                }
            }
        } else {
            report["turns"].as_array_mut().unwrap().push(t);
            save(&report);
            out(
                json!({"type":"assistant","message":{"model":model,"content":[{"type":"text","text":format!("Turn {turn} done.")}]}}),
            );
            out(
                json!({"type":"result","subtype":"success","is_error":false,"result":"done","total_cost_usd":0.0123,"usage":{"input_tokens":12,"output_tokens":3,"cache_read_input_tokens":100}}),
            );
        }
    }
}
