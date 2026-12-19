//! A stand-in for the `gemini` command line (Gemini CLI), for cloak-code's
//! tests: no model, no network beyond what a test sets up. Each run is
//! one headless turn: it reads the message on stdin, answers with
//! handwritten stream-json events, and on the way does what the real CLI
//! does that the sandbox must allow (or stop):
//!
//! - refreshes its sign-in (`~/.gemini/oauth_creds.json`) and keeps its
//!   conversation in `~/.gemini/tmp`;
//! - connects through `HTTPS_PROXY` with CONNECT (to the targets named in
//!   the message as `connect:HOST:PORT`), and tries `direct:HOST:PORT`
//!   without the proxy;
//! - tries to read `read:PATH` and write `write:PATH`;
//! - calls cloak-code's `write` tool (`tool:PATH`) over the MCP server in
//!   its settings, and says it used its own tool for `own:NAME`.
//!
//! It reports what happened to `~/.gemini/tmp/fake/report-N.json`. A
//! message with `hang` waits to be stopped; `login` and `limit` fail the
//! way the real CLI does when signed out or out of quota; `lost` says the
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

/// Calls cloak-code's `write` tool through the MCP server in the settings.
fn call_write_tool(settings: &Value, path: &str) -> String {
    let server = &settings["mcpServers"]["cloak"];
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
    let after = |f: &str| {
        // `--flag value` or `--flag=value`, as its argument parser takes.
        let joined = format!("{f}=");
        args.iter()
            .position(|a| a == f)
            .and_then(|i| args.get(i + 1).cloned())
            .or_else(|| {
                args.iter()
                    .find_map(|a| a.strip_prefix(&joined).map(str::to_string))
            })
    };
    let gemini = home().join(".gemini");
    let fake = gemini.join("tmp/fake");
    let _ = std::fs::create_dir_all(&fake);
    let run = std::fs::read_dir(&fake).map(|r| r.count()).unwrap_or(0);
    let resume = after("--resume");
    let session = resume
        .clone()
        .unwrap_or_else(|| format!("fake-session-{}", std::process::id()));

    // The message: all of stdin (a headless run).
    let mut prompt = String::new();
    let _ = std::io::stdin().read_to_string(&mut prompt);

    let settings_path = std::env::var("GEMINI_CLI_SYSTEM_SETTINGS_PATH")
        .map(PathBuf::from)
        .unwrap_or_else(|_| gemini.join("settings.json"));
    let settings: Value = std::fs::read(&settings_path)
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or(json!({}));
    // The context file it would read from its home.
    let context = settings["context"]["fileName"][0]
        .as_str()
        .unwrap_or("GEMINI.md")
        .to_string();

    // A token refresh, written the way Node writes files.
    let creds_path = gemini.join("oauth_creds.json");
    let mut creds: Value = std::fs::read(&creds_path)
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or(json!({}));
    creds["refreshes"] = json!(creds["refreshes"].as_u64().unwrap_or(0) + 1);
    let creds_written = std::fs::write(&creds_path, creds.to_string())
        .map(|()| "ok".to_string())
        .unwrap_or_else(|e| e.to_string());

    let mut report = json!({
        "args": args,
        "home": home(),
        "prompt_in_args": args.iter().any(|a| !prompt.is_empty() && a.contains(prompt.trim())),
        "settings_path": settings_path,
        "settings": settings,
        "context_text": std::fs::read_to_string(gemini.join(&context)).unwrap_or_default(),
        "trusted_folders": std::fs::read_to_string(gemini.join("trustedFolders.json")).unwrap_or_default(),
        "creds_written": creds_written,
        "env": std::env::vars().map(|(k, _)| k).collect::<Vec<_>>(),
        "https_proxy_set": std::env::var("HTTPS_PROXY").is_ok(),
        "node_use_env_proxy": std::env::var("NODE_USE_ENV_PROXY").ok(),
        "prompt": prompt,
    });
    let save = |report: &Value| {
        let _ = std::fs::write(
            fake.join(format!("report-{run}.json")),
            serde_json::to_string_pretty(report).unwrap(),
        );
    };
    if prompt.contains("lost") && resume.is_some() {
        save(&report);
        eprintln!("Error resuming session: Invalid session identifier \"{session}\".");
        std::process::exit(1);
    }
    let model = after("--model").unwrap_or_else(|| "gemini-2.5-pro".to_string());
    out(
        json!({"type":"init","timestamp":"2026-12-18T00:00:00Z","session_id":session,"model":model}),
    );
    out(json!({"type":"message","role":"user","content":prompt}));
    if prompt.contains("login") {
        save(&report);
        out(
            json!({"type":"result","status":"error","error":{"type":"FatalAuthenticationError","message":"Please set an Auth method in your settings.json or specify GEMINI_API_KEY"},"stats":{}}),
        );
        std::process::exit(41);
    }
    if prompt.contains("limit") {
        save(&report);
        out(
            json!({"type":"error","severity":"error","message":"[API Error: 429 RESOURCE_EXHAUSTED: Quota exceeded for quota metric]"}),
        );
        std::process::exit(1);
    }
    for word in prompt.split_whitespace() {
        if let Some(target) = word.strip_prefix("connect:") {
            report[format!("connect {target}")] = json!(connect_via_proxy(target));
        } else if let Some(target) = word.strip_prefix("direct:") {
            let r = TcpStream::connect_timeout(&target.parse().unwrap(), Duration::from_secs(3));
            report[format!("direct {target}")] = json!(r.is_ok());
        } else if let Some(p) = word.strip_prefix("read:") {
            report[format!("read {p}")] = json!(std::fs::read(p).is_ok());
        } else if let Some(p) = word.strip_prefix("write:") {
            report[format!("write {p}")] = json!(std::fs::write(p, b"x").is_ok());
        } else if let Some(p) = word.strip_prefix("tool:") {
            report[format!("tool {p}")] = json!(call_write_tool(&settings, p));
        } else if let Some(name) = word.strip_prefix("own:") {
            out(json!({"type":"tool_use","tool_name":name,"tool_id":"own-1","parameters":{}}));
            out(
                json!({"type":"tool_result","tool_id":"own-1","status":"error","error":{"type":"denied","message":"needs approval"}}),
            );
        }
    }
    // Its conversation, kept for --resume.
    let _ = std::fs::write(
        gemini.join(format!("tmp/fake-chat-{session}.json")),
        prompt.as_bytes(),
    );
    // The report is written before the turn ends: cloak-code may stop
    // the process right after.
    save(&report);
    out(json!({"type":"message","role":"assistant","content":"Turn ","delta":true}));
    if prompt.contains("hang") {
        std::thread::sleep(Duration::from_secs(60));
    }
    out(
        json!({"type":"message","role":"assistant","content":format!("{} done.", run + 1),"delta":true}),
    );
    out(
        json!({"type":"result","status":"success","stats":{"total_tokens":120,"input_tokens":100,"output_tokens":20,"cached":40,"duration_ms":5,"tool_calls":0}}),
    );
}
