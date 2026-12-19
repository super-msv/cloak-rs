//! An MCP server for cloak-code's tests, over stdio, or over HTTP on
//! loopback (`--http`: streamable HTTP; `--sse`: the older transport;
//! it prints its URL first; `--token T` makes it want `Authorization:
//! Bearer T`).
//!
//! Tools: `probe` says what the server can do from where it runs: its
//! environment's names (and whether `API_TOKEN` is `value123`), writing
//! and reading paths, a CONNECT through `HTTPS_PROXY`, a direct
//! connection. `sleep` takes `seconds`; `crash` ends the process; `big`
//! answers `n` characters; `grow` adds a tool, a resource and a prompt and
//! says the lists changed. Resources: `notes://readme`, and
//! `notes://key`, whose text holds `value123`. Prompts: `review` (`pr`
//! required, `focus`).
//!
//! `--oauth --log FILE`: a server that wants a sign-in, with its own
//! OAuth sign-in server (discovery, registration, PKCE checked, codes,
//! refresh), each request logged (see [`oauth`]).

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{Value, json};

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

fn connect_via_proxy(target: &str) -> String {
    let Ok(url) = std::env::var("HTTPS_PROXY") else {
        return "no HTTPS_PROXY".into();
    };
    let rest = url.trim_start_matches("http://");
    let (auth, addr) = rest.rsplit_once('@').unwrap_or(("", rest));
    let Ok(mut s) = TcpStream::connect(addr.trim_end_matches('/')) else {
        return "couldn't reach the proxy".into();
    };
    let _ = s.set_read_timeout(Some(Duration::from_secs(20)));
    let _ = write!(
        s,
        "CONNECT {target} HTTP/1.1\r\nHost: {target}\r\nProxy-Authorization: Basic {}\r\n\r\n",
        base64(auth.as_bytes())
    );
    let mut r = BufReader::new(s);
    let mut status = String::new();
    let _ = r.read_line(&mut status);
    // The proxy's reason, from its body.
    let mut body = String::new();
    let mut l = String::new();
    while r.read_line(&mut l).is_ok_and(|n| n > 0) {
        body.push_str(&l);
        l.clear();
    }
    format!("{} {}", status.trim(), body.trim())
}

fn probe(args: &Value) -> Value {
    let s = |k: &str| args[k].as_str().unwrap_or("").to_string();
    let mut r = json!({
        "env": std::env::vars().map(|(k, _)| k).collect::<Vec<_>>(),
        "token_ok": std::env::var("API_TOKEN").ok().as_deref() == Some("value123"),
        "home": std::env::var("HOME").unwrap_or_default(),
    });
    if !s("write").is_empty() {
        r["write"] = json!(std::fs::write(s("write"), b"x").is_ok());
    }
    if !s("read").is_empty() {
        r["read"] = json!(std::fs::read(s("read")).is_ok());
    }
    if !s("connect").is_empty() {
        r["connect"] = json!(connect_via_proxy(&s("connect")));
    }
    if !s("direct").is_empty() {
        r["direct"] = json!(
            TcpStream::connect_timeout(&s("direct").parse().unwrap(), Duration::from_secs(3))
                .is_ok()
        );
    }
    r
}

/// Whether `grow` was called.
static GROWN: AtomicBool = AtomicBool::new(false);

fn text(t: impl Into<String>) -> Value {
    json!({"content": [{"type": "text", "text": t.into()}]})
}

/// The answer to one request, and notifications to send after it.
fn answer(msg: &Value) -> (Value, Vec<Value>) {
    let grown = GROWN.load(Ordering::SeqCst);
    let mut notes = Vec::new();
    let result = match msg["method"].as_str().unwrap_or("") {
        "initialize" => json!({"protocolVersion": "2025-06-18",
            "capabilities": {"tools": {"listChanged": true}, "resources": {"listChanged": true},
                             "prompts": {"listChanged": true}},
            "serverInfo": {"name": "fake", "version": "1"}}),
        "ping" => json!({}),
        "tools/list" => {
            let mut tools = vec![
                json!({"name": "probe", "description": "says what it can do", "inputSchema": {"type": "object"}}),
                json!({"name": "sleep", "description": "waits", "inputSchema": {"type": "object"}}),
                json!({"name": "crash", "description": "stops", "inputSchema": {"type": "object"}}),
                json!({"name": "big", "description": "a long answer", "inputSchema": {"type": "object"}}),
                json!({"name": "grow", "description": "adds to its lists", "inputSchema": {"type": "object"}}),
            ];
            if grown {
                tools.push(json!({"name": "extra", "description": "added by grow", "inputSchema": {"type": "object"}}));
            }
            json!({"tools": tools})
        }
        "tools/call" => {
            let args = &msg["params"]["arguments"];
            match msg["params"]["name"].as_str().unwrap_or("") {
                "probe" => text(probe(args).to_string()),
                "sleep" => {
                    std::thread::sleep(Duration::from_secs(args["seconds"].as_u64().unwrap_or(1)));
                    text("awake")
                }
                "crash" => std::process::exit(3),
                "big" => text("x".repeat(args["n"].as_u64().unwrap_or(100_000) as usize)),
                "grow" => {
                    GROWN.store(true, Ordering::SeqCst);
                    for m in ["tools", "resources", "prompts"] {
                        notes.push(json!({"jsonrpc": "2.0",
                                          "method": format!("notifications/{m}/list_changed")}));
                    }
                    text("grown")
                }
                "extra" => text("extra ran"),
                _ => json!({"content": [], "isError": true}),
            }
        }
        "resources/list" => {
            let mut r = vec![
                json!({"uri": "notes://readme", "name": "readme", "description": "the notes", "mimeType": "text/plain"}),
                json!({"uri": "notes://key", "name": "key"}),
            ];
            if grown {
                r.push(json!({"uri": "notes://new", "name": "new"}));
            }
            json!({"resources": r})
        }
        "resources/read" => {
            let uri = msg["params"]["uri"].as_str().unwrap_or("");
            let t = match uri {
                "notes://readme" => "Hello from the notes.",
                "notes://key" => "the key is value123",
                "notes://new" => "new notes",
                _ => {
                    return (
                        json!({"jsonrpc": "2.0", "id": msg["id"],
                               "error": {"code": -32002, "message": "no such resource"}}),
                        notes,
                    );
                }
            };
            json!({"contents": [{"uri": uri, "mimeType": "text/plain", "text": t}]})
        }
        "prompts/list" => {
            let mut p = vec![json!({"name": "review", "description": "Review a change",
                "arguments": [{"name": "pr", "description": "the number", "required": true},
                              {"name": "focus"}]})];
            if grown {
                p.push(json!({"name": "extra"}));
            }
            json!({"prompts": p})
        }
        "prompts/get" => {
            let a = &msg["params"]["arguments"];
            let t = format!(
                "Review pull request {} with a focus on {}.",
                a["pr"].as_str().unwrap_or("?"),
                a["focus"].as_str().unwrap_or("everything")
            );
            json!({"messages": [{"role": "user", "content": {"type": "text", "text": t}}]})
        }
        other => {
            return (
                json!({"jsonrpc": "2.0", "id": msg["id"],
                       "error": {"code": -32601, "message": format!("unknown method {other}")}}),
                notes,
            );
        }
    };
    (
        json!({"jsonrpc": "2.0", "id": msg["id"], "result": result}),
        notes,
    )
}

fn stdio() {
    let stdin = std::io::stdin();
    let out = Arc::new(Mutex::new(std::io::stdout()));
    for line in stdin.lock().lines().map_while(Result::ok) {
        let msg: Value = serde_json::from_str(&line).unwrap_or_default();
        if msg.get("id").is_none() {
            continue;
        }
        let (reply, notes) = answer(&msg);
        let mut o = out.lock().unwrap();
        for m in std::iter::once(reply).chain(notes) {
            let _ = writeln!(o, "{m}");
        }
        let _ = o.flush();
    }
}

/// An HTTP request: method, path, headers (lower-case names), body.
type Request = (String, String, Vec<(String, String)>, Vec<u8>);

/// One HTTP request.
fn read_request(s: &mut TcpStream) -> Option<Request> {
    let mut r = BufReader::new(s.try_clone().ok()?);
    let mut first = String::new();
    r.read_line(&mut first).ok()?;
    let mut parts = first.split_whitespace();
    let method = parts.next()?.to_string();
    let path = parts.next()?.to_string();
    let mut headers = Vec::new();
    loop {
        let mut l = String::new();
        r.read_line(&mut l).ok()?;
        let l = l.trim_end();
        if l.is_empty() {
            break;
        }
        if let Some((k, v)) = l.split_once(':') {
            headers.push((k.trim().to_ascii_lowercase(), v.trim().to_string()));
        }
    }
    let len = headers
        .iter()
        .find(|(k, _)| k == "content-length")
        .and_then(|(_, v)| v.parse().ok())
        .unwrap_or(0);
    let mut body = vec![0; len];
    r.read_exact(&mut body).ok()?;
    Some((method, path, headers, body))
}

fn respond(s: &mut TcpStream, status: &str, kind: &str, extra: &str, body: &str) {
    let _ = write!(
        s,
        "HTTP/1.1 {status}\r\nContent-Type: {kind}\r\nContent-Length: {}\r\n{extra}Connection: close\r\n\r\n{body}",
        body.len()
    );
}

fn event(msg: &Value) -> String {
    format!("event: message\ndata: {msg}\n\n")
}

/// The open event streams (`GET`), where notifications go.
type Streams = Arc<Mutex<Vec<TcpStream>>>;

fn broadcast(streams: &Streams, msgs: &[Value]) {
    let mut all = streams.lock().unwrap();
    all.retain_mut(|s| {
        msgs.iter()
            .all(|m| s.write_all(event(m).as_bytes()).is_ok())
            && s.flush().is_ok()
    });
}

fn http(legacy: bool, token: Option<String>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let path = if legacy { "sse" } else { "mcp" };
    println!("http://127.0.0.1:{port}/{path}");
    let _ = std::io::stdout().flush();
    let streams: Streams = Arc::default();
    for s in l.incoming().flatten() {
        let streams = streams.clone();
        let token = token.clone();
        std::thread::spawn(move || {
            let mut s = s;
            let Some((method, path, headers, body)) = read_request(&mut s) else {
                return;
            };
            let header = |k: &str| headers.iter().find(|(h, _)| h == k).map(|(_, v)| v.clone());
            if let Some(t) = &token
                && header("authorization").as_deref() != Some(&format!("Bearer {t}"))
            {
                respond(
                    &mut s,
                    "401 Unauthorized",
                    "text/plain",
                    "",
                    "sign in first",
                );
                return;
            }
            match (method.as_str(), path.as_str(), legacy) {
                ("GET", "/mcp", false) | ("GET", "/sse", true) => {
                    let _ = write!(
                        s,
                        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\n\r\n"
                    );
                    if legacy {
                        let _ = write!(s, "event: endpoint\ndata: /messages?session=1\n\n");
                    }
                    let _ = s.flush();
                    streams.lock().unwrap().push(s);
                }
                ("POST", "/mcp", false) => {
                    let msg: Value = serde_json::from_slice(&body).unwrap_or_default();
                    if msg.get("id").is_none() {
                        respond(&mut s, "202 Accepted", "text/plain", "", "");
                        return;
                    }
                    let (reply, notes) = answer(&msg);
                    let session = "Mcp-Session-Id: fake-session-1\r\n";
                    if msg["method"] == "tools/call" {
                        // A call's answer as a stream of events, its
                        // notifications first.
                        let mut b = String::new();
                        for n in &notes {
                            b.push_str(&event(n));
                        }
                        b.push_str(&event(&reply));
                        respond(&mut s, "200 OK", "text/event-stream", session, &b);
                    } else {
                        respond(
                            &mut s,
                            "200 OK",
                            "application/json",
                            session,
                            &reply.to_string(),
                        );
                    }
                }
                ("POST", p, true) if p.starts_with("/messages") => {
                    let msg: Value = serde_json::from_slice(&body).unwrap_or_default();
                    respond(&mut s, "202 Accepted", "text/plain", "", "");
                    if msg.get("id").is_some() {
                        let (reply, notes) = answer(&msg);
                        let mut all = vec![reply];
                        all.extend(notes);
                        broadcast(&streams, &all);
                    }
                }
                _ => respond(&mut s, "405 Method Not Allowed", "text/plain", "", ""),
            }
        });
    }
}

/// The sign-in server's state (`--oauth`).
#[derive(Default)]
struct As {
    /// client ID → its redirect URIs.
    clients: Vec<(String, Vec<String>)>,
    /// code → (client, redirect, challenge, resource).
    codes: Vec<(String, String, String, String, String)>,
    /// Valid access tokens.
    access: Vec<String>,
    /// Valid refresh tokens → client.
    refresh: Vec<(String, String)>,
    n: u32,
}

fn token(kind: &str) -> String {
    let r: u64 = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos() as u64;
    format!(
        "{kind}-{:016x}{:08x}",
        r ^ 0x5a5a_1234_9876_abcd,
        std::process::id()
    )
}

fn query(q: &str) -> Vec<(String, String)> {
    q.split('&')
        .filter_map(|kv| kv.split_once('='))
        .map(|(k, v)| (k.to_string(), unescape(v)))
        .collect()
}

fn unescape(v: &str) -> String {
    let b = v.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        let hex = b
            .get(i + 1..i + 3)
            .and_then(|h| std::str::from_utf8(h).ok())
            .and_then(|h| u8::from_str_radix(h, 16).ok());
        match (b[i], hex) {
            (b'+', _) => out.push(b' '),
            (b'%', Some(x)) => {
                out.push(x);
                i += 2;
            }
            (c, _) => out.push(c),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn get(pairs: &[(String, String)], k: &str) -> String {
    pairs
        .iter()
        .find(|(n, _)| n == k)
        .map(|(_, v)| v.clone())
        .unwrap_or_default()
}

/// `--oauth`: a protected MCP server and its sign-in server on two
/// loopback ports, and a third that only notes what reaches it. Prints
/// the server's URL, the sign-in server's and the third's. Every request
/// to any of them is written to `--log FILE` (port, method, path, the
/// `Authorization` header, the body). `--no-register`: no dynamic
/// registration (the client ID `fixed-client` is known). `--expires N`:
/// tokens last N seconds. `GET /_revoke` on the sign-in server ends every
/// access token (so the next request needs a refresh); the server's
/// `/moved` redirects to the third port.
fn oauth(args: &[String]) {
    let flag = |f: &str| args.iter().any(|a| a == f);
    let value = |f: &str| {
        args.iter()
            .position(|a| a == f)
            .and_then(|i| args.get(i + 1).cloned())
    };
    let log_path = value("--log").expect("--log FILE");
    let expires: u64 = value("--expires")
        .and_then(|v| v.parse().ok())
        .unwrap_or(3600);
    let register = !flag("--no-register");
    let mcp = TcpListener::bind("127.0.0.1:0").unwrap();
    let auth = TcpListener::bind("127.0.0.1:0").unwrap();
    let away = TcpListener::bind("127.0.0.1:0").unwrap();
    let (mp, ap, wp) = (
        mcp.local_addr().unwrap().port(),
        auth.local_addr().unwrap().port(),
        away.local_addr().unwrap().port(),
    );
    println!("http://127.0.0.1:{mp}/mcp");
    println!("http://127.0.0.1:{ap}");
    println!("http://127.0.0.1:{wp}");
    let _ = std::io::stdout().flush();
    let state: Arc<Mutex<As>> = Arc::default();
    if !register {
        state
            .lock()
            .unwrap()
            .clients
            .push(("fixed-client".into(), vec![]));
    }
    let log = Arc::new(Mutex::new(
        std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&log_path)
            .unwrap(),
    ));
    for (l, which) in [(mcp, 0u8), (auth, 1u8), (away, 2u8)] {
        let state = state.clone();
        let log = log.clone();
        std::thread::spawn(move || {
            for s in l.incoming().flatten() {
                let state = state.clone();
                let log = log.clone();
                std::thread::spawn(move || {
                    let mut s = s;
                    let Some((method, path, headers, body)) = read_request(&mut s) else {
                        return;
                    };
                    let header =
                        |k: &str| headers.iter().find(|(h, _)| h == k).map(|(_, v)| v.clone());
                    let port = [mp, ap, wp][which as usize];
                    {
                        let mut f = log.lock().unwrap();
                        let _ = writeln!(
                            f,
                            "{port} {method} {path} | {} | {}",
                            header("authorization").unwrap_or_default(),
                            String::from_utf8_lossy(&body).replace('\n', " ")
                        );
                    }
                    let (p, q) = path.split_once('?').unwrap_or((&path, ""));
                    let json_ok = |s: &mut TcpStream, v: Value| {
                        respond(s, "200 OK", "application/json", "", &v.to_string())
                    };
                    match (which, method.as_str(), p) {
                        (2, _, _) => {
                            respond(&mut s, "200 OK", "text/plain", "", "you shouldn't be here")
                        }
                        (0, "GET", "/.well-known/oauth-protected-resource/mcp") => json_ok(
                            &mut s,
                            json!({"resource": format!("http://127.0.0.1:{mp}/mcp"),
                                   "authorization_servers": [format!("http://127.0.0.1:{ap}")],
                                   "scopes_supported": ["mcp"]}),
                        ),
                        (0, _, "/moved") => respond(
                            &mut s,
                            "307 Temporary Redirect",
                            "text/plain",
                            &format!("Location: http://127.0.0.1:{wp}/mcp\r\n"),
                            "",
                        ),
                        (0, _, "/mcp") => {
                            let ok = header("authorization")
                                .and_then(|a| a.strip_prefix("Bearer ").map(str::to_string))
                                .is_some_and(|t| state.lock().unwrap().access.contains(&t));
                            if !ok {
                                respond(
                                    &mut s,
                                    "401 Unauthorized",
                                    "text/plain",
                                    &format!(
                                        "WWW-Authenticate: Bearer error=\"invalid_token\", resource_metadata=\"http://127.0.0.1:{mp}/.well-known/oauth-protected-resource/mcp\"\r\n"
                                    ),
                                    "sign in first",
                                );
                                return;
                            }
                            if method == "GET" {
                                respond(&mut s, "405 Method Not Allowed", "text/plain", "", "");
                                return;
                            }
                            let msg: Value = serde_json::from_slice(&body).unwrap_or_default();
                            if msg.get("id").is_none() {
                                respond(&mut s, "202 Accepted", "text/plain", "", "");
                                return;
                            }
                            let (reply, _) = answer(&msg);
                            json_ok(&mut s, reply);
                        }
                        (1, "GET", "/.well-known/oauth-authorization-server") => {
                            let mut m = json!({
                                "issuer": format!("http://127.0.0.1:{ap}"),
                                "authorization_endpoint": format!("http://127.0.0.1:{ap}/authorize"),
                                "token_endpoint": format!("http://127.0.0.1:{ap}/token"),
                                "code_challenge_methods_supported": ["S256"],
                                "grant_types_supported": ["authorization_code", "refresh_token"],
                            });
                            if register {
                                m["registration_endpoint"] =
                                    json!(format!("http://127.0.0.1:{ap}/register"));
                            }
                            json_ok(&mut s, m)
                        }
                        (1, "POST", "/register") if register => {
                            let v: Value = serde_json::from_slice(&body).unwrap_or_default();
                            let mut st = state.lock().unwrap();
                            st.n += 1;
                            let id = format!("client-{}", st.n);
                            let uris = v["redirect_uris"]
                                .as_array()
                                .map(|a| {
                                    a.iter()
                                        .filter_map(|u| u.as_str().map(str::to_string))
                                        .collect()
                                })
                                .unwrap_or_default();
                            st.clients.push((id.clone(), uris));
                            respond(
                                &mut s,
                                "201 Created",
                                "application/json",
                                "",
                                &json!({"client_id": id}).to_string(),
                            );
                        }
                        (1, "GET", "/authorize") => {
                            let a = query(q);
                            let client = get(&a, "client_id");
                            let redirect = get(&a, "redirect_uri");
                            let mut st = state.lock().unwrap();
                            let known = st.clients.iter().any(|(c, uris)| {
                                *c == client && (uris.is_empty() || uris.contains(&redirect))
                            });
                            let resource = get(&a, "resource");
                            if !known
                                || get(&a, "code_challenge_method") != "S256"
                                || get(&a, "code_challenge").len() < 43
                                || get(&a, "response_type") != "code"
                                || resource != format!("http://127.0.0.1:{mp}/mcp")
                                || !redirect.starts_with("http://127.0.0.1:")
                            {
                                respond(&mut s, "400 Bad Request", "text/plain", "", "bad request");
                                return;
                            }
                            let code = token("code");
                            st.codes.push((
                                code.clone(),
                                client,
                                redirect.clone(),
                                get(&a, "code_challenge"),
                                resource,
                            ));
                            respond(
                                &mut s,
                                "302 Found",
                                "text/plain",
                                &format!(
                                    "Location: {redirect}?code={code}&state={}\r\n",
                                    get(&a, "state")
                                ),
                                "",
                            );
                        }
                        (1, "GET", "/_revoke") => {
                            let mut st = state.lock().unwrap();
                            st.access.clear();
                            if q.contains("all") {
                                st.refresh.clear();
                            }
                            respond(&mut s, "200 OK", "text/plain", "", "revoked");
                        }
                        (1, "POST", "/token") => {
                            use base64::Engine;
                            use sha2::Digest;
                            let f = query(&String::from_utf8_lossy(&body));
                            let mut st = state.lock().unwrap();
                            let err = |s: &mut TcpStream, e: &str| {
                                respond(
                                    s,
                                    "400 Bad Request",
                                    "application/json",
                                    "",
                                    &json!({"error": e}).to_string(),
                                )
                            };
                            let client = get(&f, "client_id");
                            match get(&f, "grant_type").as_str() {
                                "authorization_code" => {
                                    let code = get(&f, "code");
                                    let Some(i) = st.codes.iter().position(|c| c.0 == code) else {
                                        return err(&mut s, "invalid_grant");
                                    };
                                    let (_, c, redirect, challenge, resource) = st.codes.remove(i);
                                    // PKCE: the verifier must hash to the challenge.
                                    let hashed = base64::engine::general_purpose::URL_SAFE_NO_PAD
                                        .encode(sha2::Sha256::digest(get(&f, "code_verifier")));
                                    if c != client
                                        || redirect != get(&f, "redirect_uri")
                                        || hashed != challenge
                                        || resource != get(&f, "resource")
                                    {
                                        return err(&mut s, "invalid_grant");
                                    }
                                }
                                "refresh_token" => {
                                    let r = get(&f, "refresh_token");
                                    let Some(i) =
                                        st.refresh.iter().position(|x| x.0 == r && x.1 == client)
                                    else {
                                        return err(&mut s, "invalid_grant");
                                    };
                                    // Rotated: the old one is spent.
                                    st.refresh.remove(i);
                                }
                                _ => return err(&mut s, "unsupported_grant_type"),
                            }
                            let (a, r) = (token("at"), token("rt"));
                            st.access.push(a.clone());
                            st.refresh.push((r.clone(), client));
                            json_ok(
                                &mut s,
                                json!({"access_token": a, "token_type": "Bearer",
                                       "expires_in": expires, "refresh_token": r}),
                            );
                        }
                        _ => respond(&mut s, "404 Not Found", "text/plain", "", ""),
                    }
                });
            }
        });
    }
    loop {
        std::thread::sleep(Duration::from_secs(3600));
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let token = args
        .iter()
        .position(|a| a == "--token")
        .and_then(|i| args.get(i + 1).cloned());
    if args.iter().any(|a| a == "--oauth") {
        oauth(&args);
    } else if args.iter().any(|a| a == "--http") {
        http(false, token);
    } else if args.iter().any(|a| a == "--sse") {
        http(true, token);
    } else {
        stdio();
    }
}
