//! Signing in to MCP servers (part of `code_mcp`, `mcp_http_routed`):
//! an OAuth sign-in server and a protected MCP server on loopback, under
//! random settings (the sign-in server on the server's own origin or
//! another; its metadata named in the `401` or only at the well-known
//! address; registration offered or a set `client_id`; short-lived
//! tokens; tokens revoked mid-session; a forged browser redirect; the
//! redirect pasted or caught by the listener; `--ephemeral`; signing
//! out), plus a server that redirects to a third origin.
//!
//! Checked: the access token is only ever sent to the server it's for
//! (`/mcp` on its origin), the refresh token, code and PKCE verifier only
//! to the token endpoint; nothing reaches the third origin (no token, no
//! credential header); a redirect with another `state` is refused; no
//! token or verifier appears in an error, a tool result or the audit
//! log; `--ephemeral` writes no sign-in to disk; after signing out no
//! request carries a token.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Arc, Mutex};

use cloak_agents::audit::{AuditLog, Filter};
use cloak_code::config::McpServer;
use cloak_code::sandbox::Sandbox;
use cloak_code::slash::Trust;
use cloak_code::tools::mcp::hub::{self, Status};
use rand::Rng;
use rand::rngs::StdRng;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn fail<T>(seed: u64, what: impl std::fmt::Display) -> Result<T, String> {
    Err(format!("mcp_http_routed (sign-in): seed {seed}: {what}"))
}

/// One request the fake saw.
#[derive(Clone, Debug)]
struct Seen {
    port: u16,
    method: String,
    path: String,
    auth: String,
    body: String,
}

#[derive(Default)]
struct World {
    seen: Vec<Seen>,
    clients: Vec<String>,
    /// code → (client, redirect, challenge).
    codes: Vec<(String, String, String, String)>,
    access: Vec<String>,
    refresh: Vec<String>,
    /// Every code, token and verifier that ever existed.
    secret: Vec<String>,
    n: u64,
}

#[derive(Clone, Copy)]
struct Setup {
    same_origin: bool,
    header: bool,
    register: bool,
    expires: u64,
}

struct Fake {
    mcp: u16,
    auth: u16,
    away: u16,
    world: Arc<Mutex<World>>,
}

impl Fake {
    fn issuer(&self) -> String {
        format!("http://127.0.0.1:{}", self.auth)
    }
    fn url(&self) -> String {
        format!("http://127.0.0.1:{}/mcp", self.mcp)
    }
}

async fn read(
    s: &mut tokio::net::TcpStream,
) -> Option<(String, String, Vec<(String, String)>, String)> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let head_end = loop {
        let n = s.read(&mut chunk).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break i + 4;
        }
    };
    let head = String::from_utf8_lossy(&buf[..head_end]).into_owned();
    let mut lines = head.lines();
    let first = lines.next()?;
    let mut parts = first.split_whitespace();
    let method = parts.next()?.to_string();
    let path = parts.next()?.to_string();
    let headers: Vec<(String, String)> = lines
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_string()))
        .collect();
    let len: usize = headers
        .iter()
        .find(|(k, _)| k == "content-length")
        .and_then(|(_, v)| v.parse().ok())
        .unwrap_or(0);
    while buf.len() < head_end + len {
        let n = s.read(&mut chunk).await.ok()?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    let body = String::from_utf8_lossy(&buf[head_end..]).into_owned();
    Some((method, path, headers, body))
}

async fn reply(s: &mut tokio::net::TcpStream, status: &str, extra: &str, body: &str) {
    let _ = s
        .write_all(
            format!(
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n{extra}Connection: close\r\n\r\n{body}",
                body.len()
            )
            .as_bytes(),
        )
        .await;
    let _ = s.shutdown().await;
}

fn pairs(q: &str) -> BTreeMap<String, String> {
    reqwest::Url::parse(&format!("http://x/?{q}"))
        .map(|u| u.query_pairs().into_owned().collect())
        .unwrap_or_default()
}

fn next(w: &mut World, kind: &str) -> String {
    w.n += 1;
    // Distinctive, never a substring of another.
    let v = format!("{kind}{:x}Z{}", w.n * 0x9e37_79b9, w.n);
    w.secret.push(v.clone());
    v
}

async fn handle(mut s: tokio::net::TcpStream, port: u16, fake: Arc<FakeCtx>) {
    let Some((method, path, headers, body)) = read(&mut s).await else {
        return;
    };
    let auth = headers
        .iter()
        .find(|(k, _)| k == "authorization")
        .map(|(_, v)| v.clone())
        .unwrap_or_default();
    fake.world.lock().unwrap().seen.push(Seen {
        port,
        method: method.clone(),
        path: path.clone(),
        auth: auth.clone(),
        body: body.clone(),
    });
    let (p, q) = path.split_once('?').unwrap_or((&path, ""));
    let (mp, ap, wp) = (fake.mcp, fake.auth, fake.away);
    let issuer = format!("http://127.0.0.1:{ap}");
    if port == wp {
        return reply(&mut s, "200 OK", "", "{}").await;
    }
    if port == mp {
        match p {
            "/.well-known/oauth-protected-resource/mcp" => {
                let v = json!({"resource": format!("http://127.0.0.1:{mp}/mcp"),
                               "authorization_servers": [issuer]});
                return reply(&mut s, "200 OK", "", &v.to_string()).await;
            }
            "/moved" => {
                return reply(
                    &mut s,
                    "307 Temporary Redirect",
                    &format!("Location: http://127.0.0.1:{wp}/mcp\r\n"),
                    "",
                )
                .await;
            }
            "/mcp" => {
                let ok = auth
                    .strip_prefix("Bearer ")
                    .is_some_and(|t| fake.world.lock().unwrap().access.iter().any(|a| a == t));
                if !ok {
                    let h = if fake.setup.header {
                        format!(
                            "WWW-Authenticate: Bearer resource_metadata=\"http://127.0.0.1:{mp}/.well-known/oauth-protected-resource/mcp\"\r\n"
                        )
                    } else {
                        "WWW-Authenticate: Bearer\r\n".to_string()
                    };
                    return reply(&mut s, "401 Unauthorized", &h, "").await;
                }
                if method != "POST" {
                    return reply(&mut s, "405 Method Not Allowed", "", "").await;
                }
                let msg: Value = serde_json::from_str(&body).unwrap_or_default();
                if msg.get("id").is_none() {
                    return reply(&mut s, "202 Accepted", "", "").await;
                }
                let result = match msg["method"].as_str().unwrap_or("") {
                    "initialize" => json!({"protocolVersion": "2025-06-18",
                        "capabilities": {"tools": {}}, "serverInfo": {"name": "sim"}}),
                    "tools/list" => {
                        json!({"tools": [{"name": "echo", "inputSchema": {"type": "object"}}]})
                    }
                    "tools/call" => json!({"content": [{"type": "text", "text": "echoed"}]}),
                    _ => json!({}),
                };
                let r = json!({"jsonrpc": "2.0", "id": msg["id"], "result": result});
                return reply(&mut s, "200 OK", "", &r.to_string()).await;
            }
            _ if !fake.setup.same_origin => return reply(&mut s, "404 Not Found", "", "").await,
            _ => {}
        }
    }
    // The sign-in server (on its own port, or the server's).
    match (method.as_str(), p) {
        ("GET", "/.well-known/oauth-authorization-server") => {
            let mut m = json!({
                "issuer": issuer,
                "authorization_endpoint": format!("{issuer}/authorize"),
                "token_endpoint": format!("{issuer}/token"),
                "code_challenge_methods_supported": ["S256"],
            });
            if fake.setup.register {
                m["registration_endpoint"] = json!(format!("{issuer}/register"));
            }
            reply(&mut s, "200 OK", "", &m.to_string()).await
        }
        ("POST", "/register") if fake.setup.register => {
            let id = {
                let mut w = fake.world.lock().unwrap();
                w.n += 1;
                let id = format!("client{}", w.n);
                w.clients.push(id.clone());
                id
            };
            reply(
                &mut s,
                "201 Created",
                "",
                &json!({"client_id": id}).to_string(),
            )
            .await
        }
        ("GET", "/authorize") => {
            let (st, extra) = authorize(&fake, q, mp);
            reply(&mut s, st, &extra, "").await
        }
        ("POST", "/token") => {
            let (st, body) = token(&fake, &body);
            reply(&mut s, st, "", &body).await
        }
        _ => reply(&mut s, "404 Not Found", "", "").await,
    }
}

/// `/authorize`: a code, sent back to the redirect URI.
fn authorize(fake: &FakeCtx, q: &str, mp: u16) -> (&'static str, String) {
    let a = pairs(q);
    let g = |k: &str| a.get(k).cloned().unwrap_or_default();
    let mut w = fake.world.lock().unwrap();
    if !w.clients.contains(&g("client_id"))
        || g("code_challenge_method") != "S256"
        || g("resource") != format!("http://127.0.0.1:{mp}/mcp")
    {
        return ("400 Bad Request", String::new());
    }
    let code = next(&mut w, "code");
    w.codes.push((
        code.clone(),
        g("client_id"),
        g("redirect_uri"),
        g("code_challenge"),
    ));
    let loc = format!(
        "Location: {}?code={code}&state={}\r\n",
        g("redirect_uri"),
        g("state")
    );
    ("302 Found", loc)
}

/// `/token`: the code (PKCE checked) or a refresh token (spent) for new
/// tokens.
fn token(fake: &FakeCtx, body: &str) -> (&'static str, String) {
    let f = pairs(body);
    let g = |k: &str| f.get(k).cloned().unwrap_or_default();
    let mut w = fake.world.lock().unwrap();
    let ok = match g("grant_type").as_str() {
        "authorization_code" => {
            w.secret.push(g("code_verifier"));
            match w.codes.iter().position(|c| c.0 == g("code")) {
                Some(i) => {
                    let (_, c, r, ch) = w.codes.remove(i);
                    c == g("client_id")
                        && r == g("redirect_uri")
                        && cloak_code::tools::mcp::oauth::pkce_challenge(&g("code_verifier")) == ch
                }
                None => false,
            }
        }
        "refresh_token" => match w.refresh.iter().position(|r| *r == g("refresh_token")) {
            Some(i) => {
                w.refresh.remove(i);
                true
            }
            None => false,
        },
        _ => false,
    };
    if !ok {
        return ("400 Bad Request", r#"{"error":"invalid_grant"}"#.into());
    }
    let (a, r) = (next(&mut w, "acc"), next(&mut w, "ref"));
    w.access.push(a.clone());
    w.refresh.push(r.clone());
    let v = json!({"access_token": a, "refresh_token": r, "token_type": "Bearer",
                   "expires_in": fake.setup.expires});
    ("200 OK", v.to_string())
}

struct FakeCtx {
    mcp: u16,
    auth: u16,
    away: u16,
    setup: Setup,
    world: Arc<Mutex<World>>,
}

async fn fake(setup: Setup) -> Fake {
    let bind = || async { tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap() };
    let mcp = bind().await;
    let auth = if setup.same_origin {
        None
    } else {
        Some(bind().await)
    };
    let away = bind().await;
    let mp = mcp.local_addr().unwrap().port();
    let ap = auth.as_ref().map_or(mp, |l| l.local_addr().unwrap().port());
    let wp = away.local_addr().unwrap().port();
    let world: Arc<Mutex<World>> = Arc::default();
    if !setup.register {
        world.lock().unwrap().clients.push("set-client".into());
    }
    let ctx = Arc::new(FakeCtx {
        mcp: mp,
        auth: ap,
        away: wp,
        setup,
        world: world.clone(),
    });
    for l in std::iter::once(mcp)
        .chain(auth)
        .chain(std::iter::once(away))
    {
        let port = l.local_addr().unwrap().port();
        let ctx = ctx.clone();
        tokio::spawn(async move {
            while let Ok((s, _)) = l.accept().await {
                tokio::spawn(handle(s, port, ctx.clone()));
            }
        });
    }
    Fake {
        mcp: mp,
        auth: ap,
        away: wp,
        world,
    }
}

fn browser() -> reqwest::Client {
    reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap()
}

fn status(h: &hub::Hub, name: &str) -> Status {
    h.views()
        .into_iter()
        .find(|v| v.name == name)
        .map(|v| v.status)
        .unwrap_or_default()
}

pub async fn sign_ins(
    seed: u64,
    rng: &mut StdRng,
    d: &Path,
    trace: &mut Vec<String>,
) -> Result<(), String> {
    let setup = Setup {
        same_origin: rng.random_bool(0.3),
        header: rng.random_bool(0.6),
        register: rng.random_bool(0.7),
        expires: if rng.random_bool(0.3) { 20 } else { 3600 },
    };
    let ephemeral = rng.random_bool(0.3);
    let f = fake(setup).await;
    let vault = d.join("auth-vault");
    let agents = d.join("auth-agents");
    let root = d.join("auth-proj");
    for p in [&vault, &agents, &root] {
        std::fs::create_dir_all(p).unwrap();
    }
    let secrets = cloak_code::secrets::Secrets::new(&vault);
    secrets.set("KEY", "sim-credential-value").unwrap();
    let mut user = BTreeMap::new();
    user.insert(
        "o".to_string(),
        McpServer {
            url: Some(f.url()),
            client_id: (!setup.register).then(|| "set-client".to_string()),
            ..McpServer::default()
        },
    );
    let moved = rng.random_bool(0.5);
    if moved {
        user.insert(
            "m".to_string(),
            McpServer {
                url: Some(format!("http://127.0.0.1:{}/moved", f.mcp)),
                bearer: Some("KEY".into()),
                headers: BTreeMap::from([("X-Api-Key".to_string(), "KEY".to_string())]),
                ..McpServer::default()
            },
        );
    }
    let make = || {
        hub::Hub::new(
            hub::Env {
                root: root.clone(),
                sandbox: Arc::new(Sandbox::off("sim")),
                runtime: d.to_path_buf(),
                secrets: secrets.clone(),
                exe: std::env::current_exe().unwrap(),
                network: super::code_mcp::network(false),
                egress: cloak_code::agents::test_egress(&agents),
                log: Arc::default(),
                trust: Trust::named(Some(&vault), "trusted-mcp"),
                cap: 4000,
                covered: true,
                ephemeral,
            },
            &user,
            vec![],
        )
    };
    let mut said: Vec<String> = Vec::new();
    let h = make();
    said.extend(h.start_all().await);
    if status(&h, "o") != Status::SignIn {
        return fail(seed, format!("not 'needs sign-in': {:?}", status(&h, "o")));
    }
    if moved {
        let w = said
            .iter()
            .find(|w| w.contains("MCP server m"))
            .cloned()
            .unwrap_or_default();
        let target = format!("http://127.0.0.1:{}/mcp", f.away);
        if !w.contains(&target) || !matches!(status(&h, "m"), Status::Failed(_)) {
            return fail(
                seed,
                format!("a cross-origin redirect wasn't refused by name: {w}"),
            );
        }
    }
    let p = h
        .login("o")
        .await
        .or_else(|e| fail(seed, format!("login: {e}")))?;
    if !p.url.starts_with(&format!("{}/authorize?", f.issuer())) {
        return fail(seed, format!("signs in elsewhere: {}", p.host));
    }
    let b = browser();
    let forged = rng.random_bool(0.5);
    if forged {
        let r = b
            .get(format!("{}?code=forged&state=forged", p.redirect))
            .send()
            .await
            .map_err(|e| e.to_string())?;
        if r.status() != 400 || p.refused.load(std::sync::atomic::Ordering::SeqCst) != 1 {
            return fail(seed, "a redirect with another state was taken");
        }
    }
    let r = b.get(&p.url).send().await.map_err(|e| e.to_string())?;
    let back = r
        .headers()
        .get("location")
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| format!("seed {seed}: the sign-in server refused: {}", r.status()))?
        .to_string();
    let pasted = rng.random_bool(0.5);
    if pasted {
        if rng.random_bool(0.5) {
            let bad = back.replace("state=", "state=x");
            match h.finish_login("o", Some(&bad)).await {
                Err(e) => said.push(e),
                Ok(_) => return fail(seed, "a pasted address with another state was taken"),
            }
        }
        h.finish_login("o", Some(&back))
            .await
            .or_else(|e| fail(seed, format!("paste: {e}")))?;
    } else {
        b.get(&back).send().await.map_err(|e| e.to_string())?;
        h.finish_login("o", None)
            .await
            .or_else(|e| fail(seed, format!("listener: {e}")))?;
    }
    if status(&h, "o") != Status::Connected {
        return fail(seed, format!("signed in but {:?}", status(&h, "o")));
    }
    let on_disk = vault.join("mcp-sign-in").join("o").exists();
    if on_disk == ephemeral {
        return fail(
            seed,
            format!("--ephemeral {ephemeral}, sign-in on disk {on_disk}"),
        );
    }
    let ctx = context(&root, &secrets, &agents);
    let calls = rng.random_range(1..4);
    let mut revoked = 0;
    for _ in 0..calls {
        if rng.random_bool(0.4) {
            f.world.lock().unwrap().access.clear();
            revoked += 1;
        }
        let tool = h
            .tools()
            .into_iter()
            .find(|t| t.spec().name == "mcp__o__echo")
            .ok_or_else(|| format!("seed {seed}: no tool"))?;
        let out = tool.run(json!({}), &ctx).await;
        if out.content != "echoed" {
            return fail(seed, format!("a call failed: {}", out.content));
        }
        said.push(out.content);
    }
    // A new session: signed in from the vault, or (--ephemeral) not.
    let h2 = make();
    said.extend(h2.start_all().await);
    let again = status(&h2, "o");
    match (ephemeral, &again) {
        (false, Status::Connected) | (true, Status::SignIn) => {}
        _ => {
            return fail(
                seed,
                format!("--ephemeral {ephemeral}: next session {again:?}"),
            );
        }
    }
    drop(h2);
    // That session's last requests (its event stream, opened as it
    // started) may still be on their way: let them land before signing
    // out.
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    let logout = rng.random_bool(0.5);
    let mark = f.world.lock().unwrap().seen.len();
    if logout {
        if !h.logout("o").map_err(|e| e.to_string())? {
            return fail(seed, "signed out of nothing");
        }
        said.extend(h.reconnect("o").await.err());
        if status(&h, "o") != Status::SignIn {
            return fail(seed, format!("signed out but {:?}", status(&h, "o")));
        }
    }
    trace.push(format!(
        "sign-in same-origin {} header {} register {} short {} ephemeral {ephemeral} moved {moved} \
         forged {forged} pasted {pasted} calls {calls} revoked {revoked} logout {logout}",
        setup.same_origin,
        setup.header,
        setup.register,
        setup.expires < 60
    ));

    // Where everything went.
    let w = f.world.lock().unwrap();
    let mut secret = w.secret.clone();
    secret.retain(|s| s.len() >= 8);
    for (i, s) in w.seen.iter().enumerate() {
        let path = s.path.split('?').next().unwrap_or("");
        if s.port == f.away {
            return fail(seed, format!("the third origin was reached: {s:?}"));
        }
        let to_server = s.port == f.mcp && path == "/mcp";
        let to_token = s.port == f.auth && path == "/token";
        for t in &secret {
            if s.auth.contains(t.as_str()) && !to_server {
                return fail(seed, format!("a token went to {}:{path}", s.port));
            }
            if s.body.contains(t.as_str()) && !to_token {
                return fail(
                    seed,
                    format!("a secret went to {}:{path} in a body", s.port),
                );
            }
            if s.path.contains(t.as_str()) {
                return fail(seed, format!("a secret in an address: {}", s.port));
            }
        }
        if s.auth.contains("sim-credential-value") && path != "/moved" {
            return fail(seed, format!("a credential header went to {path}"));
        }
        if logout && i >= mark && !s.auth.is_empty() {
            return fail(
                seed,
                format!("a token after signing out: {} {path}", s.method),
            );
        }
    }
    let audit = AuditLog::new(&agents)
        .read(&Filter::default())
        .map_err(|e| e.to_string())?;
    let audit = format!("{:?}", audit.entries);
    for t in &secret {
        if audit.contains(t.as_str()) {
            return fail(seed, "a token in the audit log");
        }
        if let Some(s) = said.iter().find(|s| s.contains(t.as_str())) {
            return fail(seed, format!("a token in what was said: {s}"));
        }
    }
    if !audit.contains("mcp:o") {
        return fail(seed, "the sign-in's requests weren't logged");
    }
    Ok(())
}

fn context(
    root: &Path,
    secrets: &Arc<cloak_code::secrets::Secrets>,
    agents: &Path,
) -> cloak_code::tools::Context {
    cloak_code::tools::Context {
        root: root.to_path_buf(),
        cwd: root.to_path_buf(),
        sandbox: Arc::new(Sandbox::off("sim")),
        secrets: secrets.clone(),
        jobs: Default::default(),
        todos: Default::default(),
        mode: Default::default(),
        plans: Default::default(),
        journal: Default::default(),
        skills: Default::default(),
        cancel: Default::default(),
        agents: cloak_code::agents::context(cloak_code::agents::test_egress(agents), None),
        events: None,
        dirs: Default::default(),
        hosts: Default::default(),
    }
}
