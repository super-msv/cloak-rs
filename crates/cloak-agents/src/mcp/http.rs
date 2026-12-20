//! Streamable HTTP on this machine: POST `/mcp` with a bearer token, JSON
//! answers (no event streams), one session per `Mcp-Session-Id`.
//!
//! Only `127.0.0.1`/`localhost` as the Host (against DNS rebinding), an
//! Origin only from this machine and port, and the token compared in
//! constant time. With no stream back, the server can't ask the user
//! (elicitation) or report progress over HTTP: questions are answered no.

use std::collections::HashMap;
use std::io;
use std::sync::{Arc, Mutex};

use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use super::{Server, error, tool_result};
use crate::tool::{Context, Refuse};

const MAX_BODY: usize = 4 * 1024 * 1024;
const MAX_HEAD: usize = 64 * 1024;
/// Sessions kept at most; the oldest go first.
const MAX_SESSIONS: usize = 64;

/// One HTTP session.
struct HttpSession {
    ctx: Context,
    running: Arc<Mutex<HashMap<String, tokio::task::AbortHandle>>>,
    made: std::time::Instant,
}

type Sessions = Mutex<HashMap<String, Arc<HttpSession>>>;

/// A random bearer token for [`Server::serve_http`].
pub fn random_token() -> String {
    cloak_reqwest::vault::hex(&rand::random::<[u8; 32]>())
}

/// Compares secrets in time that doesn't depend on where they differ.
fn same_secret(a: &str, b: &str) -> bool {
    a.len() == b.len()
        && a.bytes()
            .zip(b.bytes())
            .fold(0u8, |acc, (x, y)| acc | (x ^ y))
            == 0
}

impl Server {
    /// Serves streamable HTTP on `listener` (bind it to 127.0.0.1): POST
    /// `/mcp` with `Authorization: Bearer TOKEN`. Each session (from
    /// `initialize`, by `Mcp-Session-Id`) has its own context.
    pub async fn serve_http(&self, listener: TcpListener, token: String) -> io::Result<()> {
        let port = listener.local_addr()?.port();
        let shared = Arc::new((self.clone(), token, Sessions::default()));
        loop {
            let (socket, _) = listener.accept().await?;
            let shared = shared.clone();
            tokio::spawn(async move {
                let (server, token, sessions) = &*shared;
                if let Err(e) = connection(socket, server, token, sessions, port).await {
                    tracing::debug!("MCP over HTTP: {e}");
                }
            });
        }
    }
}

async fn connection(
    mut socket: TcpStream,
    server: &Server,
    token: &str,
    sessions: &Sessions,
    port: u16,
) -> io::Result<()> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 8192];
    let head_end = loop {
        let n = socket.read(&mut chunk).await?;
        if n == 0 {
            return Ok(());
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break i + 4;
        }
        if buf.len() > MAX_HEAD {
            return respond(&mut socket, 431, &[], "").await;
        }
    };
    let head = String::from_utf8_lossy(&buf[..head_end]).into_owned();
    let mut lines = head.split("\r\n");
    let mut first = lines.next().unwrap_or("").split_whitespace();
    let method = first.next().unwrap_or("").to_string();
    let path = first.next().unwrap_or("").to_string();
    let headers: Vec<(String, String)> = lines
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_string()))
        .collect();
    let header = |name: &str| {
        headers
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    };

    let local = |h: &str| {
        let host = h.rsplit_once(':').map_or(h, |(h, _)| h);
        matches!(host, "127.0.0.1" | "localhost" | "[::1]")
    };
    if !header("host").is_some_and(local) {
        return respond(&mut socket, 403, &[], "wrong host").await;
    }
    if let Some(origin) = header("origin") {
        let ok = origin
            .strip_prefix("http://")
            .is_some_and(|o| local(o) && o.ends_with(&format!(":{port}")));
        if !ok {
            return respond(&mut socket, 403, &[], "origin not allowed").await;
        }
    }
    let given = header("authorization")
        .and_then(|a| a.strip_prefix("Bearer "))
        .unwrap_or("");
    if !same_secret(given.trim(), token) {
        return respond(
            &mut socket,
            401,
            &[("WWW-Authenticate", "Bearer")],
            "a bearer token is needed",
        )
        .await;
    }
    if path.split('?').next() != Some("/mcp") {
        return respond(&mut socket, 404, &[], "use /mcp").await;
    }
    let session_id = header("mcp-session-id").map(str::to_string);
    match method.as_str() {
        "POST" => {}
        "DELETE" => {
            let known = session_id.is_some_and(|s| sessions.lock().unwrap().remove(&s).is_some());
            return respond(&mut socket, if known { 200 } else { 404 }, &[], "").await;
        }
        _ => return respond(&mut socket, 405, &[("Allow", "POST, DELETE")], "").await,
    }
    let length: usize = header("content-length")
        .and_then(|l| l.parse().ok())
        .unwrap_or(0);
    if length > MAX_BODY {
        return respond(&mut socket, 413, &[], "too large").await;
    }
    let mut body = buf[head_end..].to_vec();
    while body.len() < length {
        let n = socket.read(&mut chunk).await?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&chunk[..n]);
    }
    body.truncate(length);
    let msg: Value = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(e) => {
            let answer = error(Value::Null, -32700, &format!("not JSON: {e}"));
            return respond_json(&mut socket, 400, None, &answer).await;
        }
    };
    let method = msg.get("method").and_then(Value::as_str).unwrap_or("");
    let (id, session) = if method == "initialize" {
        let ctx = match (server.make)(Arc::new(Refuse)) {
            Ok(c) => c,
            Err(e) => {
                let answer = error(
                    msg.get("id").cloned().unwrap_or(Value::Null),
                    -32603,
                    &e.to_string(),
                );
                return respond_json(&mut socket, 500, None, &answer).await;
            }
        };
        let id = random_token();
        let s = Arc::new(HttpSession {
            ctx,
            running: Arc::default(),
            made: std::time::Instant::now(),
        });
        let mut all = sessions.lock().unwrap();
        if all.len() >= MAX_SESSIONS
            && let Some(oldest) = all
                .iter()
                .min_by_key(|(_, s)| s.made)
                .map(|(k, _)| k.clone())
        {
            all.remove(&oldest);
        }
        all.insert(id.clone(), s.clone());
        (id, s)
    } else {
        let found = session_id
            .as_ref()
            .and_then(|s| sessions.lock().unwrap().get(s).cloned());
        match (session_id, found) {
            (Some(id), Some(s)) => (id, s),
            (Some(_), None) => return respond(&mut socket, 404, &[], "unknown session").await,
            (None, _) => return respond(&mut socket, 400, &[], "missing Mcp-Session-Id").await,
        }
    };
    match handle(server, &session, msg).await {
        Some(answer) => respond_json(&mut socket, 200, Some(&id), &answer).await,
        None => respond(&mut socket, 202, &[], "").await,
    }
}

/// One message; the answer, if it has one.
async fn handle(server: &Server, session: &HttpSession, msg: Value) -> Option<Value> {
    if msg.is_array() {
        return Some(error(Value::Null, -32600, "batches aren't taken"));
    }
    let id = msg.get("id").cloned();
    let method = msg.get("method").and_then(Value::as_str);
    let params = msg.get("params").cloned().unwrap_or(Value::Null);
    match (method, id) {
        (Some("tools/call"), Some(id)) => {
            let name = params
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            if server.registry.get(&name).is_none() {
                return Some(error(id, -32602, &format!("no tool called `{name}`")));
            }
            let args = params.get("arguments").cloned().unwrap_or(Value::Null);
            let (registry, ctx) = (server.registry.clone(), session.ctx.clone());
            let key = id.to_string();
            let task = {
                let mut running = session.running.lock().unwrap();
                let task =
                    tokio::spawn(async move { registry.call_with_text(&name, args, &ctx).await });
                running.insert(key.clone(), task.abort_handle());
                task
            };
            let out = task.await;
            session.running.lock().unwrap().remove(&key);
            // Cancelled: no answer.
            let r = out.ok()?;
            Some(json!({"jsonrpc": "2.0", "id": id, "result": tool_result(r)}))
        }
        (Some(m), Some(id)) => Some(match server.request(None, &session.ctx, m, params) {
            Ok(result) => json!({"jsonrpc": "2.0", "id": id, "result": result}),
            Err((code, text)) => error(id, code, &text),
        }),
        (Some(m), None) => {
            if m == "notifications/cancelled"
                && let Some(rid) = msg.pointer("/params/requestId")
                && let Some(h) = session.running.lock().unwrap().remove(&rid.to_string())
            {
                h.abort();
            }
            None
        }
        // Answers to requests we never send over HTTP.
        (None, _) => None,
    }
}

async fn respond(
    socket: &mut TcpStream,
    status: u16,
    headers: &[(&str, &str)],
    body: &str,
) -> io::Result<()> {
    let reason = match status {
        200 => "OK",
        202 => "Accepted",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        413 => "Payload Too Large",
        431 => "Request Header Fields Too Large",
        _ => "Error",
    };
    let mut head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    for (k, v) in headers {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    if !body.is_empty() {
        head.push_str("Content-Type: text/plain; charset=utf-8\r\n");
    }
    head.push_str("\r\n");
    socket.write_all(head.as_bytes()).await?;
    socket.write_all(body.as_bytes()).await?;
    socket.shutdown().await
}

async fn respond_json(
    socket: &mut TcpStream,
    status: u16,
    session: Option<&str>,
    body: &Value,
) -> io::Result<()> {
    let body = body.to_string();
    let reason = match status {
        200 => "OK",
        500 => "Internal Server Error",
        _ => "Bad Request",
    };
    let mut head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    if let Some(s) = session {
        head.push_str(&format!("Mcp-Session-Id: {s}\r\n"));
    }
    head.push_str("\r\n");
    socket.write_all(head.as_bytes()).await?;
    socket.write_all(body.as_bytes()).await?;
    socket.shutdown().await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secrets_compare() {
        assert!(same_secret("abc", "abc"));
        assert!(!same_secret("abc", "abd"));
        assert!(!same_secret("abc", "ab"));
    }
}
