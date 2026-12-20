//! MCP servers at a URL: streamable HTTP (each message a POST, answers as
//! JSON or a stream of server-sent events, the server's own messages on a
//! GET stream) and the older transport (a GET stream that names where to
//! POST).
//!
//! They're reached the way models are ([`crate::net::Route`]): on this
//! machine directly; on your network only with `local = true`; anywhere
//! else through the VPN or Tor, and directly only with `direct = true`
//! for that server (or `--direct` for the session). Each request goes
//! through cloak-agents' egress policy first and into the audit log as
//! `mcp:NAME` (the server's own host is allowed even if the profile's
//! allow list doesn't name it; its deny list still wins). Headers come
//! from the vault by name, read at each connection.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use cloak_agents::egress::{Egress, Permit};
use cloak_reqwest::vault::Zeroizing;
use serde_json::Value;
use tokio::sync::mpsc::UnboundedSender;
use tokio_util::sync::CancellationToken;

use super::{Client, Inbox, START_TIMEOUT, Start, Wire};
use crate::config::{McpServer, McpTransport};
use crate::model::Meter;
use crate::model::transport::chain;
use crate::net::{CloudPlan, Network, Route, Tone};
use crate::secrets::Secrets;

/// How a server at a URL is reached.
pub struct Way {
    /// The route.
    pub route: Arc<Route>,
    /// The egress policy its requests go through (with the direct route
    /// allowed when the server asks for it).
    pub egress: Egress,
    /// "local", "VPN", "Tor", "direct"...
    pub label: String,
    /// Its colour.
    pub tone: Tone,
}

/// The policy `e` with the direct route allowed and first: for a server
/// the user set `direct = true` on.
pub fn direct_egress(e: &Egress) -> Egress {
    Egress::with_profile(
        e.dir(),
        e.session().clone(),
        crate::agents::with_plan(e.profile().clone(), Some(&CloudPlan::Direct), true),
        e.scrubber().clone(),
    )
    .with_retention(e.retention())
}

/// How server `name` at its `url` is reached: never directly unless it's
/// on this machine, on your network with `local = true`, or `direct =
/// true` (or the session's `--direct`) says so.
pub async fn way(
    name: &str,
    server: &McpServer,
    network: &Arc<Network>,
    egress: &Egress,
) -> Result<Way, String> {
    let url = server
        .url
        .as_deref()
        .ok_or_else(|| format!("MCP server {name} has no `url`"))?;
    way_to(name, server, url, network, egress).await
}

/// How `url` is reached for server `name` (its sign-in server's
/// addresses): the server's own `local` and `direct` settings, applied
/// to that URL.
pub async fn way_to(
    name: &str,
    server: &McpServer,
    url: &str,
    network: &Arc<Network>,
    egress: &Egress,
) -> Result<Way, String> {
    let (net, egress) = if server.direct && !network.is_direct() {
        (network.direct_twin(), direct_egress(egress))
    } else {
        (network.clone(), egress.clone())
    };
    let route = Route::for_url_in(url, server.local, &format!("mcp.servers.{name}"), &net)
        .await
        .map_err(|e| {
            if e.contains("local = true") || server.direct {
                e
            } else {
                format!(
                    "{e} (or, for this server only, `direct = true` under [mcp.servers.{name}])"
                )
            }
        })?;
    Ok(Way {
        label: route.label(),
        tone: route.tone(),
        route: Arc::new(route),
        egress,
    })
}

/// A server at a URL, to connect to (again).
pub struct Remote {
    /// Where.
    pub url: String,
    /// The older transport (`transport = "sse"`).
    pub sse: bool,
    /// The route.
    pub route: Arc<Route>,
    /// The egress policy and the audit log, as `mcp:NAME`.
    pub meter: Meter,
    /// (header, prefix, secret name): the vault's value, after the prefix
    /// (`Bearer `).
    pub headers: Vec<(String, String, String)>,
    /// (header, value) given as is (a project's `.mcp.json`).
    pub literal: Vec<(String, String)>,
    /// The vault.
    pub secrets: Arc<Secrets>,
    /// Its sign-in (`/mcp login`), when it uses one.
    pub auth: Option<Arc<super::oauth::Auth>>,
    /// Set when the server answers `401`: it wants a sign-in.
    pub unauthorized: Arc<AtomicBool>,
}

/// Whether `server` signs in with OAuth (`/mcp login`): it's at a URL
/// and no token is set for it by hand (`bearer`, an `Authorization`
/// header).
pub fn uses_sign_in(server: &McpServer) -> bool {
    server.url.is_some()
        && server.bearer.is_none()
        && !server
            .headers
            .keys()
            .chain(server.literal_headers.iter().map(|(k, _)| k))
            .any(|k| k.eq_ignore_ascii_case("authorization"))
}

impl Remote {
    /// For server `name`, reached `way`.
    pub fn new(name: &str, server: &McpServer, way: &Way, secrets: Arc<Secrets>) -> Remote {
        let url = server.url.clone().unwrap_or_default();
        let mut headers: Vec<(String, String, String)> = Vec::new();
        if let Some(b) = &server.bearer {
            headers.push(("Authorization".into(), "Bearer ".into(), b.clone()));
        }
        for (h, secret) in &server.headers {
            headers.push((h.clone(), String::new(), secret.clone()));
        }
        Remote {
            meter: Meter::for_tool(way.egress.clone(), &format!("mcp:{name}"), &url),
            url,
            sse: server.transport == Some(McpTransport::Sse),
            route: way.route.clone(),
            headers,
            literal: server.literal_headers.clone(),
            secrets,
            auth: None,
            unauthorized: Arc::default(),
        }
    }

    /// Signs in with `auth` (when it holds tokens for this server).
    pub fn with_auth(mut self, auth: Arc<super::oauth::Auth>) -> Remote {
        self.auth = Some(auth);
        self
    }
}

#[async_trait::async_trait]
impl Start for Remote {
    async fn start(
        &self,
        name: &str,
        notes: UnboundedSender<String>,
    ) -> Result<Arc<Client>, String> {
        let mut headers = Vec::new();
        for (h, prefix, secret) in &self.headers {
            match self.secrets.get(secret)? {
                Some(v) => headers.push((h.clone(), Zeroizing::new(format!("{prefix}{}", *v)))),
                None => {
                    let which = if prefix.is_empty() {
                        format!("headers.{h}")
                    } else {
                        "bearer".into()
                    };
                    return Err(format!(
                        "{which}: the vault has no secret by the name given (header values are \
                         secret names: add one with `cloak code secret set NAME`)"
                    ));
                }
            }
        }
        for (h, v) in &self.literal {
            headers.push((h.clone(), Zeroizing::new(v.clone())));
        }
        let http = self.route.client().await?;
        let inbox = Arc::new(Inbox::default());
        let shared = Arc::new(Shared {
            name: name.to_string(),
            auth: self.auth.clone(),
            unauthorized: self.unauthorized.clone(),
            url: self.url.clone(),
            http,
            route: self.route.clone(),
            meter: self.meter.clone(),
            headers,
            session: Mutex::new(None),
            version: Mutex::new(None),
            stop: CancellationToken::new(),
            inbox: inbox.clone(),
        });
        let wire: Box<dyn Wire> = if self.sse {
            Box::new(SseWire::open(shared).await?)
        } else {
            Box::new(HttpWire {
                shared,
                listening: AtomicBool::new(false),
            })
        };
        let client = Client::new(name, wire, None, Some(notes), &inbox);
        client.hello().await?;
        Ok(client)
    }
}

/// What a connection's requests share.
struct Shared {
    name: String,
    /// The sign-in, if it uses one.
    auth: Option<Arc<super::oauth::Auth>>,
    /// Set on a `401`.
    unauthorized: Arc<AtomicBool>,
    url: String,
    http: reqwest::Client,
    route: Arc<Route>,
    meter: Meter,
    headers: Vec<(String, Zeroizing<String>)>,
    /// `Mcp-Session-Id`, once the server gives one.
    session: Mutex<Option<String>>,
    /// The protocol version agreed on.
    version: Mutex<Option<String>>,
    /// Fires when the connection is dropped.
    stop: CancellationToken,
    inbox: Arc<Inbox>,
}

impl Shared {
    /// The request with the connection's headers, and the sign-in's
    /// token (and which one was sent).
    async fn build(
        &self,
        mut rb: reqwest::RequestBuilder,
    ) -> (reqwest::RequestBuilder, Option<Zeroizing<String>>) {
        let bearer = match &self.auth {
            Some(a) => a.bearer().await,
            None => None,
        };
        if let Some(t) = &bearer {
            rb = rb.header("Authorization", format!("Bearer {}", t.as_str()));
        }
        (self.headers(rb), bearer)
    }

    fn headers(&self, mut rb: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        for (k, v) in &self.headers {
            rb = rb.header(k.as_str(), v.as_str());
        }
        if let Some(s) = self.session.lock().unwrap().clone() {
            rb = rb.header("Mcp-Session-Id", s);
        }
        if let Some(v) = self.version.lock().unwrap().clone() {
            rb = rb.header("MCP-Protocol-Version", v);
        }
        rb
    }

    /// `text` without the headers' values or the sign-in's tokens.
    fn scrub(&self, text: &str) -> String {
        let mut t = text.to_string();
        for (_, v) in &self.headers {
            if v.len() >= 4 {
                t = t.replace(v.as_str(), "[secret]");
            }
        }
        for v in self.auth.iter().flat_map(|a| a.hidden()) {
            if v.len() >= 4 {
                t = t.replace(v.as_str(), "[secret]");
            }
        }
        t
    }

    /// A `401` for a request that sent `used`: whether to try again with
    /// a refreshed token. Otherwise, the server wants a sign-in.
    async fn retry_after_401(&self, used: Option<&str>) -> bool {
        if let Some(a) = &self.auth
            && used.is_some()
            && a.refused(used).await
        {
            return true;
        }
        self.unauthorized.store(true, Ordering::SeqCst);
        false
    }

    /// A message (or a batch) from the server, as JSON text.
    fn take(&self, data: &str) {
        let Ok(msg) = serde_json::from_str::<Value>(data) else {
            return;
        };
        if let Some(v) = msg["result"]["protocolVersion"].as_str() {
            *self.version.lock().unwrap() = Some(v.to_string());
        }
        self.inbox.deliver(msg);
    }

    /// POSTs `body` to `url`, through the policy (logged); once more
    /// with a refreshed token if the server refused the sign-in's.
    async fn post(
        &self,
        url: &str,
        body: Vec<u8>,
    ) -> Result<(reqwest::Response, Permit, u64), String> {
        let (r, permit, sent, used) = self.post_once(url, body.clone()).await?;
        if r.status().as_u16() == 401
            && self
                .retry_after_401(used.as_deref().map(|t| t.as_str()))
                .await
        {
            permit.fail(sent, "HTTP 401 (the sign-in was refreshed)");
            let (r, permit, sent, _) = self.post_once(url, body).await?;
            if r.status().as_u16() == 401 {
                self.unauthorized.store(true, Ordering::SeqCst);
            }
            return Ok((r, permit, sent));
        }
        Ok((r, permit, sent))
    }

    async fn post_once(
        &self,
        url: &str,
        body: Vec<u8>,
    ) -> Result<(reqwest::Response, Permit, u64, Option<Zeroizing<String>>), String> {
        let permit = self.meter.permit_as("POST", url, &self.route)?;
        let sent = body.len() as u64;
        let (rb, used) = self.build(self.http.post(url)).await;
        let rb = rb
            .header("Content-Type", "application/json")
            .header("Accept", "application/json, text/event-stream")
            .body(body);
        let r = tokio::select! {
            r = rb.send() => r,
            _ = self.stop.cancelled() => {
                permit.fail(0, "the connection was closed");
                return Err("the connection was closed".into());
            }
        };
        match r {
            Ok(r) => {
                self.meter.sent(sent);
                Ok((r, permit, sent, used))
            }
            Err(e) => {
                let why = self.scrub(&format!("couldn't reach {url}: {}", chain(&e)));
                permit.fail(0, &why);
                Err(why)
            }
        }
    }

    /// A refused request's error, with a hint for sign-ins.
    fn refused(&self, status: u16, body: &str) -> String {
        let body = crate::tools::one_line(&self.scrub(body), 200);
        let hint = match status {
            401 if self.auth.is_some() => format!(
                " (it needs a sign-in: /mcp login {}; or, with a token of your own, put it in \
                 the vault with `cloak code secret set NAME` and set `bearer = \"NAME\"` for \
                 this server)",
                self.name
            ),
            401 | 403 => " (the server wants a sign-in: put its token in the vault with `cloak \
                          code secret set NAME` and set `bearer = \"NAME\"` or `headers` for \
                          this server)"
                .to_string(),
            _ => String::new(),
        };
        if body.trim().is_empty() {
            format!("HTTP {status}{hint}")
        } else {
            format!("HTTP {status}: {body}{hint}")
        }
    }
}

fn is_sse(r: &reqwest::Response) -> bool {
    r.headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.to_ascii_lowercase().starts_with("text/event-stream"))
}

/// Server-sent events, from chunks of bytes.
#[derive(Default)]
pub struct Events {
    buf: Vec<u8>,
    event: Option<String>,
    data: Vec<String>,
}

impl Events {
    /// The events these bytes finish: (event type, data).
    pub fn push(&mut self, chunk: &[u8]) -> Vec<(Option<String>, String)> {
        self.buf.extend_from_slice(chunk);
        let mut out = Vec::new();
        while let Some(i) = self.buf.iter().position(|&b| b == b'\n') {
            let raw: Vec<u8> = self.buf.drain(..=i).collect();
            let line = String::from_utf8_lossy(&raw);
            let line = line.trim_end_matches(['\n', '\r']);
            if line.is_empty() {
                if !self.data.is_empty() {
                    out.push((self.event.take(), self.data.join("\n")));
                    self.data.clear();
                }
                self.event = None;
                continue;
            }
            if line.starts_with(':') {
                continue;
            }
            let (field, value) = match line.split_once(':') {
                Some((f, v)) => (f, v.strip_prefix(' ').unwrap_or(v)),
                None => (line, ""),
            };
            match field {
                "data" => self.data.push(value.to_string()),
                "event" => self.event = Some(value.to_string()),
                _ => {}
            }
        }
        out
    }
}

/// Reads a stream of events until it ends (or the connection is
/// dropped), handing each to `on`; then logs its bytes.
async fn read_events(
    mut resp: reqwest::Response,
    permit: Permit,
    sent: u64,
    stop: &CancellationToken,
    mut on: impl FnMut(Option<&str>, &str) + Send,
) {
    let mut events = Events::default();
    let mut bytes = sent;
    loop {
        let chunk = tokio::select! {
            c = resp.chunk() => c,
            _ = stop.cancelled() => break,
        };
        match chunk {
            Ok(Some(c)) => {
                bytes += c.len() as u64;
                for (ev, data) in events.push(&c) {
                    on(ev.as_deref(), &data);
                }
            }
            Ok(None) => break,
            Err(e) => {
                permit.fail(bytes, &format!("the stream broke: {}", chain(&e)));
                return;
            }
        }
    }
    permit.finish(bytes);
}

/// Streamable HTTP.
struct HttpWire {
    shared: Arc<Shared>,
    listening: AtomicBool,
}

impl Drop for HttpWire {
    fn drop(&mut self) {
        self.shared.stop.cancel();
    }
}

#[async_trait::async_trait]
impl Wire for HttpWire {
    async fn send(&self, msg: Value) -> Result<(), String> {
        let s = &self.shared;
        let method = msg["method"].as_str().unwrap_or("").to_string();
        let had_session = s.session.lock().unwrap().is_some();
        let (resp, permit, sent) = match s.post(&s.url, msg.to_string().into_bytes()).await {
            Ok(x) => x,
            Err(e) => {
                s.inbox.closed();
                return Err(e);
            }
        };
        if let Some(id) = resp
            .headers()
            .get("mcp-session-id")
            .and_then(|v| v.to_str().ok())
        {
            *s.session.lock().unwrap() = Some(id.to_string());
        }
        let status = resp.status().as_u16();
        if !(200..300).contains(&status) {
            let text = resp.text().await.unwrap_or_default();
            permit.fail(sent + text.len() as u64, &format!("HTTP {status}"));
            if status == 404 && had_session {
                s.inbox.closed();
                return Err(
                    "the server ended the session (it's started again with the next call)".into(),
                );
            }
            return Err(s.refused(status, &text));
        }
        if is_sse(&resp) {
            let shared = s.clone();
            tokio::spawn(async move {
                let stop = shared.stop.clone();
                read_events(resp, permit, sent, &stop, |_, data| shared.take(data)).await;
            });
        } else {
            let body = tokio::select! {
                b = resp.bytes() => b.map_err(|e| chain(&e)),
                _ = s.stop.cancelled() => Err("the connection was closed".into()),
            };
            match body {
                Ok(b) => {
                    permit.finish(sent + b.len() as u64);
                    if !b.is_empty() {
                        s.take(&String::from_utf8_lossy(&b));
                    }
                }
                Err(e) => {
                    permit.fail(sent, &e);
                    return Err(e);
                }
            }
        }
        // The server's own messages (lists that changed) come on a stream
        // of their own, if it offers one.
        if method == "notifications/initialized" && !self.listening.swap(true, Ordering::SeqCst) {
            tokio::spawn(listen(s.clone()));
        }
        Ok(())
    }
}

/// Listens on the GET stream for the server's own messages, opening it
/// again when it ends (waiting longer each time); stops when the server
/// doesn't offer one, or the connection is dropped.
async fn listen(s: Arc<Shared>) {
    let mut wait = 1u64;
    loop {
        if s.stop.is_cancelled() || !s.inbox.open() {
            return;
        }
        let Ok(permit) = s.meter.permit_as("GET", &s.url, &s.route) else {
            return;
        };
        let (rb, _) = s.build(s.http.get(&s.url)).await;
        let rb = rb.header("Accept", "text/event-stream");
        let began = Instant::now();
        let r = tokio::select! {
            r = rb.send() => r,
            _ = s.stop.cancelled() => {
                permit.fail(0, "the connection was closed");
                return;
            }
        };
        match r {
            Ok(resp) if resp.status().is_success() && is_sse(&resp) => {
                let stop = s.stop.clone();
                read_events(resp, permit, 0, &stop, |_, data| s.take(data)).await;
            }
            Ok(resp) => {
                // 405: the server offers no stream.
                permit.fail(0, &format!("HTTP {}", resp.status().as_u16()));
                return;
            }
            Err(e) => permit.fail(0, &s.scrub(&chain(&e))),
        }
        if began.elapsed() > Duration::from_secs(30) {
            wait = 1;
        }
        tokio::select! {
            _ = tokio::time::sleep(Duration::from_secs(wait)) => {}
            _ = s.stop.cancelled() => return,
        }
        wait = (wait * 2).min(30);
    }
}

/// `endpoint` (as the older transport's server names it) against `base`:
/// only on the same scheme, host and port.
///
/// ```
/// use cloak_code::tools::mcp::http::same_origin;
///
/// let base = "https://mcp.example.com/sse";
/// assert_eq!(
///     same_origin(base, "/messages?session=1").unwrap(),
///     "https://mcp.example.com/messages?session=1"
/// );
/// assert!(same_origin(base, "https://elsewhere.example/messages").is_err());
/// ```
pub fn same_origin(base: &str, endpoint: &str) -> Result<String, String> {
    let b = reqwest::Url::parse(base).map_err(|e| format!("{base}: {e}"))?;
    let u = b
        .join(endpoint.trim())
        .map_err(|e| format!("the server's endpoint isn't a URL: {e}"))?;
    if u.scheme() != b.scheme()
        || u.host_str() != b.host_str()
        || u.port_or_known_default() != b.port_or_known_default()
    {
        return Err(format!(
            "the server sends its messages to {} (another host than {}): not following it",
            u.host_str().unwrap_or("?"),
            b.host_str().unwrap_or("?")
        ));
    }
    Ok(u.to_string())
}

/// The older transport: a GET stream, and POSTs where it says.
struct SseWire {
    shared: Arc<Shared>,
    post: String,
}

impl Drop for SseWire {
    fn drop(&mut self) {
        self.shared.stop.cancel();
    }
}

impl SseWire {
    async fn open(s: Arc<Shared>) -> Result<SseWire, String> {
        let mut tries = 0;
        let (resp, permit) = loop {
            tries += 1;
            let permit = s.meter.permit_as("GET", &s.url, &s.route)?;
            let (rb, used) = s.build(s.http.get(&s.url)).await;
            let rb = rb.header("Accept", "text/event-stream");
            let resp = match rb.send().await {
                Ok(r) => r,
                Err(e) => {
                    let why = s.scrub(&format!("couldn't reach {}: {}", s.url, chain(&e)));
                    permit.fail(0, &why);
                    return Err(why);
                }
            };
            if resp.status().as_u16() == 401
                && tries == 1
                && s.retry_after_401(used.as_deref().map(|t| t.as_str())).await
            {
                permit.fail(0, "HTTP 401 (the sign-in was refreshed)");
                continue;
            }
            if resp.status().as_u16() == 401 {
                s.unauthorized.store(true, Ordering::SeqCst);
            }
            break (resp, permit);
        };
        let status = resp.status().as_u16();
        if !(200..300).contains(&status) || !is_sse(&resp) {
            let text = resp.text().await.unwrap_or_default();
            permit.fail(text.len() as u64, &format!("HTTP {status}"));
            return Err(if (200..300).contains(&status) {
                "the server didn't answer with an event stream (is it `transport = \"http\"`?)"
                    .into()
            } else {
                s.refused(status, &text)
            });
        }
        let (tx, rx) = tokio::sync::oneshot::channel::<String>();
        let reader = s.clone();
        tokio::spawn(async move {
            let mut tx = Some(tx);
            let stop = reader.stop.clone();
            read_events(resp, permit, 0, &stop, |event, data| {
                if event == Some("endpoint") {
                    if let Some(t) = tx.take() {
                        let _ = t.send(data.to_string());
                    }
                } else {
                    reader.take(data);
                }
            })
            .await;
            reader.inbox.closed();
        });
        let endpoint = match tokio::time::timeout(START_TIMEOUT, rx).await {
            Ok(Ok(e)) => e,
            _ => {
                s.stop.cancel();
                return Err(
                    "the server didn't say where to send messages (no `endpoint` event)".into(),
                );
            }
        };
        let post = match same_origin(&s.url, &endpoint) {
            Ok(p) => p,
            Err(e) => {
                s.stop.cancel();
                return Err(e);
            }
        };
        Ok(SseWire { shared: s, post })
    }
}

#[async_trait::async_trait]
impl Wire for SseWire {
    async fn send(&self, msg: Value) -> Result<(), String> {
        let s = &self.shared;
        let (resp, permit, sent) = s.post(&self.post, msg.to_string().into_bytes()).await?;
        let status = resp.status().as_u16();
        let text = resp.text().await.unwrap_or_default();
        if !(200..300).contains(&status) {
            permit.fail(sent + text.len() as u64, &format!("HTTP {status}"));
            return Err(s.refused(status, &text));
        }
        permit.finish(sent + text.len() as u64);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn events_across_chunks() {
        let mut e = Events::default();
        assert!(e.push(b"event: endpoint\r\ndata: /mes").is_empty());
        let got = e.push(b"sages?s=1\r\n\r\n: a comment\n\ndata: {\"a\":\ndata: 1}\n\n");
        assert_eq!(
            got,
            vec![
                (Some("endpoint".into()), "/messages?s=1".into()),
                (None, "{\"a\":\n1}".into()),
            ]
        );
    }

    #[test]
    fn endpoints_stay_on_the_host() {
        assert_eq!(
            same_origin("http://127.0.0.1:9/sse", "/messages?id=1").unwrap(),
            "http://127.0.0.1:9/messages?id=1"
        );
        assert!(same_origin("https://a.example/sse", "https://a.example:443/m").is_ok());
        for bad in [
            "https://evil.example/m",
            "http://a.example/m",
            "https://a.example:8443/m",
        ] {
            let e = same_origin("https://a.example/sse", bad).unwrap_err();
            assert!(e.contains("another host"), "{bad}: {e}");
        }
    }
}
