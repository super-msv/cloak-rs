//! Signing in to an MCP server at a URL, the way the MCP authorization
//! spec says: OAuth 2.1 with PKCE (S256). The server's protected-resource
//! metadata names its sign-in server (found from its `401`'s
//! `WWW-Authenticate`, else at the well-known addresses); that server's
//! own metadata gives the endpoints; the app registers itself there when
//! it may (dynamic client registration), else uses the `client_id` you
//! set. Every one of these requests goes the server's way ([`super::http::way_to`]):
//! through the VPN or Tor, directly only where you allowed it, through
//! the egress policy and into the audit log as `mcp:NAME`.
//!
//! cloak never opens a browser: [`Pending::url`] is shown for you to open
//! yourself. The browser comes back to a listener on `127.0.0.1` at a
//! random port, which takes only the sign-in's own `state` (anything
//! else is answered with an error and ignored) and gives up after
//! [`LOGIN_TIMEOUT`]; or you paste the address the browser ended on
//! ([`Pending::pasted`]) when it runs on another machine.
//!
//! The tokens are kept in the vault under the server's name
//! ([`Store`]; in memory only under `--ephemeral`), tied to the server's
//! URL: they're sent only to that server and, to refresh them, to the
//! token endpoint they came from. They're scrubbed from every error,
//! tool result and log line.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine;
use cloak_agents::egress::Egress;
use cloak_reqwest::vault::Zeroizing;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::Digest;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::oneshot;

use crate::config::McpServer;
use crate::model::Meter;
use crate::model::transport::chain;
use crate::net::Network;
use crate::secrets::Secrets;

/// How long a sign-in waits for the browser.
pub const LOGIN_TIMEOUT: Duration = Duration::from_secs(300);
/// How long one sign-in request may take.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
/// The most of an answer read.
const MAX_BODY: usize = 256 * 1024;
/// A token this close to expiring is refreshed first.
const EARLY: u64 = 60;

/// A sign-in, as kept: the tokens, and how to refresh them.
#[derive(Clone, Default, Serialize, Deserialize)]
pub struct Saved {
    /// The server URL they're for: never sent anywhere else.
    pub resource: String,
    /// The access token.
    pub access_token: String,
    /// The refresh token, if the sign-in server gave one.
    #[serde(default)]
    pub refresh_token: Option<String>,
    /// When the access token expires (seconds since 1970).
    #[serde(default)]
    pub expires_at: Option<u64>,
    /// Where they're refreshed.
    pub token_endpoint: String,
    /// The app's client ID there.
    pub client_id: String,
    /// Its secret, when registration gave one.
    #[serde(default)]
    pub client_secret: Option<String>,
    /// The scopes asked for.
    #[serde(default)]
    pub scope: Option<String>,
}

impl std::fmt::Debug for Saved {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Saved")
            .field("resource", &self.resource)
            .field("token_endpoint", &self.token_endpoint)
            .field("expires_at", &self.expires_at)
            .finish_non_exhaustive()
    }
}

impl Saved {
    /// The values to keep out of text: tokens and the client secret.
    fn secrets(&self) -> Vec<String> {
        let mut v = vec![self.access_token.clone()];
        v.extend(self.refresh_token.clone());
        v.extend(self.client_secret.clone());
        v
    }

    fn expiring(&self) -> bool {
        self.expires_at.is_some_and(|t| now() + EARLY >= t)
    }
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Where sign-ins are kept: the vault, or (`--ephemeral`) this session's
/// memory, the vault only read.
pub struct Store {
    secrets: Arc<Secrets>,
    /// `--ephemeral`: what this session saved (`None`: signed out).
    memory: Option<Mutex<BTreeMap<String, Option<Zeroizing<String>>>>>,
}

impl Store {
    /// Kept in `secrets`' vault; with `ephemeral`, nothing is written.
    pub fn new(secrets: Arc<Secrets>, ephemeral: bool) -> Arc<Store> {
        Arc::new(Store {
            secrets,
            memory: ephemeral.then(Mutex::default),
        })
    }

    /// Server `name`'s sign-in, if any.
    pub fn load(&self, name: &str) -> Option<Saved> {
        let text = match self
            .memory
            .as_ref()
            .and_then(|m| m.lock().unwrap().get(name).cloned())
        {
            Some(kept) => kept?,
            None => self.secrets.sign_in(name).ok().flatten()?,
        };
        let s: Saved = serde_json::from_str(&text).ok()?;
        for v in s.secrets() {
            self.secrets.remember(&format!("MCP {name} sign-in"), &v);
        }
        Some(s)
    }

    /// Whether refreshing server `name`'s sign-in would leave the vault's
    /// copy stale: under `--ephemeral`, a sign-in read from the vault (the
    /// server hands out a new refresh token and drops the old, which the
    /// vault would go on holding). It isn't refreshed then: the session
    /// signs in again, in memory.
    pub fn would_strand(&self, name: &str) -> bool {
        self.memory
            .as_ref()
            .is_some_and(|m| !m.lock().unwrap().contains_key(name))
    }

    /// Keeps server `name`'s sign-in.
    pub fn save(&self, name: &str, s: &Saved) -> Result<(), String> {
        for v in s.secrets() {
            self.secrets.remember(&format!("MCP {name} sign-in"), &v);
        }
        let text = Zeroizing::new(serde_json::to_string(s).map_err(|e| e.to_string())?);
        match &self.memory {
            Some(m) => {
                m.lock().unwrap().insert(name.to_string(), Some(text));
                Ok(())
            }
            None => self.secrets.set_sign_in(name, &text),
        }
    }

    /// Forgets server `name`'s sign-in. Whether there was one.
    pub fn remove(&self, name: &str) -> bool {
        let had = self.load(name).is_some();
        match &self.memory {
            Some(m) => {
                m.lock().unwrap().insert(name.to_string(), None);
            }
            None => {
                self.secrets.remove_sign_in(name);
            }
        }
        had
    }

    /// Whether `name` is signed in to the server at `resource`.
    pub fn signed_in(&self, name: &str, resource: &str) -> bool {
        self.load(name).is_some_and(|s| s.resource == resource)
    }
}

/// Requests for server `name`'s sign-in, each the way the server itself
/// is reached (the route for that URL, the egress policy, the audit log
/// as `mcp:NAME`).
#[derive(Clone)]
pub struct Reach {
    /// The server's name.
    pub name: String,
    /// Its settings (`local`, `direct`).
    pub server: McpServer,
    /// The session's network.
    pub network: Arc<Network>,
    /// The policy.
    pub egress: Egress,
}

/// An answer: status, the `WWW-Authenticate` header, the body.
struct Answer {
    status: u16,
    challenge: Option<String>,
    body: String,
}

/// What to send.
enum Body {
    None,
    Json(Value),
    Form(Vec<(&'static str, String)>),
}

impl Reach {
    /// `method` `url`, `body`; `hide`: values never to show in an error.
    async fn send(
        &self,
        method: &str,
        url: &str,
        body: Body,
        hide: &[String],
    ) -> Result<Answer, String> {
        let way =
            super::http::way_to(&self.name, &self.server, url, &self.network, &self.egress).await?;
        let meter = Meter::for_tool(way.egress.clone(), &format!("mcp:{}", self.name), url);
        let permit = meter.permit_as(method, url, &way.route)?;
        let http = match way.route.client().await {
            Ok(c) => c,
            Err(e) => {
                permit.fail(0, &e);
                return Err(e);
            }
        };
        let mut rb = match method {
            "GET" => http.get(url),
            _ => http.post(url),
        }
        .header("Accept", "application/json")
        .timeout(REQUEST_TIMEOUT);
        let sent = match body {
            Body::None => 0,
            Body::Json(v) => {
                let b = v.to_string();
                let n = b.len();
                rb = rb
                    .header("Content-Type", "application/json")
                    .header("Accept", "application/json, text/event-stream")
                    .body(b);
                n
            }
            Body::Form(pairs) => {
                let b = Zeroizing::new(form(&pairs));
                let n = b.len();
                rb = rb
                    .header("Content-Type", "application/x-www-form-urlencoded")
                    .body(b.as_bytes().to_vec());
                n
            }
        } as u64;
        meter.sent(sent);
        let r = match rb.send().await {
            Ok(r) => r,
            Err(e) => {
                let why = scrub(
                    &format!("couldn't reach {}: {}", origin(url), chain(&e)),
                    hide,
                );
                permit.fail(sent, &why);
                return Err(why);
            }
        };
        let status = r.status().as_u16();
        let challenge = r
            .headers()
            .get("www-authenticate")
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        let mut r = r;
        let mut buf = Vec::new();
        loop {
            match r.chunk().await {
                Ok(Some(c)) => {
                    if buf.len() < MAX_BODY {
                        buf.extend_from_slice(&c);
                    }
                }
                Ok(None) => break,
                Err(e) => {
                    let why = scrub(&format!("the answer broke off: {}", chain(&e)), hide);
                    permit.fail(sent + buf.len() as u64, &why);
                    return Err(why);
                }
            }
        }
        permit.finish(sent + buf.len() as u64);
        Ok(Answer {
            status,
            challenge,
            body: String::from_utf8_lossy(&buf).into_owned(),
        })
    }

    /// GETs JSON at `url`: None when there's none there (404...).
    async fn json(&self, url: &str) -> Result<Option<Value>, String> {
        let a = self.send("GET", url, Body::None, &[]).await?;
        if !(200..300).contains(&a.status) {
            return Ok(None);
        }
        Ok(serde_json::from_str::<Value>(&a.body)
            .ok()
            .filter(Value::is_object))
    }
}

/// `pairs` as a form body.
fn form(pairs: &[(&'static str, String)]) -> String {
    let mut u = reqwest::Url::parse("http://x/").expect("a URL");
    u.query_pairs_mut()
        .extend_pairs(pairs.iter().map(|(k, v)| (*k, v.as_str())));
    u.query().unwrap_or("").to_string()
}

/// `text` without `hide`'s values.
fn scrub(text: &str, hide: &[String]) -> String {
    let mut t = text.to_string();
    for v in hide {
        if v.len() >= 4 {
            t = t.replace(v.as_str(), "[secret]");
        }
    }
    t
}

/// `scheme://host:port` of `url` (what's shown of an address that may
/// carry a query).
pub fn origin(url: &str) -> String {
    match reqwest::Url::parse(url) {
        Ok(u) => {
            let mut o = u.origin().ascii_serialization();
            o.push_str(u.path());
            o
        }
        Err(_) => "an address that isn't a URL".into(),
    }
}

/// The parameters of a `WWW-Authenticate: Bearer ...` header.
///
/// ```
/// use cloak_code::tools::mcp::oauth::challenge;
///
/// let c = challenge(r#"Bearer error="invalid_token", resource_metadata="https://a.example/.well-known/oauth-protected-resource", scope="read write""#);
/// assert_eq!(c.get("resource_metadata").unwrap(), "https://a.example/.well-known/oauth-protected-resource");
/// assert_eq!(c.get("scope").unwrap(), "read write");
/// ```
pub fn challenge(header: &str) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    let Some(rest) = header
        .trim()
        .get(..6)
        .filter(|s| s.eq_ignore_ascii_case("bearer"))
        .map(|_| &header.trim()[6..])
    else {
        return out;
    };
    let mut s = rest.trim_start();
    while !s.is_empty() {
        let Some(eq) = s.find('=') else { break };
        let key = s[..eq]
            .trim()
            .trim_start_matches(',')
            .trim()
            .to_ascii_lowercase();
        s = s[eq + 1..].trim_start();
        let value;
        if let Some(q) = s.strip_prefix('"') {
            let mut v = String::new();
            let mut chars = q.char_indices();
            let mut end = q.len();
            while let Some((i, c)) = chars.next() {
                match c {
                    '\\' => {
                        if let Some((_, n)) = chars.next() {
                            v.push(n);
                        }
                    }
                    '"' => {
                        end = i + 1;
                        break;
                    }
                    c => v.push(c),
                }
            }
            value = v;
            s = &q[end.min(q.len())..];
        } else {
            let end = s.find(',').unwrap_or(s.len());
            value = s[..end].trim().to_string();
            s = &s[end..];
        }
        s = s.trim_start().trim_start_matches(',').trim_start();
        if !key.is_empty() {
            out.insert(key, value);
        }
    }
    out
}

/// Whether `url` may be an endpoint for a sign-in: `https`, or `http` on
/// this machine.
fn check_endpoint(what: &str, url: &str) -> Result<reqwest::Url, String> {
    let u =
        reqwest::Url::parse(url).map_err(|_| format!("the sign-in server's {what} isn't a URL"))?;
    let h = u
        .host_str()
        .unwrap_or("")
        .trim_start_matches('[')
        .trim_end_matches(']');
    let loopback = h.eq_ignore_ascii_case("localhost")
        || h.parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback());
    match u.scheme() {
        "https" => Ok(u),
        "http" if loopback => Ok(u),
        _ => Err(format!(
            "the sign-in server's {what} ({}) isn't https: not signing in over it",
            origin(url)
        )),
    }
}

/// Whether `a` and `b` have the same scheme, host and port.
fn same_origin(a: &reqwest::Url, b: &reqwest::Url) -> bool {
    a.origin() == b.origin()
}

/// What discovery found.
pub struct Found {
    /// The server URL the tokens are for (the `resource` parameter).
    pub resource: String,
    /// The sign-in server's metadata.
    pub meta: Value,
    /// The scopes to ask for.
    pub scope: Option<String>,
}

/// The well-known addresses of `base`'s metadata `suffix`, path-aware
/// first (RFC 8414 / RFC 9728), then the OpenID form for an issuer with a
/// path.
fn well_known(base: &reqwest::Url, suffix: &str, openid: bool) -> Vec<String> {
    let origin = base.origin().ascii_serialization();
    let path = base.path().trim_end_matches('/');
    let mut v = Vec::new();
    if !path.is_empty() {
        v.push(format!("{origin}/.well-known/{suffix}{path}"));
    }
    v.push(format!("{origin}/.well-known/{suffix}"));
    if openid {
        if !path.is_empty() {
            v.push(format!("{origin}/.well-known/openid-configuration{path}"));
            v.push(format!("{origin}{path}/.well-known/openid-configuration"));
        }
        v.push(format!("{origin}/.well-known/openid-configuration"));
    }
    v
}

/// Finds where server `url` signs in: its protected-resource metadata
/// (from a `401`'s `WWW-Authenticate`, else the well-known addresses),
/// then its sign-in server's metadata, checked.
pub async fn discover(reach: &Reach, url: &str) -> Result<Found, String> {
    let server = reqwest::Url::parse(url).map_err(|e| format!("{url}: {e}"))?;
    // What a client says first: the server's 401 names its metadata.
    let probe = json!({"jsonrpc": "2.0", "id": 0, "method": "initialize", "params": {
        "protocolVersion": super::PROTOCOL, "capabilities": {},
        "clientInfo": {"name": "cloak-code", "version": env!("CARGO_PKG_VERSION")}}});
    let a = reach.send("POST", url, Body::Json(probe), &[]).await?;
    let params = a.challenge.as_deref().map(challenge).unwrap_or_default();
    let mut prm = None;
    let mut candidates = Vec::new();
    if let Some(m) = params.get("resource_metadata") {
        candidates.push(m.clone());
    }
    candidates.extend(well_known(&server, "oauth-protected-resource", false));
    for c in candidates {
        if let Some(v) = reach.json(&c).await? {
            prm = Some(v);
            break;
        }
    }
    let (resource, issuer, scope) = match prm {
        Some(p) => {
            let resource = p["resource"].as_str().unwrap_or(url).to_string();
            let r = reqwest::Url::parse(&resource).map_err(|_| {
                "the server's metadata names a resource that isn't a URL".to_string()
            })?;
            if !same_origin(&r, &server)
                || !server.path().starts_with(r.path().trim_end_matches('/'))
            {
                return Err(format!(
                    "the server's metadata is for another resource ({}), not {}: not signing in",
                    origin(&resource),
                    origin(url)
                ));
            }
            let issuer = p["authorization_servers"]
                .as_array()
                .and_then(|a| a.first())
                .and_then(Value::as_str)
                .ok_or("the server's metadata names no sign-in server")?
                .to_string();
            let scope = params.get("scope").cloned().or_else(|| {
                p["scopes_supported"].as_array().map(|a| {
                    a.iter()
                        .filter_map(Value::as_str)
                        .collect::<Vec<_>>()
                        .join(" ")
                })
            });
            (url.to_string(), issuer, scope.filter(|s| !s.is_empty()))
        }
        None if (200..300).contains(&a.status) => {
            return Err("it answered without asking for a sign-in: nothing to sign in to".into());
        }
        // Servers from before protected-resource metadata: the server
        // is its own sign-in server.
        None => (
            url.to_string(),
            server.origin().ascii_serialization(),
            params.get("scope").cloned(),
        ),
    };
    let iss = check_endpoint("address", &issuer)?;
    let mut meta = None;
    for c in well_known(&iss, "oauth-authorization-server", true) {
        if let Some(v) = reach.json(&c).await? {
            meta = Some(v);
            break;
        }
    }
    let meta = meta.ok_or_else(|| {
        format!(
            "the sign-in server ({}) publishes no metadata: cloak can't sign in to it",
            origin(&issuer)
        )
    })?;
    if let Some(i) = meta["issuer"].as_str()
        && i.trim_end_matches('/') != issuer.trim_end_matches('/')
    {
        return Err(format!(
            "the sign-in server's metadata says it's {} rather than {}: not signing in",
            origin(i),
            origin(&issuer)
        ));
    }
    for k in ["authorization_endpoint", "token_endpoint"] {
        let u = meta[k]
            .as_str()
            .ok_or_else(|| format!("the sign-in server's metadata has no {k}"))?;
        check_endpoint(k, u)?;
    }
    if let Some(r) = meta["registration_endpoint"].as_str() {
        check_endpoint("registration_endpoint", r)?;
    }
    let s256 = meta["code_challenge_methods_supported"]
        .as_array()
        .is_some_and(|a| a.iter().any(|m| m == "S256"));
    if !s256 {
        return Err(
            "the sign-in server doesn't say it supports PKCE (S256), which MCP requires: not \
             signing in"
                .into(),
        );
    }
    Ok(Found {
        resource,
        meta,
        scope,
    })
}

fn random_b64(n: usize) -> String {
    let bytes: Vec<u8> = (0..n).map(|_| rand::random::<u8>()).collect();
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

/// The PKCE challenge for `verifier` (S256).
///
/// ```
/// // RFC 7636's example.
/// assert_eq!(
///     cloak_code::tools::mcp::oauth::pkce_challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
///     "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
/// );
/// ```
pub fn pkce_challenge(verifier: &str) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(sha2::Sha256::digest(verifier))
}

/// A sign-in waiting for the browser.
pub struct Pending {
    /// The address to open.
    pub url: String,
    /// The sign-in server's host (shown with the address).
    pub host: String,
    /// Where the browser comes back to (`http://127.0.0.1:PORT/callback`).
    pub redirect: String,
    state: String,
    verifier: Zeroizing<String>,
    /// The client, endpoint and resource the tokens will be saved with.
    base: Saved,
    code: tokio::sync::Mutex<Option<oneshot::Receiver<Result<String, String>>>>,
    /// Requests to the listener with another state (refused).
    pub refused: Arc<AtomicUsize>,
    listener: tokio::task::JoinHandle<()>,
}

impl std::fmt::Debug for Pending {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Pending")
            .field("host", &self.host)
            .field("redirect", &self.redirect)
            .finish_non_exhaustive()
    }
}

impl Drop for Pending {
    fn drop(&mut self) {
        self.listener.abort();
    }
}

impl Pending {
    /// Waits for the browser to come back (at most `timeout`): the code.
    pub async fn wait(&self, timeout: Duration) -> Result<String, String> {
        let mut slot = self.code.lock().await;
        let Some(rx) = slot.as_mut() else {
            return Err("this sign-in is over: start again with /mcp login".into());
        };
        let r = match tokio::time::timeout(timeout, rx).await {
            Ok(Ok(r)) => r,
            Ok(Err(_)) => Err("the sign-in's listener stopped".into()),
            Err(_) => {
                return Err(format!(
                    "the browser didn't come back within {} minutes",
                    timeout.as_secs() / 60
                ));
            }
        };
        *slot = None;
        r
    }

    /// The code from the address the browser ended on (pasted), checked
    /// against this sign-in's `state`.
    pub fn pasted(&self, text: &str) -> Result<String, String> {
        let t = text.trim();
        let query = match reqwest::Url::parse(t) {
            Ok(u) => u.query().unwrap_or("").to_string(),
            Err(_) => t.split_once('?').map_or(t, |(_, q)| q).to_string(),
        };
        let r = callback(&query, &self.state);
        if r.is_err() && !query.contains("state=") {
            return Err("that isn't the address the browser ended on (it has no `state`)".into());
        }
        r.map_err(|(_, e)| e)
    }
}

/// What a redirect's query says: the code, or (whether to keep
/// listening, why not).
fn callback(query: &str, state: &str) -> Result<String, (bool, String)> {
    let u = reqwest::Url::parse(&format!("http://x/?{query}"))
        .map_err(|_| (true, "bad address".to_string()))?;
    let p: BTreeMap<String, String> = u.query_pairs().into_owned().collect();
    if p.get("state").map(String::as_str) != Some(state) {
        return Err((
            true,
            "the address's state doesn't match this sign-in: refused (start again with /mcp login)"
                .into(),
        ));
    }
    if let Some(e) = p.get("error") {
        let d = p.get("error_description").map(String::as_str).unwrap_or("");
        return Err((
            false,
            format!(
                "the sign-in server said {}{}",
                crate::tools::one_line(e, 60),
                if d.is_empty() {
                    String::new()
                } else {
                    format!(": {}", crate::tools::one_line(d, 200))
                }
            ),
        ));
    }
    p.get("code")
        .filter(|c| !c.is_empty())
        .cloned()
        .ok_or((false, "the address has no code".into()))
}

const PAGE_OK: &str = "<!doctype html><title>Signed in</title><p>Signed in. You can close this tab and go back to cloak code.</p>";
const PAGE_BAD: &str = "<!doctype html><title>Not this sign-in</title><p>This address doesn't match the sign-in cloak code is waiting for. Nothing was done.</p>";

/// Listens on `listener` for the browser: answers each request, and
/// sends the first code with the right state (or the server's error).
async fn listen(
    listener: tokio::net::TcpListener,
    state: String,
    tx: oneshot::Sender<Result<String, String>>,
    refused: Arc<AtomicUsize>,
) {
    let mut tx = Some(tx);
    while let Ok((mut s, _)) = listener.accept().await {
        let mut buf = vec![0u8; 8192];
        let mut n = 0;
        let read = tokio::time::timeout(Duration::from_secs(10), async {
            while n < buf.len() {
                match s.read(&mut buf[n..]).await {
                    Ok(0) | Err(_) => break,
                    Ok(k) => {
                        n += k;
                        if buf[..n].windows(4).any(|w| w == b"\r\n\r\n") {
                            break;
                        }
                    }
                }
            }
        })
        .await;
        if read.is_err() {
            continue;
        }
        let head = String::from_utf8_lossy(&buf[..n]).into_owned();
        let target = head.split_whitespace().nth(1).unwrap_or("");
        let (path, query) = target.split_once('?').unwrap_or((target, ""));
        let (status, page, done) = if path != "/callback" {
            ("404 Not Found", PAGE_BAD, None)
        } else {
            match callback(query, &state) {
                Ok(code) => ("200 OK", PAGE_OK, Some(Ok(code))),
                Err((true, _)) => {
                    refused.fetch_add(1, Ordering::SeqCst);
                    ("400 Bad Request", PAGE_BAD, None)
                }
                Err((false, why)) => ("400 Bad Request", PAGE_BAD, Some(Err(why))),
            }
        };
        let _ = s
            .write_all(
                format!(
                    "HTTP/1.1 {status}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n{page}",
                    page.len()
                )
                .as_bytes(),
            )
            .await;
        let _ = s.shutdown().await;
        if let Some(r) = done
            && let Some(t) = tx.take()
        {
            let _ = t.send(r);
            return;
        }
    }
}

/// Starts a sign-in to server `name` at `url`: discovery, registration
/// (or `client_id` from the settings), the listener for the browser.
pub async fn begin(reach: &Reach, url: &str) -> Result<Pending, String> {
    let found = discover(reach, url).await?;
    let meta = &found.meta;
    let auth_ep = meta["authorization_endpoint"]
        .as_str()
        .unwrap_or("")
        .to_string();
    let token_ep = meta["token_endpoint"].as_str().unwrap_or("").to_string();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|e| format!("couldn't listen for the browser on 127.0.0.1: {e}"))?;
    let port = listener.local_addr().map_err(|e| e.to_string())?.port();
    let redirect = format!("http://127.0.0.1:{port}/callback");
    let (client_id, client_secret) = match (
        &reach.server.client_id,
        meta["registration_endpoint"].as_str(),
    ) {
        (Some(id), _) => (id.clone(), None),
        (None, Some(reg)) => {
            let a = reach
                .send(
                    "POST",
                    reg,
                    Body::Json(json!({
                        "client_name": "cloak code",
                        "redirect_uris": [redirect],
                        "grant_types": ["authorization_code", "refresh_token"],
                        "response_types": ["code"],
                        "token_endpoint_auth_method": "none",
                    })),
                    &[],
                )
                .await?;
            let v: Value = serde_json::from_str(&a.body).unwrap_or_default();
            let secret = v["client_secret"].as_str().map(str::to_string);
            let hide: Vec<String> = secret.iter().cloned().collect();
            if !(200..300).contains(&a.status) {
                return Err(format!(
                    "the sign-in server refused to register cloak (HTTP {}): {}",
                    a.status,
                    crate::tools::one_line(&scrub(&a.body, &hide), 200)
                ));
            }
            let id = v["client_id"]
                .as_str()
                .filter(|s| !s.is_empty())
                .ok_or("the sign-in server's registration gave no client_id")?;
            (id.to_string(), secret)
        }
        (None, None) => {
            return Err(format!(
                "its sign-in server ({}) doesn't let apps register themselves: get a client ID \
                 from the service and set `client_id = \"...\"` under [mcp.servers.{}] in \
                 code.toml",
                origin(&auth_ep),
                reach.name
            ));
        }
    };
    let verifier = Zeroizing::new(random_b64(48));
    let state = random_b64(24);
    let mut a = check_endpoint("authorization_endpoint", &auth_ep)?;
    {
        let mut q = a.query_pairs_mut();
        q.append_pair("response_type", "code")
            .append_pair("client_id", &client_id)
            .append_pair("redirect_uri", &redirect)
            .append_pair("code_challenge", &pkce_challenge(&verifier))
            .append_pair("code_challenge_method", "S256")
            .append_pair("state", &state)
            .append_pair("resource", &found.resource);
        if let Some(s) = &found.scope {
            q.append_pair("scope", s);
        }
    }
    let host = a.host_str().unwrap_or("?").to_string();
    let (tx, rx) = oneshot::channel();
    let refused = Arc::new(AtomicUsize::new(0));
    let listener = tokio::spawn(listen(listener, state.clone(), tx, refused.clone()));
    Ok(Pending {
        url: a.to_string(),
        host,
        redirect,
        state,
        verifier,
        base: Saved {
            resource: found.resource,
            token_endpoint: token_ep,
            client_id,
            client_secret,
            scope: found.scope,
            ..Saved::default()
        },
        code: tokio::sync::Mutex::new(Some(rx)),
        refused,
        listener,
    })
}

/// Asks the token endpoint (`grant`'s fields), giving the new sign-in.
async fn token(
    reach: &Reach,
    base: &Saved,
    mut fields: Vec<(&'static str, String)>,
    mut hide: Vec<String>,
) -> Result<Saved, String> {
    fields.push(("client_id", base.client_id.clone()));
    if let Some(s) = &base.client_secret {
        fields.push(("client_secret", s.clone()));
        hide.push(s.clone());
    }
    fields.push(("resource", base.resource.clone()));
    hide.extend(
        fields
            .iter()
            .filter(|(k, _)| {
                *k != "grant_type" && *k != "resource" && *k != "client_id" && *k != "redirect_uri"
            })
            .map(|(_, v)| v.clone()),
    );
    check_endpoint("token_endpoint", &base.token_endpoint)?;
    let a = reach
        .send("POST", &base.token_endpoint, Body::Form(fields), &hide)
        .await?;
    let v: Value = serde_json::from_str(&a.body).unwrap_or_default();
    let mut hide = hide;
    for k in ["access_token", "refresh_token"] {
        if let Some(t) = v[k].as_str() {
            hide.push(t.to_string());
        }
    }
    if !(200..300).contains(&a.status) {
        let e = v["error"].as_str().unwrap_or("");
        return Err(scrub(
            &format!(
                "the sign-in server refused (HTTP {}{})",
                a.status,
                if e.is_empty() {
                    String::new()
                } else {
                    format!(": {}", crate::tools::one_line(e, 60))
                }
            ),
            &hide,
        ));
    }
    let access = v["access_token"]
        .as_str()
        .filter(|t| !t.is_empty())
        .ok_or("the sign-in server gave no access token")?;
    if let Some(t) = v["token_type"].as_str()
        && !t.eq_ignore_ascii_case("bearer")
    {
        return Err(format!(
            "the sign-in server gave a {} token, not a bearer token",
            crate::tools::one_line(t, 20)
        ));
    }
    Ok(Saved {
        access_token: access.to_string(),
        refresh_token: v["refresh_token"]
            .as_str()
            .map(str::to_string)
            .or_else(|| base.refresh_token.clone()),
        expires_at: v["expires_in"].as_u64().map(|s| now() + s),
        ..base.clone()
    })
}

/// Trades the browser's `code` for tokens.
pub async fn exchange(reach: &Reach, p: &Pending, code: &str) -> Result<Saved, String> {
    let base = Saved {
        refresh_token: None,
        ..p.base.clone()
    };
    token(
        reach,
        &base,
        vec![
            ("grant_type", "authorization_code".into()),
            ("code", code.to_string()),
            ("redirect_uri", p.redirect.clone()),
            ("code_verifier", p.verifier.to_string()),
        ],
        vec![code.to_string()],
    )
    .await
}

/// New tokens for `s`, from its refresh token.
pub async fn refresh(reach: &Reach, s: &Saved) -> Result<Saved, String> {
    let r = s
        .refresh_token
        .clone()
        .ok_or("the sign-in can't be refreshed (no refresh token): /mcp login again")?;
    let hide = s.secrets();
    token(
        reach,
        s,
        vec![("grant_type", "refresh_token".into()), ("refresh_token", r)],
        hide,
    )
    .await
}

/// A connection's sign-in: the token for each request, refreshed when
/// it's about to expire or the server says it's no good.
pub struct Auth {
    name: String,
    resource: String,
    store: Arc<Store>,
    reach: Reach,
    lock: tokio::sync::Mutex<()>,
    /// Every value seen, to keep out of errors.
    seen: Mutex<Vec<String>>,
}

impl Auth {
    /// For server `name` at `resource`.
    pub fn new(name: &str, resource: &str, store: Arc<Store>, reach: Reach) -> Arc<Auth> {
        Arc::new(Auth {
            name: name.to_string(),
            resource: resource.to_string(),
            store,
            reach,
            lock: tokio::sync::Mutex::new(()),
            seen: Mutex::default(),
        })
    }

    fn note(&self, s: &Saved) {
        let mut seen = self.seen.lock().unwrap();
        for v in s.secrets() {
            if !seen.contains(&v) {
                seen.push(v);
            }
        }
    }

    /// Values to keep out of text.
    pub fn hidden(&self) -> Vec<String> {
        self.seen.lock().unwrap().clone()
    }

    fn saved(&self) -> Option<Saved> {
        let s = self.store.load(&self.name)?;
        // Tokens for another URL (the server's address changed) are
        // never sent here.
        (s.resource == self.resource).then(|| {
            self.note(&s);
            s
        })
    }

    async fn renew(&self, s: &Saved) -> Option<Saved> {
        if self.store.would_strand(&self.name) {
            return None;
        }
        match refresh(&self.reach, s).await {
            Ok(n) => {
                self.note(&n);
                self.store.save(&self.name, &n).ok()?;
                Some(n)
            }
            Err(_) => None,
        }
    }

    /// The access token to send (refreshed first if it's about to
    /// expire), if signed in.
    pub async fn bearer(&self) -> Option<Zeroizing<String>> {
        let _g = self.lock.lock().await;
        let s = self.saved()?;
        if s.expiring()
            && s.refresh_token.is_some()
            && let Some(n) = self.renew(&s).await
        {
            return Some(Zeroizing::new(n.access_token.clone()));
        }
        Some(Zeroizing::new(s.access_token.clone()))
    }

    /// The server refused `used`: refreshes, unless that happened
    /// meanwhile. Whether there's a new token to try.
    pub async fn refused(&self, used: Option<&str>) -> bool {
        let _g = self.lock.lock().await;
        let Some(s) = self.saved() else {
            return false;
        };
        if used.is_some_and(|u| u != s.access_token) {
            return true;
        }
        s.refresh_token.is_some() && self.renew(&s).await.is_some()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn challenges_parse() {
        let c = challenge(
            r#"Bearer realm="x", error=invalid_token, resource_metadata="https://a/b?c=\"d\"""#,
        );
        assert_eq!(c["realm"], "x");
        assert_eq!(c["error"], "invalid_token");
        assert_eq!(c["resource_metadata"], "https://a/b?c=\"d\"");
        assert!(challenge("Basic realm=\"x\"").is_empty());
        assert!(challenge("").is_empty());
    }

    #[test]
    fn well_known_addresses() {
        let u = reqwest::Url::parse("https://a.example/tenant/1").unwrap();
        assert_eq!(
            well_known(&u, "oauth-authorization-server", true),
            vec![
                "https://a.example/.well-known/oauth-authorization-server/tenant/1",
                "https://a.example/.well-known/oauth-authorization-server",
                "https://a.example/.well-known/openid-configuration/tenant/1",
                "https://a.example/tenant/1/.well-known/openid-configuration",
                "https://a.example/.well-known/openid-configuration",
            ]
        );
        let u = reqwest::Url::parse("https://a.example").unwrap();
        assert_eq!(
            well_known(&u, "oauth-protected-resource", false),
            vec!["https://a.example/.well-known/oauth-protected-resource"]
        );
    }

    #[test]
    fn endpoints_are_https_or_here() {
        assert!(check_endpoint("x", "https://a.example/t").is_ok());
        assert!(check_endpoint("x", "http://127.0.0.1:9/t").is_ok());
        assert!(check_endpoint("x", "http://localhost:9/t").is_ok());
        assert!(check_endpoint("x", "http://a.example/t").is_err());
        assert!(check_endpoint("x", "javascript:alert(1)").is_err());
    }

    #[test]
    fn callbacks_need_the_state() {
        assert_eq!(callback("code=abc&state=s1", "s1"), Ok("abc".into()));
        assert!(matches!(
            callback("code=abc&state=s2", "s1"),
            Err((true, _))
        ));
        assert!(matches!(callback("code=abc", "s1"), Err((true, _))));
        let e = callback("error=access_denied&state=s1", "s1").unwrap_err();
        assert!(!e.0 && e.1.contains("access_denied"));
    }

    #[test]
    fn forms_encode() {
        assert_eq!(
            form(&[("a", "b c".into()), ("d", "&=".into())]),
            "a=b+c&d=%26%3D"
        );
    }

    #[test]
    fn saved_never_shows_its_tokens() {
        let s = Saved {
            access_token: "tok-secret-1".into(),
            refresh_token: Some("ref-secret-2".into()),
            ..Saved::default()
        };
        let d = format!("{s:?}");
        assert!(!d.contains("secret"), "{d}");
    }

    #[tokio::test]
    async fn ephemeral_sign_ins_stay_in_memory() {
        let d = tempfile::tempdir().unwrap();
        let secrets = Secrets::new(d.path());
        let s = Saved {
            resource: "https://a.example/mcp".into(),
            access_token: "tok".into(),
            ..Saved::default()
        };
        let mem = Store::new(secrets.clone(), true);
        mem.save("a", &s).unwrap();
        assert!(mem.signed_in("a", "https://a.example/mcp"));
        assert!(!mem.signed_in("a", "https://b.example/mcp"));
        assert!(!d.path().join("mcp-sign-in").exists());
        let disk = Store::new(secrets, false);
        assert!(disk.load("a").is_none());
        disk.save("a", &s).unwrap();
        assert!(d.path().join("mcp-sign-in").join("a").exists());
        assert!(disk.remove("a"));
        assert!(disk.load("a").is_none());
        // Signed out under --ephemeral: the vault's stays, unused.
        disk.save("a", &s).unwrap();
        assert!(mem.remove("a"));
        assert!(mem.load("a").is_none());
        assert!(disk.load("a").is_some());
        // A vault sign-in under --ephemeral isn't refreshed (that would
        // strand the vault's copy); one made in this session is.
        let other = Store::new(disk.secrets.clone(), true);
        assert!(other.would_strand("a"));
        other.save("a", &s).unwrap();
        assert!(!other.would_strand("a"));
        assert!(!disk.would_strand("a"));
    }
}
