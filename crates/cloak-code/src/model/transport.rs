//! Where a provider's requests go: [`HttpTransport`] over the route the
//! endpoint gets (see [`crate::net`]), or recorded bytes in tests.
//!
//! With a [`Meter`], each request first goes through cloak-agents' egress
//! policy for the agent `code` and lands in its audit log, as the tool
//! `model:PROVIDER` with the host, the bytes and the route: `local` (or
//! `lan`) for a model that doesn't leave this machine (or your network),
//! else the VPN, Tor or direct route. The provider's own API host is
//! allowed even when the profile's allow list doesn't name it.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use cloak_agents::egress::{Egress, Permit};

use super::ModelError;
use crate::net::Route;

/// One request body as it went on the wire, for `/audit sent`
/// ([`crate::sent`]).
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Post {
    /// The host it went to.
    pub host: String,
    /// The body's size in bytes.
    pub bytes: u64,
    /// The body's SHA-256, hex.
    pub sha256: String,
}

tokio::task_local! {
    static TAP: std::cell::RefCell<Vec<Post>>;
}

/// Runs `f`, and gives back with its output every body a transport
/// posted while it ran (retries each count): what a provider really sent.
pub async fn tapped<F: std::future::Future>(f: F) -> (F::Output, Vec<Post>) {
    TAP.scope(std::cell::RefCell::new(Vec::new()), async {
        let out = f.await;
        let posts = TAP.with(|t| t.borrow().clone());
        (out, posts)
    })
    .await
}

impl Post {
    /// `body`, to go to `url`.
    pub fn of(url: &str, body: &[u8]) -> Post {
        use sha2::{Digest, Sha256};
        Post {
            host: crate::net::host_port(url)
                .map(|(h, _)| h.trim_end_matches('.').to_ascii_lowercase())
                .unwrap_or_default(),
            bytes: body.len() as u64,
            sha256: cloak_reqwest::vault::hex(&Sha256::digest(body)),
        }
    }
}

/// Notes a body that went out for [`tapped`] (nothing outside it).
pub fn note_post(post: Post) {
    let _ = TAP.try_with(|t| t.borrow_mut().push(post));
}

/// A streamed response body.
#[async_trait::async_trait]
pub trait ByteStream: Send {
    /// The next chunk, `None` at the end.
    async fn next(&mut self) -> Option<Result<Bytes, ModelError>>;
}

/// Sends a request, gives back the streamed body of a successful answer
/// (errors carry the status and body).
#[async_trait::async_trait]
pub trait Transport: Send + Sync {
    /// POSTs `body` to `url`.
    async fn post(
        &self,
        url: &str,
        headers: &[(String, String)],
        body: Vec<u8>,
    ) -> Result<Box<dyn ByteStream>, ModelError>;

    /// How requests travel, for the status line ("local", "VPN", "Tor"...).
    fn route_label(&self) -> String;

    /// GETs `url`: its body, up to `limit` bytes (`None`: it failed, or
    /// this transport doesn't GET).
    async fn get(
        &self,
        _url: &str,
        _headers: &[(String, String)],
        _limit: usize,
    ) -> Option<Vec<u8>> {
        None
    }
}

/// HTTP over a [`Route`].
pub struct HttpTransport {
    route: Arc<Route>,
    meter: Option<Meter>,
}

impl HttpTransport {
    /// Requests over `route`.
    pub fn new(route: Arc<Route>) -> HttpTransport {
        HttpTransport { route, meter: None }
    }

    /// Each request through `meter`'s policy and into its log.
    pub fn metered(mut self, meter: Meter) -> HttpTransport {
        self.meter = Some(meter);
        self
    }
}

/// A provider's requests, through the egress policy and the audit log.
#[derive(Clone)]
pub struct Meter {
    egress: Egress,
    tool: String,
    host: Option<String>,
}

impl Meter {
    /// For the provider `provider`, whose API is at `base_url` (its host
    /// is allowed even if the profile's allow list doesn't name it).
    pub fn new(egress: Egress, provider: &str, base_url: &str) -> Meter {
        Meter::for_tool(egress, &format!("model:{provider}"), base_url)
    }

    /// The same for any endpoint the user set up, logged as `tool`
    /// (`mcp:NAME`).
    pub fn for_tool(egress: Egress, tool: &str, base_url: &str) -> Meter {
        Meter {
            egress,
            tool: tool.to_string(),
            host: crate::net::host_port(base_url)
                .ok()
                .map(|(h, _)| h.trim_end_matches('.').to_ascii_lowercase()),
        }
    }

    /// What its requests are logged as.
    pub fn tool(&self) -> &str {
        &self.tool
    }

    /// Notes the bytes a request sent, for the session's traffic per
    /// provider (the audit log counts both ways together).
    pub fn sent(&self, bytes: u64) {
        self.egress.session().count_sent(&self.tool, bytes);
    }

    /// Leave for a request to `url` over `route`, or why not.
    pub fn permit(&self, url: &str, route: &Route) -> Result<Permit, String> {
        self.permit_as("POST", url, route)
    }

    /// [`Meter::permit`] for another method (`GET`).
    pub fn permit_as(&self, method: &str, url: &str, route: &Route) -> Result<Permit, String> {
        // Offline mode: refused before anything is let through or logged
        // as sent.
        if let Some(why) = route.offline() {
            return Err(why);
        }
        match route {
            Route::Loopback { .. } => {
                Ok(self.egress.local_request(&self.tool, method, url, "local"))
            }
            Route::Lan { .. } => Ok(self.egress.local_request(&self.tool, method, url, "lan")),
            Route::Cloud(n) => {
                let route = crate::agents::route_of(&n.plan()?);
                self.egress
                    .host_request(&self.tool, method, url, &route, self.host.as_deref())
            }
        }
    }
}

/// A response body, counted for the audit log: finished when it ends, or
/// when it's dropped (a reader may stop at the end of the answer).
struct Body {
    response: reqwest::Response,
    permit: Option<Permit>,
    bytes: u64,
}

impl Body {
    fn done(&mut self, failed: Option<&str>) {
        if let Some(p) = self.permit.take() {
            match failed {
                None => p.finish(self.bytes),
                Some(why) => p.fail(self.bytes, why),
            }
        }
    }
}

impl Drop for Body {
    fn drop(&mut self) {
        self.done(None);
    }
}

#[async_trait::async_trait]
impl ByteStream for Body {
    async fn next(&mut self) -> Option<Result<Bytes, ModelError>> {
        match self.response.chunk().await {
            Ok(Some(b)) => {
                self.bytes += b.len() as u64;
                Some(Ok(b))
            }
            Ok(None) => {
                self.done(None);
                None
            }
            Err(e) => {
                let why = format!("the connection broke mid-answer: {}", chain(&e));
                self.done(Some(&why));
                Some(Err(ModelError::fatal(why)))
            }
        }
    }
}

/// An error with its causes, the way cloak's errors say what failed.
pub fn chain(e: &dyn std::error::Error) -> String {
    let mut out = e.to_string();
    let mut source = e.source();
    while let Some(s) = source {
        let t = s.to_string();
        if !out.contains(&t) {
            out.push_str(": ");
            out.push_str(&t);
        }
        source = s.source();
    }
    out
}

#[async_trait::async_trait]
impl Transport for HttpTransport {
    async fn get(&self, url: &str, headers: &[(String, String)], limit: usize) -> Option<Vec<u8>> {
        let permit = match &self.meter {
            Some(m) => Some(m.permit_as("GET", url, &self.route).ok()?),
            None => None,
        };
        let fail = |p: Option<Permit>, n: u64, why: &str| {
            if let Some(p) = p {
                p.fail(n, why);
            }
        };
        let client = match self.route.client().await {
            Ok(c) => c,
            Err(e) => {
                fail(permit, 0, &e);
                return None;
            }
        };
        let mut req = client.get(url);
        for (k, v) in headers {
            req = req.header(k, v);
        }
        let mut resp = match req.send().await {
            Ok(r) if r.status().is_success() => r,
            Ok(r) => {
                fail(permit, 0, &format!("HTTP {}", r.status().as_u16()));
                return None;
            }
            Err(e) => {
                fail(permit, 0, &chain(&e));
                return None;
            }
        };
        let mut body = Vec::new();
        loop {
            match resp.chunk().await {
                Ok(Some(b)) if body.len() + b.len() <= limit => body.extend_from_slice(&b),
                Ok(Some(_)) => {
                    fail(permit, body.len() as u64, "too big");
                    return None;
                }
                Ok(None) => break,
                Err(e) => {
                    fail(permit, body.len() as u64, &chain(&e));
                    return None;
                }
            }
        }
        if let Some(p) = permit {
            p.finish(body.len() as u64);
        }
        Some(body)
    }

    async fn post(
        &self,
        url: &str,
        headers: &[(String, String)],
        body: Vec<u8>,
    ) -> Result<Box<dyn ByteStream>, ModelError> {
        let permit = match &self.meter {
            Some(m) => Some(m.permit(url, &self.route).map_err(ModelError::fatal)?),
            None => None,
        };
        let sent = body.len() as u64;
        let post = Post::of(url, &body);
        let client = match self.route.client().await {
            Ok(c) => c,
            Err(e) => {
                if let Some(p) = permit {
                    p.fail(0, &e);
                }
                return Err(ModelError::fatal(e));
            }
        };
        let mut req = client.post(url).body(body);
        for (k, v) in headers {
            req = req.header(k, v);
        }
        let resp = match req.send().await {
            Ok(r) => {
                if let Some(m) = &self.meter {
                    m.sent(sent);
                }
                note_post(post);
                r
            }
            Err(e) => {
                // Connecting failed: the VPN, Tor or the server may be back
                // in a moment.
                let why = format!("couldn't reach {url}: {}", chain(&e));
                if let Some(p) = permit {
                    p.fail(0, &why);
                }
                return Err(ModelError::retryable(why));
            }
        };
        let status = resp.status().as_u16();
        if !(200..300).contains(&status) {
            let retry_after = resp
                .headers()
                .get("retry-after")
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.trim().parse::<f64>().ok())
                .map(Duration::from_secs_f64);
            let text = resp.text().await.unwrap_or_default();
            if let Some(p) = permit {
                p.fail(sent + text.len() as u64, &format!("HTTP {status}"));
            }
            return Err(ModelError::http(status, &text, retry_after));
        }
        Ok(Box::new(Body {
            response: resp,
            permit,
            bytes: sent,
        }))
    }

    fn route_label(&self) -> String {
        self.route.label()
    }
}

/// A recorded request, as [`Recorded`] saw it.
#[derive(Clone, Debug)]
pub struct Sent {
    /// The URL.
    pub url: String,
    /// The headers.
    pub headers: Vec<(String, String)>,
    /// The body.
    pub body: Vec<u8>,
}

impl Sent {
    /// The body as JSON.
    pub fn json(&self) -> serde_json::Value {
        serde_json::from_slice(&self.body).unwrap_or_default()
    }
}

/// A transport that answers each request with the next recorded body (in
/// small chunks, to exercise the parsers), and keeps what was sent: for
/// tests.
#[derive(Default)]
pub struct Recorded {
    answers: Mutex<Vec<Result<Vec<u8>, ModelError>>>,
    /// The requests sent so far.
    pub sent: Mutex<Vec<Sent>>,
    chunk: usize,
}

impl Recorded {
    /// Answers in this order.
    pub fn new(answers: Vec<Result<Vec<u8>, ModelError>>) -> Recorded {
        Recorded {
            answers: Mutex::new(answers.into_iter().rev().collect()),
            sent: Mutex::new(Vec::new()),
            chunk: 7,
        }
    }
}

struct Chunks(Vec<Bytes>);

#[async_trait::async_trait]
impl ByteStream for Chunks {
    async fn next(&mut self) -> Option<Result<Bytes, ModelError>> {
        if self.0.is_empty() {
            None
        } else {
            Some(Ok(self.0.remove(0)))
        }
    }
}

#[async_trait::async_trait]
impl Transport for Recorded {
    async fn post(
        &self,
        url: &str,
        headers: &[(String, String)],
        body: Vec<u8>,
    ) -> Result<Box<dyn ByteStream>, ModelError> {
        note_post(Post::of(url, &body));
        self.sent.lock().unwrap().push(Sent {
            url: url.to_string(),
            headers: headers.to_vec(),
            body,
        });
        let next = self
            .answers
            .lock()
            .unwrap()
            .pop()
            .unwrap_or_else(|| Err(ModelError::fatal("no more recorded answers")))?;
        let chunks = next
            .chunks(self.chunk.max(1))
            .map(Bytes::copy_from_slice)
            .collect();
        Ok(Box::new(Chunks(chunks)))
    }

    fn route_label(&self) -> String {
        "test".into()
    }
}

#[cfg(test)]
mod tests {
    use cloak_agents::audit::{AuditLog, Decision, Entry, Filter};
    use cloak_agents::egress::Profile;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;
    use crate::net::Network;

    /// A server on 127.0.0.1 that answers every request with `body`.
    async fn server(body: &'static str) -> u16 {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut chunk = [0u8; 4096];
                    loop {
                        let Ok(n) = s.read(&mut chunk).await else {
                            return;
                        };
                        if n == 0 {
                            return;
                        }
                        buf.extend_from_slice(&chunk[..n]);
                        let text = String::from_utf8_lossy(&buf).to_string();
                        if let Some(end) = text.find("\r\n\r\n") {
                            let len = text
                                .lines()
                                .find_map(|l| {
                                    let (k, v) = l.split_once(':')?;
                                    k.eq_ignore_ascii_case("content-length")
                                        .then(|| v.trim().parse::<usize>().ok())?
                                })
                                .unwrap_or(0);
                            if buf.len() >= end + 4 + len {
                                break;
                            }
                        }
                    }
                    let reply = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = s.write_all(reply.as_bytes()).await;
                });
            }
        });
        port
    }

    fn network(direct: bool) -> Arc<Network> {
        use clap::Parser;
        #[derive(Parser)]
        struct A {
            #[command(flatten)]
            vpn: cloak_reqwest::cli::VpnArgs,
            #[command(flatten)]
            tor: cloak_reqwest::cli::TorArgs,
        }
        let a = A::try_parse_from(["x"]).unwrap();
        Network::new(direct, a.vpn, a.tor)
    }

    fn log(dir: &std::path::Path) -> Vec<Entry> {
        AuditLog::new(dir).read(&Filter::default()).unwrap().entries
    }

    #[tokio::test]
    async fn local_models_are_logged_as_local() {
        let dir = tempfile::tempdir().unwrap();
        let port = server("hello").await;
        let base = format!("http://127.0.0.1:{port}/v1");
        let route = Arc::new(
            Route::for_url(&base, false, "ollama", &network(false))
                .await
                .unwrap(),
        );
        let egress = crate::agents::test_egress(dir.path());
        let t = HttpTransport::new(route).metered(Meter::new(egress.clone(), "ollama", &base));
        let mut body = t
            .post(&format!("{base}/chat/completions"), &[], b"{}".to_vec())
            .await
            .unwrap();
        let mut got = Vec::new();
        while let Some(b) = body.next().await {
            got.extend_from_slice(&b.unwrap());
        }
        assert_eq!(got, b"hello");
        drop(body);
        let entries = log(dir.path());
        assert_eq!(entries.len(), 1, "{entries:?}");
        let e = &entries[0];
        assert_eq!(e.tool, "model:ollama");
        assert_eq!(e.route.as_deref(), Some("local"));
        assert_eq!(e.host.as_deref(), Some("127.0.0.1"));
        assert_eq!(e.path.as_deref(), Some("/v1/chat/completions"));
        assert_eq!(e.bytes, 2 + 5);
        assert_eq!(e.decision, Decision::Allow);
        assert!(e.reason.is_none(), "{e:?}");
        // The model's traffic isn't charged to the tools' budgets.
        assert_eq!(egress.session().usage().requests, 0);
        // But it's counted per provider, for the turn summary and /cost.
        let t = egress.session().traffic()["model:ollama"];
        assert_eq!((t.requests, t.bytes, t.sent), (1, 7, 2));
    }

    #[tokio::test]
    async fn cloud_models_go_through_the_policy() {
        let dir = tempfile::tempdir().unwrap();
        let base = "https://api.anthropic.com";
        let url = "https://api.anthropic.com/v1/messages";
        let only_docs = Profile {
            allow: vec!["docs.rs".into()],
            ..crate::agents::default_profile()
        };
        let egress = |profile: Profile| {
            Egress::with_profile(
                dir.path(),
                Arc::new(cloak_agents::Session::new("code")),
                profile,
                Default::default(),
            )
        };
        let direct = Route::for_url(base, false, "anthropic", &network(true))
            .await
            .unwrap();
        // Direct only when asked for: the plan's route goes into the
        // profile (`--direct`), as the session does it.
        let plan = crate::net::CloudPlan::Direct;
        let asked = crate::agents::with_plan(only_docs.clone(), Some(&plan), true);
        let m = Meter::new(egress(asked), "anthropic", base);
        // The provider's host, though the allow list doesn't name it.
        m.permit(url, &direct).unwrap().finish(10);
        // Another host isn't.
        let e = m
            .permit("https://evil.example/v1/messages", &direct)
            .err()
            .unwrap();
        assert!(e.contains("allow list"), "{e}");
        // A profile without the route refuses, and says how to allow it.
        let m = Meter::new(egress(only_docs), "anthropic", base);
        let e = m.permit(url, &direct).err().unwrap();
        assert!(e.contains("--route"), "{e}");
        let entries = log(dir.path());
        assert_eq!(entries.len(), 3, "{entries:?}");
        assert_eq!(entries[0].tool, "model:anthropic");
        assert_eq!(entries[0].route.as_deref(), Some("direct"));
        assert_eq!(entries[0].host.as_deref(), Some("api.anthropic.com"));
        assert_eq!(entries[0].bytes, 10);
        assert_eq!(entries[1].decision, Decision::Deny);
        assert_eq!(entries[2].decision, Decision::Deny);
    }
}
