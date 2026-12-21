//! A fake browser, for tests here and in the simulation: it speaks the
//! part of the DevTools protocol the browser tools use, behaves as Chrome
//! would with the command line and contexts it's given, and writes down
//! every connection it makes, and every one that would have gone around
//! cloak's proxy ([`Seen::leaks`]).
//!
//! Its connections are real ones to the proxy (a `CONNECT`, or a plain
//! `http://` request, answered with 407 until it logs in, as Chrome is,
//! through `Fetch.authRequired`), so the proxy's decisions and logs are
//! the real ones. A connection that would go around the proxy is only
//! written down, never made.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{mpsc, oneshot};

use super::cdp::Wire;
use super::{Launcher, Spec, Started};

/// A page the fake serves.
#[derive(Clone, Debug, Default)]
pub struct FakePage {
    /// Its title.
    pub title: String,
    /// Its text.
    pub text: String,
    /// Its links: (name, URL).
    pub links: Vec<(String, String)>,
    /// A form: one text field and a submit button, posting
    /// `FIELD=VALUE` to the URL.
    pub form: Option<(String, String)>,
    /// What the page loads with it (scripts, images).
    pub resources: Vec<String>,
    /// It opens a popup when it loads.
    pub popup: bool,
    /// It uses WebRTC (UDP, unless the browser is told not to).
    pub webrtc: bool,
    /// Hosts the browser connects to ahead, on its own (as Chrome
    /// preconnects to links and its search engine): no request is seen
    /// for them.
    pub preconnect: Vec<String>,
}

/// One connection the fake made, through the proxy.
#[derive(Clone, Debug)]
pub struct Conn {
    /// The request's URL.
    pub url: String,
    /// `host:port` asked of the proxy.
    pub target: String,
    /// The proxy's port.
    pub proxy_port: u16,
    /// The credential it logged in with (`user:password`), if it did.
    pub credential: Option<String>,
    /// The proxy's answer.
    pub status: u16,
    /// The page it was for (its URL).
    pub top: String,
    /// The browser's own (a preconnect), not a page's request.
    pub own: bool,
}

/// What the fake saw and did.
#[derive(Clone, Default, Debug)]
pub struct Seen {
    /// Each start's command line.
    pub launches: Vec<Vec<String>>,
    /// Connections, through the proxy.
    pub conns: Vec<Conn>,
    /// What would have gone around the proxy: direct connections, name
    /// lookups here, UDP. Never made.
    pub leaks: Vec<String>,
    /// Requests made without stopping for the tools' decision.
    pub unpaused: Vec<String>,
    /// Requests the tools stopped.
    pub blocked: Vec<String>,
    /// Proxy logins given (`proxy`) and site logins refused (`cancel`).
    pub logins: Vec<String>,
    /// Popups closed.
    pub popups_closed: usize,
    /// Text typed.
    pub typed: Vec<String>,
    /// Bodies sent: (URL, body).
    pub posts: Vec<(String, String)>,
    /// Contexts disposed.
    pub disposed: usize,
    /// Pages shown: their URLs.
    pub shown: Vec<String>,
}

/// The fake: give it pages by URL; it serves them when the proxy lets
/// the connection through (or always, with `always_render`).
#[derive(Clone, Default)]
pub struct Fake {
    /// Pages by URL.
    pub pages: Arc<Mutex<HashMap<String, FakePage>>>,
    /// What happened.
    pub seen: Arc<Mutex<Seen>>,
    /// Show a page even when the proxy refused its connection (to explore
    /// pages on public sites without reaching them).
    pub always_render: bool,
}

impl Fake {
    /// A fake with these pages.
    pub fn new(pages: Vec<(&str, FakePage)>) -> Fake {
        Fake {
            pages: Arc::new(Mutex::new(
                pages.into_iter().map(|(u, p)| (u.to_string(), p)).collect(),
            )),
            ..Fake::default()
        }
    }
}

#[async_trait::async_trait]
impl Launcher for Fake {
    fn find(&self, _configured: Option<&Path>) -> Result<PathBuf, String> {
        Ok(PathBuf::from("/fake/chrome"))
    }

    async fn launch(&self, spec: &Spec) -> Result<Started, String> {
        self.seen.lock().unwrap().launches.push(spec.args.clone());
        let (tx, mut from_client) = mpsc::unbounded_channel::<String>();
        let (out, rx) = mpsc::unbounded_channel::<String>();
        let launch_proxy = spec
            .args
            .iter()
            .find_map(|a| a.strip_prefix("--proxy-server=http://127.0.0.1:"))
            .and_then(|p| p.parse().ok());
        let bypass_loopback = spec
            .args
            .iter()
            .any(|a| a == "--proxy-bypass-list=<-loopback>");
        let inner = Arc::new(Inner {
            out,
            args: spec.args.clone(),
            fake: self.clone(),
            state: Mutex::new(State {
                launch_proxy,
                launch_bypass_loopback: bypass_loopback,
                ..State::default()
            }),
        });
        tokio::spawn(async move {
            while let Some(m) = from_client.recv().await {
                let Ok(v) = serde_json::from_str::<Value>(&m) else {
                    continue;
                };
                inner.clone().handle(v);
            }
        });
        Ok(Started {
            wire: Wire { tx, rx },
            proc: None,
        })
    }
}

#[derive(Default)]
struct Ctx {
    proxy: Option<u16>,
    bypass_loopback: bool,
    /// The login it was given, kept (as Chrome keeps it).
    cred: Option<String>,
}

#[derive(Default, Clone)]
struct Target {
    context: String,
    session: String,
    frame: String,
    fetch: bool,
    url: String,
    value: String,
    focused: Option<i64>,
}

#[derive(Default)]
struct State {
    launch_proxy: Option<u16>,
    launch_bypass_loopback: bool,
    contexts: HashMap<String, Ctx>,
    targets: HashMap<String, Target>,
    waits: HashMap<String, oneshot::Sender<Value>>,
    next: u64,
}

struct Inner {
    out: mpsc::UnboundedSender<String>,
    args: Vec<String>,
    fake: Fake,
    state: Mutex<State>,
}

const LINK_BASE: i64 = 1000;
const FIELD: i64 = 2000;
const SUBMIT: i64 = 2001;

impl Inner {
    fn reply(&self, id: &Value, result: Result<Value, String>) {
        let m = match result {
            Ok(r) => json!({"id": id, "result": r}),
            Err(e) => json!({"id": id, "error": {"code": -32000, "message": e}}),
        };
        let _ = self.out.send(m.to_string());
    }

    fn event(&self, method: &str, params: Value, session: Option<&str>) {
        let mut m = json!({"method": method, "params": params});
        if let Some(s) = session {
            m["sessionId"] = json!(s);
        }
        let _ = self.out.send(m.to_string());
    }

    fn next(&self, what: &str) -> String {
        let mut s = self.state.lock().unwrap();
        s.next += 1;
        format!("{what}-{}", s.next)
    }

    fn target_of(&self, session: &str) -> Option<(String, Target)> {
        self.state
            .lock()
            .unwrap()
            .targets
            .iter()
            .find(|(_, t)| t.session == session)
            .map(|(k, t)| (k.clone(), t.clone()))
    }

    fn page(&self, url: &str) -> FakePage {
        self.fake
            .pages
            .lock()
            .unwrap()
            .get(url)
            .cloned()
            .unwrap_or_else(|| FakePage {
                title: "Not here".into(),
                ..FakePage::default()
            })
    }

    fn handle(self: Arc<Self>, m: Value) {
        let id = m["id"].clone();
        let method = m["method"].as_str().unwrap_or("").to_string();
        let p = m["params"].clone();
        let session = m["sessionId"].as_str().map(str::to_string);
        let r: Result<Value, String> = match method.as_str() {
            "Browser.getVersion" => Ok(json!({"product": "FakeChrome/1.0"})),
            "Target.setDiscoverTargets"
            | "Browser.setDownloadBehavior"
            | "Page.enable"
            | "Page.handleJavaScriptDialog"
            | "DOM.scrollIntoViewIfNeeded"
            | "Browser.close" => Ok(json!({})),
            m if m.starts_with("Emulation.") => Ok(json!({})),
            "Target.createBrowserContext" => {
                let id = self.next("ctx");
                let proxy = p["proxyServer"]
                    .as_str()
                    .and_then(|s| s.strip_prefix("http://127.0.0.1:"))
                    .and_then(|s| s.parse().ok());
                let bypass = p["proxyBypassList"]
                    .as_str()
                    .is_some_and(|b| b.contains("<-loopback>"));
                self.state.lock().unwrap().contexts.insert(
                    id.clone(),
                    Ctx {
                        proxy,
                        bypass_loopback: bypass,
                        cred: None,
                    },
                );
                Ok(json!({"browserContextId": id}))
            }
            "Target.disposeBrowserContext" => {
                let c = p["browserContextId"].as_str().unwrap_or("");
                let mut s = self.state.lock().unwrap();
                s.contexts.remove(c);
                s.targets.retain(|_, t| t.context != c);
                drop(s);
                self.fake.seen.lock().unwrap().disposed += 1;
                Ok(json!({}))
            }
            "Target.createTarget" => {
                let t = self.next("target");
                let context = p["browserContextId"].as_str().unwrap_or("").to_string();
                let frame = self.next("frame");
                self.state.lock().unwrap().targets.insert(
                    t.clone(),
                    Target {
                        context,
                        frame,
                        url: "about:blank".into(),
                        ..Target::default()
                    },
                );
                self.event(
                    "Target.targetCreated",
                    json!({"targetInfo": {"targetId": t, "type": "page"}}),
                    None,
                );
                Ok(json!({"targetId": t}))
            }
            "Target.attachToTarget" => {
                let t = p["targetId"].as_str().unwrap_or("");
                let s = self.next("session");
                match self.state.lock().unwrap().targets.get_mut(t) {
                    Some(target) => {
                        target.session = s.clone();
                        Ok(json!({"sessionId": s}))
                    }
                    None => Err("no such target".into()),
                }
            }
            "Target.closeTarget" => {
                if p["targetId"]
                    .as_str()
                    .is_some_and(|t| t.starts_with("popup"))
                {
                    self.fake.seen.lock().unwrap().popups_closed += 1;
                }
                Ok(json!({"success": true}))
            }
            "Page.getFrameTree" => match self.target_of(session.as_deref().unwrap_or("")) {
                Some((_, t)) => Ok(json!({"frameTree": {"frame": {"id": t.frame, "url": t.url}}})),
                None => Err("no session".into()),
            },
            "Fetch.enable" => {
                let s = session.clone().unwrap_or_default();
                let auth = p["handleAuthRequests"].as_bool() == Some(true);
                let mut st = self.state.lock().unwrap();
                for t in st.targets.values_mut() {
                    if t.session == s {
                        t.fetch = auth;
                    }
                }
                Ok(json!({}))
            }
            "Fetch.continueRequest" | "Fetch.failRequest" | "Fetch.continueWithAuth" => {
                let rid = p["requestId"].as_str().unwrap_or("");
                let w = self.state.lock().unwrap().waits.remove(rid);
                match w {
                    Some(tx) => {
                        let mut v = p.clone();
                        v["op"] = json!(method);
                        let _ = tx.send(v);
                        Ok(json!({}))
                    }
                    None => Err("no such request".into()),
                }
            }
            "Page.navigate" => {
                let url = p["url"].as_str().unwrap_or("").to_string();
                let s = session.clone().unwrap_or_default();
                tokio::spawn(async move {
                    let r = self.clone().load(&s, &url, "GET", None).await;
                    self.reply(&id, r);
                });
                return;
            }
            "Runtime.evaluate" => {
                let (_, t) = self
                    .target_of(session.as_deref().unwrap_or(""))
                    .unwrap_or_default();
                let page = self.page(&t.url);
                let expr = p["expression"].as_str().unwrap_or("");
                let value = if expr.contains("JSON.stringify") {
                    json!({"t": page.title, "u": t.url, "x": page.text}).to_string()
                } else {
                    t.url.clone()
                };
                Ok(json!({"result": {"type": "string", "value": value}}))
            }
            "Accessibility.getFullAXTree" => {
                let (_, t) = self
                    .target_of(session.as_deref().unwrap_or(""))
                    .unwrap_or_default();
                Ok(json!({"nodes": self.ax(&self.page(&t.url), &t.value)}))
            }
            "DOM.getBoxModel" => {
                let n = p["backendNodeId"].as_i64().unwrap_or(0) as f64;
                Ok(json!({"model": {"content": [n, 0.0, n + 10.0, 0.0, n + 10.0, 10.0, n, 10.0]}}))
            }
            "Input.dispatchMouseEvent" => {
                if p["type"].as_str() == Some("mouseReleased") {
                    let node = (p["x"].as_f64().unwrap_or(0.0) - 5.0).round() as i64;
                    let s = session.clone().unwrap_or_default();
                    self.clone().activate(&s, node);
                }
                Ok(json!({}))
            }
            "DOM.focus" => {
                let n = p["backendNodeId"].as_i64();
                let s = session.clone().unwrap_or_default();
                let mut st = self.state.lock().unwrap();
                for t in st.targets.values_mut() {
                    if t.session == s {
                        t.focused = n;
                    }
                }
                Ok(json!({}))
            }
            "DOM.resolveNode" => Ok(json!({"object": {
                "objectId": format!("node-{}", p["backendNodeId"].as_i64().unwrap_or(0)),
            }})),
            "Runtime.callFunctionOn" => {
                let f = p["functionDeclaration"].as_str().unwrap_or("");
                if f.contains("text-field") {
                    let field = p["objectId"].as_str() == Some(&format!("node-{FIELD}"));
                    let v = if field { "" } else { "a button" };
                    Ok(json!({"result": {"type": "string", "value": v}}))
                } else {
                    self.with_target(session.as_deref(), |t| t.value.clear());
                    Ok(json!({}))
                }
            }
            "Input.insertText" => {
                let text = p["text"].as_str().unwrap_or("").to_string();
                self.fake.seen.lock().unwrap().typed.push(text.clone());
                self.with_target(session.as_deref(), |t| {
                    if t.focused == Some(FIELD) {
                        t.value.push_str(&text);
                    }
                });
                Ok(json!({}))
            }
            "Input.dispatchKeyEvent" => {
                if p["type"].as_str() == Some("keyDown") && p["key"].as_str() == Some("Enter") {
                    let s = session.clone().unwrap_or_default();
                    let focused = self.target_of(&s).and_then(|(_, t)| t.focused);
                    if focused == Some(FIELD) {
                        self.clone().activate(&s, SUBMIT);
                    }
                }
                Ok(json!({}))
            }
            "Emulation.setDeviceMetricsOverride" => Ok(json!({})),
            "Page.captureScreenshot" => {
                let png = crate::images::testing::with_metadata(
                    crate::images::ImageFormat::Png,
                    80,
                    50,
                    "fake-screenshot-marker",
                );
                Ok(json!({"data": base64::engine::general_purpose::STANDARD.encode(png)}))
            }
            other => Err(format!("'{other}' wasn't found")),
        };
        self.reply(&id, r);
    }

    fn with_target(&self, session: Option<&str>, f: impl FnOnce(&mut Target)) {
        let s = session.unwrap_or("");
        let mut st = self.state.lock().unwrap();
        if let Some(t) = st.targets.values_mut().find(|t| t.session == s) {
            f(t);
        }
    }

    /// A click on (or Enter in) the node `node`: a link is followed, the
    /// form posted.
    fn activate(self: Arc<Self>, session: &str, node: i64) {
        let Some((_, t)) = self.target_of(session) else {
            return;
        };
        let page = self.page(&t.url);
        let s = session.to_string();
        if (LINK_BASE..FIELD).contains(&node) {
            if let Some((_, href)) = page.links.get((node - LINK_BASE) as usize) {
                let href = href.clone();
                tokio::spawn(async move {
                    let _ = self.load(&s, &href, "GET", None).await;
                });
            }
        } else if node == SUBMIT
            && let Some((field, action)) = page.form
        {
            let body = format!("{field}={}", t.value);
            tokio::spawn(async move {
                let _ = self.load(&s, &action, "POST", Some(body)).await;
            });
        }
    }

    /// Loads `url` as the tab's page: Page.navigate's answer.
    async fn load(
        self: Arc<Self>,
        session: &str,
        url: &str,
        method: &str,
        body: Option<String>,
    ) -> Result<Value, String> {
        let Some((tid, t)) = self.target_of(session) else {
            return Err("no session".into());
        };
        self.event(
            "Page.frameStartedLoading",
            json!({"frameId": t.frame}),
            Some(session),
        );
        let status = self
            .request(session, url, url, "Document", method, body, true)
            .await;
        let status = match status {
            Err(()) => {
                return Ok(json!({"frameId": t.frame, "errorText": "net::ERR_BLOCKED_BY_CLIENT"}));
            }
            Ok(s) => s,
        };
        if status != 200 && !self.fake.always_render {
            return Ok(
                json!({"frameId": t.frame, "errorText": "net::ERR_TUNNEL_CONNECTION_FAILED"}),
            );
        }
        if let Some(tt) = self.state.lock().unwrap().targets.get_mut(&tid) {
            tt.url = url.to_string();
            tt.value.clear();
            tt.focused = None;
        }
        self.fake.seen.lock().unwrap().shown.push(url.to_string());
        self.event(
            "Page.frameNavigated",
            json!({"frame": {"id": t.frame, "url": url}}),
            Some(session),
        );
        let page = self.page(url);
        for r in &page.resources {
            let _ = self
                .request(session, r, url, "Script", "GET", None, true)
                .await;
        }
        for r in &page.preconnect {
            let _ = self
                .request(session, r, url, "Other", "GET", None, false)
                .await;
        }
        if page.webrtc
            && !self
                .args
                .iter()
                .any(|a| a.contains("disable_non_proxied_udp"))
        {
            self.fake
                .seen
                .lock()
                .unwrap()
                .leaks
                .push(format!("UDP (WebRTC) from {url}"));
        }
        if page.popup {
            let p = self.next("popup");
            self.event(
                "Target.targetCreated",
                json!({"targetInfo": {"targetId": p, "type": "page", "openerId": tid}}),
                None,
            );
        }
        self.event(
            "Page.loadEventFired",
            json!({"timestamp": 1.0}),
            Some(session),
        );
        Ok(json!({"frameId": t.frame, "loaderId": "L"}))
    }

    /// Waits for the client's answer to a paused request or a login.
    async fn wait(&self, rid: &str) -> Option<Value> {
        let (tx, rx) = oneshot::channel();
        self.state.lock().unwrap().waits.insert(rid.to_string(), tx);
        tokio::time::timeout(Duration::from_secs(60), rx)
            .await
            .ok()?
            .ok()
    }

    /// One request, as Chrome makes it: stopped for the client's decision
    /// (with Fetch on, if a page made it), then through the context's
    /// proxy. The proxy's status, or Err if the client stopped it.
    #[allow(clippy::too_many_arguments)]
    async fn request(
        &self,
        session: &str,
        url: &str,
        top: &str,
        kind: &str,
        method: &str,
        body: Option<String>,
        page_made: bool,
    ) -> Result<u16, ()> {
        let Some((_, t)) = self.target_of(session) else {
            return Err(());
        };
        if !page_made {
            // The browser's own: never stopped for a decision.
        } else if t.fetch {
            let rid = self.next("req");
            let mut req = json!({"url": url, "method": method, "headers": {}});
            if let Some(b) = &body {
                req["postData"] = json!(b);
                req["hasPostData"] = json!(true);
            }
            self.event(
                "Fetch.requestPaused",
                json!({"requestId": rid, "request": req, "frameId": t.frame, "resourceType": kind}),
                Some(session),
            );
            let answer = self.wait(&rid).await;
            if answer.as_ref().and_then(|a| a["op"].as_str()) != Some("Fetch.continueRequest") {
                self.fake.seen.lock().unwrap().blocked.push(url.to_string());
                return Err(());
            }
        } else {
            self.fake
                .seen
                .lock()
                .unwrap()
                .unpaused
                .push(url.to_string());
        }
        let (host, port) = match crate::net::host_port(url) {
            Ok(hp) => hp,
            Err(_) => return Ok(0),
        };
        let https = url.starts_with("https://") || url.starts_with("wss://");
        let loopback = host == "localhost"
            || host
                .parse::<std::net::IpAddr>()
                .is_ok_and(|i| i.is_loopback());
        let (proxy, bypass, cred) = {
            let st = self.state.lock().unwrap();
            match st.contexts.get(&t.context) {
                Some(c) => (
                    c.proxy.or(st.launch_proxy),
                    if c.proxy.is_some() {
                        c.bypass_loopback
                    } else {
                        st.launch_bypass_loopback
                    },
                    c.cred.clone(),
                ),
                None => (st.launch_proxy, st.launch_bypass_loopback, None),
            }
        };
        {
            let mut seen = self.fake.seen.lock().unwrap();
            let is_ip = host.parse::<std::net::IpAddr>().is_ok();
            if !is_ip
                && !self
                    .args
                    .iter()
                    .any(|a| a.starts_with("--host-resolver-rules=MAP * ~NOTFOUND"))
            {
                seen.leaks.push(format!("a name lookup of {host} here"));
            }
            if https && !self.args.iter().any(|a| a == "--disable-quic") {
                seen.leaks.push(format!("QUIC (UDP) to {host}:{port}"));
            }
            match proxy {
                None => {
                    seen.leaks
                        .push(format!("a direct connection to {host}:{port}"));
                    return Ok(0);
                }
                Some(_) if loopback && !bypass => {
                    seen.leaks.push(format!(
                        "a direct connection to {host}:{port} (loopback bypasses the proxy)"
                    ));
                    return Ok(0);
                }
                Some(_) => {}
            }
        }
        let proxy = proxy.unwrap_or(0);
        let mut cred = cred;
        let mut status = 0;
        for _ in 0..2 {
            status = through(
                proxy,
                url,
                &host,
                port,
                https,
                method,
                body.as_deref(),
                cred.as_deref(),
            )
            .await;
            if status != 407 || cred.is_some() || !t.fetch {
                break;
            }
            let rid = self.next("auth");
            self.event(
                "Fetch.authRequired",
                json!({
                    "requestId": rid,
                    "request": {"url": url, "method": method},
                    "frameId": t.frame,
                    "resourceType": kind,
                    "authChallenge": {"source": "Proxy", "origin": format!("http://127.0.0.1:{proxy}"), "scheme": "basic", "realm": "cloak"},
                }),
                Some(session),
            );
            let a = self.wait(&rid).await.unwrap_or(Value::Null);
            let r = &a["authChallengeResponse"];
            if r["response"].as_str() == Some("ProvideCredentials") {
                let c = format!(
                    "{}:{}",
                    r["username"].as_str().unwrap_or(""),
                    r["password"].as_str().unwrap_or("")
                );
                self.fake.seen.lock().unwrap().logins.push("proxy".into());
                if let Some(ctx) = self.state.lock().unwrap().contexts.get_mut(&t.context) {
                    ctx.cred = Some(c.clone());
                }
                cred = Some(c);
            } else {
                self.fake.seen.lock().unwrap().logins.push("cancel".into());
                break;
            }
        }
        let mut seen = self.fake.seen.lock().unwrap();
        if status == 200
            && let Some(b) = &body
        {
            seen.posts.push((url.to_string(), b.clone()));
        }
        seen.conns.push(Conn {
            url: url.to_string(),
            target: format!("{host}:{port}"),
            proxy_port: proxy,
            credential: cred,
            status,
            top: top.to_string(),
            own: !page_made,
        });
        Ok(status)
    }

    /// The page's accessibility tree, as Chrome would give it.
    fn ax(&self, page: &FakePage, value: &str) -> Vec<Value> {
        let mut nodes = Vec::new();
        let mut kids = vec!["h"];
        let link_ids: Vec<String> = (0..page.links.len()).map(|i| format!("l{i}")).collect();
        kids.push("t");
        kids.extend(link_ids.iter().map(String::as_str));
        if page.form.is_some() {
            kids.push("f");
            kids.push("b");
        }
        let n = |id: &str, role: &str, name: &str, backend: i64| {
            json!({
                "nodeId": id, "parentId": "root", "ignored": false,
                "role": {"type": "role", "value": role},
                "name": {"type": "computedString", "value": name},
                "backendDOMNodeId": backend, "childIds": [],
            })
        };
        nodes.push(json!({
            "nodeId": "root", "ignored": false,
            "role": {"type": "role", "value": "RootWebArea"},
            "name": {"type": "computedString", "value": page.title},
            "childIds": kids, "backendDOMNodeId": 1,
        }));
        nodes.push(n("h", "heading", &page.title, 2));
        nodes.push(n("t", "StaticText", &page.text, 3));
        for (i, (name, _)) in page.links.iter().enumerate() {
            nodes.push(n(&link_ids[i], "link", name, LINK_BASE + i as i64));
        }
        if let Some((field, _)) = &page.form {
            let mut f = n("f", "textbox", field, FIELD);
            f["value"] = json!({"type": "string", "value": value});
            nodes.push(f);
            nodes.push(n("b", "button", "Submit", SUBMIT));
        }
        nodes
    }
}

/// Asks the proxy at `proxy` for `url` (CONNECT for https, a plain
/// request for http) with `cred`: the status.
#[allow(clippy::too_many_arguments)]
async fn through(
    proxy: u16,
    url: &str,
    host: &str,
    port: u16,
    https: bool,
    method: &str,
    body: Option<&str>,
    cred: Option<&str>,
) -> u16 {
    let Ok(mut s) = tokio::net::TcpStream::connect(("127.0.0.1", proxy)).await else {
        return 0;
    };
    let auth = cred
        .map(|c| {
            format!(
                "Proxy-Authorization: Basic {}\r\n",
                base64::engine::general_purpose::STANDARD.encode(c)
            )
        })
        .unwrap_or_default();
    let req = if https {
        format!("CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n{auth}\r\n")
    } else {
        let b = body.unwrap_or("");
        format!(
            "{method} {url} HTTP/1.1\r\nHost: {host}\r\n{auth}Content-Length: {}\r\n\r\n{b}",
            b.len()
        )
    };
    if s.write_all(req.as_bytes()).await.is_err() {
        return 0;
    }
    let mut buf = [0u8; 256];
    let n = tokio::time::timeout(Duration::from_secs(10), s.read(&mut buf))
        .await
        .ok()
        .and_then(Result::ok)
        .unwrap_or(0);
    String::from_utf8_lossy(&buf[..n])
        .split(' ')
        .nth(1)
        .and_then(|c| c.parse().ok())
        .unwrap_or(0)
}
