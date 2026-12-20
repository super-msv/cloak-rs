//! Rendering pages that JavaScript builds, in a browser already installed
//! here: Firefox (preferred, driven over WebDriver BiDi) or
//! Chrome/Chromium (over the DevTools protocol), both over a local
//! websocket, so no driver program is needed.
//!
//! Each render gets a fresh, throwaway profile and a proxy of its own
//! that checks every connection the page makes (scripts make their own
//! requests) and sends it out through the same VPN, Tor or direct route as
//! the fetch, under the fetch's isolation key. Names are looked up at the
//! far end; WebRTC, QUIC, prefetching, telemetry, safe browsing, updates
//! and connectivity checks are off. The browser shows the same User-Agent
//! as the plain requests, and the persona's languages and time zone
//! ([`crate::fingerprint`]); its environment is cleared.
//! The browser is killed (by its process id) when the render ends, times
//! out or fails, and its profile deleted.

use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::{Child, Command};
use tokio_tungstenite::tungstenite::Message;
use url::Url;

use crate::fingerprint::Persona;
use crate::proxy::{Policy, Proxy};

/// Which protocol a browser speaks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Firefox,
    Chromium,
}

/// Program names to look for on the PATH, Firefox first.
const NAMES: &[&str] = &[
    "firefox",
    "firefox-esr",
    "librewolf",
    "google-chrome",
    "google-chrome-stable",
    "chromium",
    "chromium-browser",
    "chrome",
    "microsoft-edge",
    "brave-browser",
];

/// Where browsers live outside the PATH.
fn well_known() -> Vec<PathBuf> {
    let mut v = Vec::new();
    if cfg!(target_os = "macos") {
        for p in [
            "/Applications/Firefox.app/Contents/MacOS/firefox",
            "/Applications/LibreWolf.app/Contents/MacOS/librewolf",
            "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
            "/Applications/Chromium.app/Contents/MacOS/Chromium",
            "/Applications/Brave Browser.app/Contents/MacOS/Brave Browser",
        ] {
            v.push(PathBuf::from(p));
        }
    }
    if cfg!(windows) {
        for base in ["ProgramFiles", "ProgramFiles(x86)", "LOCALAPPDATA"] {
            if let Some(dir) = std::env::var_os(base) {
                let dir = PathBuf::from(dir);
                v.push(dir.join("Mozilla Firefox").join("firefox.exe"));
                v.push(
                    dir.join("Google")
                        .join("Chrome")
                        .join("Application")
                        .join("chrome.exe"),
                );
                v.push(dir.join("Chromium").join("Application").join("chrome.exe"));
                v.push(
                    dir.join("Microsoft")
                        .join("Edge")
                        .join("Application")
                        .join("msedge.exe"),
                );
            }
        }
    }
    v
}

fn kind_of(path: &Path) -> Kind {
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    if name.contains("firefox") || name.contains("librewolf") {
        Kind::Firefox
    } else {
        Kind::Chromium
    }
}

/// The browser to use: `explicit`, else `CLOAK_WEB_BROWSER`, else the
/// first one found.
fn find(explicit: Option<&Path>) -> Result<(PathBuf, Kind), String> {
    let chosen = explicit.map(Path::to_path_buf).or_else(|| {
        std::env::var_os("CLOAK_WEB_BROWSER")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
    });
    if let Some(path) = chosen {
        let found = if path.components().count() > 1 {
            path.is_file().then_some(path.clone())
        } else {
            on_path(&path.to_string_lossy())
        };
        return found
            .map(|p| {
                let k = kind_of(&p);
                (p, k)
            })
            .ok_or_else(|| format!("the browser {} wasn't found", path.display()));
    }
    for name in NAMES {
        if let Some(p) = on_path(name) {
            return Ok((p, kind_of(Path::new(name))));
        }
    }
    for p in well_known() {
        if p.is_file() {
            let k = kind_of(&p);
            return Ok((p, k));
        }
    }
    Err(
        "no Firefox or Chrome is installed here: install one (Firefox preferred), or set \
         CLOAK_WEB_BROWSER to a browser's path"
            .into(),
    )
}

fn on_path(name: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path) {
        for candidate in [dir.join(name), dir.join(format!("{name}.exe"))] {
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

/// Firefox's settings for a private, quiet, proxied session.
fn firefox_prefs(proxy_port: u16, persona: &Persona) -> String {
    let prefs: &[(&str, &str)] = &[
        ("network.proxy.type", "1"),
        ("network.proxy.socks", "\"127.0.0.1\""),
        ("network.proxy.socks_port", &proxy_port.to_string()),
        ("network.proxy.socks_version", "5"),
        ("network.proxy.socks_remote_dns", "true"),
        ("network.proxy.socks5_remote_dns", "true"),
        ("network.proxy.no_proxies_on", "\"\""),
        ("network.proxy.allow_hijacking_localhost", "true"),
        ("network.proxy.failover_direct", "false"),
        ("network.trr.mode", "5"),
        ("network.dns.disablePrefetch", "true"),
        ("network.dns.disableIPv6", "true"),
        ("network.prefetch-next", "false"),
        ("network.predictor.enabled", "false"),
        ("network.http.speculative-parallel-limit", "0"),
        ("network.http.http3.enable", "false"),
        ("network.captive-portal-service.enabled", "false"),
        ("network.connectivity-service.enabled", "false"),
        ("media.peerconnection.enabled", "false"),
        ("media.navigator.enabled", "false"),
        ("privacy.trackingprotection.enabled", "true"),
        ("geo.enabled", "false"),
        ("dom.push.enabled", "false"),
        ("dom.webnotifications.enabled", "false"),
        ("beacon.enabled", "false"),
        ("browser.send_pings", "false"),
        ("browser.safebrowsing.malware.enabled", "false"),
        ("browser.safebrowsing.phishing.enabled", "false"),
        ("browser.safebrowsing.downloads.enabled", "false"),
        ("browser.safebrowsing.downloads.remote.enabled", "false"),
        ("browser.safebrowsing.blockedURIs.enabled", "false"),
        ("browser.safebrowsing.provider.google4.updateURL", "\"\""),
        ("browser.safebrowsing.provider.google.updateURL", "\"\""),
        ("toolkit.telemetry.enabled", "false"),
        ("toolkit.telemetry.unified", "false"),
        ("toolkit.telemetry.server", "\"\""),
        ("toolkit.telemetry.archive.enabled", "false"),
        ("datareporting.healthreport.uploadEnabled", "false"),
        ("datareporting.policy.dataSubmissionEnabled", "false"),
        ("app.update.auto", "false"),
        ("app.update.enabled", "false"),
        ("app.update.disabledForTesting", "true"),
        ("app.normandy.enabled", "false"),
        ("app.shield.optoutstudies.enabled", "false"),
        ("extensions.update.enabled", "false"),
        ("extensions.getAddons.cache.enabled", "false"),
        ("extensions.blocklist.enabled", "false"),
        ("browser.search.update", "false"),
        ("browser.region.network.url", "\"\""),
        ("browser.region.update.enabled", "false"),
        ("services.settings.server", "\"http://127.0.0.1:9/\""),
        ("browser.shell.checkDefaultBrowser", "false"),
        ("browser.startup.page", "0"),
        ("browser.startup.homepage_override.mstone", "\"ignore\""),
        ("browser.newtabpage.enabled", "false"),
        ("browser.aboutwelcome.enabled", "false"),
        ("browser.ping-centre.telemetry", "false"),
        (
            "browser.newtabpage.activity-stream.feeds.telemetry",
            "false",
        ),
        ("browser.newtabpage.activity-stream.telemetry", "false"),
        ("browser.urlbar.suggest.searches", "false"),
        ("browser.search.suggest.enabled", "false"),
        ("browser.cache.disk.enable", "false"),
        ("browser.sessionstore.resume_from_crash", "false"),
        ("security.OCSP.enabled", "0"),
        ("network.cookie.cookieBehavior", "5"),
        ("remote.active-protocols", "1"),
        ("datareporting.usage.uploadEnabled", "false"),
    ];
    let shown = crate::fingerprint::firefox_prefs(persona);
    prefs
        .iter()
        .map(|(k, v)| (*k, v.to_string()))
        .chain(shown)
        .map(|(k, v)| format!("user_pref(\"{k}\", {v});\n"))
        .collect()
}

/// Chrome's flags for a private, quiet, proxied session.
fn chromium_args(profile: &Path, proxy_port: u16, persona: &Persona) -> Vec<String> {
    let mut v: Vec<String> = vec![
        "--headless=new".into(),
        "--remote-debugging-port=0".into(),
        "--remote-allow-origins=http://127.0.0.1".into(),
        format!("--user-data-dir={}", profile.display()),
        format!("--proxy-server=socks5://127.0.0.1:{proxy_port}"),
        // Names are looked up by the proxy, never here.
        "--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1".into(),
        "--proxy-bypass-list=<-loopback>".into(),
        "--disable-quic".into(),
        "--force-webrtc-ip-handling-policy=disable_non_proxied_udp".into(),
        "--webrtc-ip-handling-policy=disable_non_proxied_udp".into(),
        "--disable-background-networking".into(),
        "--disable-component-update".into(),
        "--disable-sync".into(),
        "--no-pings".into(),
        "--disable-default-apps".into(),
        "--disable-domain-reliability".into(),
        "--metrics-recording-only".into(),
        "--disable-breakpad".into(),
        "--disable-client-side-phishing-detection".into(),
        "--disable-extensions".into(),
        "--dns-prefetch-disable".into(),
        "--no-first-run".into(),
        "--no-default-browser-check".into(),
        "--disable-features=Translate,OptimizationHints,MediaRouter,DialMediaRouteProvider,\
         AutofillServerCommunication,CertificateTransparencyComponentUpdater,\
         InterestFeedContentSuggestions,NetworkPrediction"
            .into(),
        "--mute-audio".into(),
        "--hide-scrollbars".into(),
    ];
    v.extend(crate::fingerprint::chromium_args(persona));
    v.push("about:blank".into());
    v
}

/// The browser process and its profile: killed and deleted when dropped,
/// whichever way the render ends.
struct Session {
    child: Child,
    profile: PathBuf,
}

impl Drop for Session {
    fn drop(&mut self) {
        // Kills by process id.
        let _ = self.child.start_kill();
        let profile = self.profile.clone();
        std::thread::spawn(move || {
            // The browser may hold files for a moment after being killed.
            for _ in 0..10 {
                if std::fs::remove_dir_all(&profile).is_ok() || !profile.exists() {
                    return;
                }
                std::thread::sleep(Duration::from_millis(200));
            }
        });
    }
}

fn new_profile() -> Result<PathBuf, String> {
    let dir = std::env::temp_dir().join(format!("cloak-web-{:016x}", rand::random::<u64>()));
    #[cfg_attr(not(unix), allow(unused_mut))]
    let mut builder = std::fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder
        .create(&dir)
        .map_err(|e| format!("making a browser profile: {e}"))?;
    Ok(dir)
}

/// Renders `url` and returns the page's HTML after scripts ran. Errors are
/// notes for the page ("no browser installed", "timed out"…).
pub(crate) async fn render(
    policy: &Policy,
    persona: &Persona,
    url: &Url,
    isolation: &str,
    browser: Option<&Path>,
    timeout: Duration,
    max_body: usize,
) -> Result<String, String> {
    let (path, kind) = find(browser)?;
    let proxy = Proxy::start(policy.clone(), Some(isolation.to_string()))
        .await
        .map_err(|e| format!("starting the browser's proxy: {e}"))?;
    let port = proxy.addr.port();
    let profile = new_profile()?;
    let mut command = Command::new(&path);
    match kind {
        Kind::Firefox => {
            std::fs::write(profile.join("user.js"), firefox_prefs(port, persona))
                .map_err(|e| format!("writing the browser profile: {e}"))?;
            command
                .arg("--headless")
                .arg("--no-remote")
                .arg("--profile")
                .arg(&profile)
                .arg("--remote-debugging-port=0");
        }
        Kind::Chromium => {
            command.args(chromium_args(&profile, port, persona));
        }
    }
    // Nothing of yours: no LANG, TZ, HOME or proxy settings.
    command
        .env_clear()
        .envs(crate::fingerprint::env(persona, &profile));
    command
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    let mut child = command
        .spawn()
        .map_err(|e| format!("starting {}: {e}", path.display()))?;
    let stderr = child.stderr.take();
    let session = Session { child, profile };

    let work = async {
        let ws_url = listening_url(stderr, kind).await?;
        let html = match kind {
            Kind::Firefox => drive_firefox(&ws_url, url).await?,
            Kind::Chromium => drive_chromium(&ws_url, url, persona).await?,
        };
        Ok::<_, String>(html)
    };
    let result = tokio::time::timeout(timeout, work).await;
    drop(session);
    drop(proxy);
    match result {
        Ok(Ok(mut html)) => {
            if html.len() > max_body {
                let mut cut = max_body;
                while !html.is_char_boundary(cut) {
                    cut -= 1;
                }
                html.truncate(cut);
            }
            Ok(html)
        }
        Ok(Err(e)) => Err(e),
        Err(_) => Err(format!(
            "the browser took longer than {}s",
            timeout.as_secs()
        )),
    }
}

/// The websocket address the browser prints on start.
async fn listening_url(
    stderr: Option<tokio::process::ChildStderr>,
    kind: Kind,
) -> Result<String, String> {
    let stderr = stderr.ok_or("no output from the browser")?;
    let mut lines = BufReader::new(stderr).lines();
    let mut last = String::new();
    while let Ok(Some(line)) = lines.next_line().await {
        if let Some(at) = line.find("ws://") {
            let ws = line[at..]
                .split_whitespace()
                .next()
                .unwrap_or("")
                .to_string();
            // Keep reading (and dropping) its output so it never blocks.
            tokio::spawn(async move { while let Ok(Some(_)) = lines.next_line().await {} });
            return Ok(match kind {
                Kind::Firefox => format!("{}/session", ws.trim_end_matches('/')),
                Kind::Chromium => ws,
            });
        }
        last = line;
    }
    Err(format!("the browser quit before it was ready ({last})"))
}

type Ws =
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

/// JSON commands over the websocket, answers matched by id.
struct Rpc {
    ws: Ws,
    next: u64,
    events: Vec<Value>,
}

impl Rpc {
    async fn connect(url: &str) -> Result<Rpc, String> {
        if !url.starts_with("ws://127.0.0.1:")
            && !url.starts_with("ws://localhost:")
            && !url.starts_with("ws://[::1]:")
        {
            return Err(format!("the browser offered an unexpected address: {url}"));
        }
        let (ws, _) = tokio_tungstenite::connect_async(url)
            .await
            .map_err(|e| format!("connecting to the browser: {e}"))?;
        Ok(Rpc {
            ws,
            next: 1,
            events: Vec::new(),
        })
    }

    async fn call(
        &mut self,
        method: &str,
        params: Value,
        session: Option<&str>,
    ) -> Result<Value, String> {
        let id = self.next;
        self.next += 1;
        let mut message = json!({"id": id, "method": method, "params": params});
        if let Some(s) = session {
            message["sessionId"] = json!(s);
        }
        self.ws
            .send(Message::text(message.to_string()))
            .await
            .map_err(|e| format!("talking to the browser: {e}"))?;
        loop {
            let reply = self.read().await?;
            if reply.get("id").and_then(Value::as_u64) == Some(id) {
                if let Some(e) = reply.get("error") {
                    let message = reply
                        .get("message")
                        .or_else(|| e.get("message"))
                        .unwrap_or(e);
                    return Err(format!("the browser said: {method}: {message}"));
                }
                return Ok(reply.get("result").cloned().unwrap_or(Value::Null));
            }
            if reply.get("method").is_some() {
                self.events.push(reply);
            }
        }
    }

    async fn read(&mut self) -> Result<Value, String> {
        loop {
            match self.ws.next().await {
                Some(Ok(Message::Text(t))) => {
                    return serde_json::from_str(&t)
                        .map_err(|e| format!("the browser sent bad JSON: {e}"));
                }
                Some(Ok(_)) => continue,
                Some(Err(e)) => return Err(format!("the browser connection broke: {e}")),
                None => return Err("the browser closed the connection".into()),
            }
        }
    }

    async fn wait_event(&mut self, method: &str, session: Option<&str>) -> Result<(), String> {
        let matches = |v: &Value| {
            v.get("method").and_then(Value::as_str) == Some(method)
                && session.is_none_or(|s| v.get("sessionId").and_then(Value::as_str) == Some(s))
        };
        if self.events.iter().any(matches) {
            return Ok(());
        }
        loop {
            let v = self.read().await?;
            if matches(&v) {
                return Ok(());
            }
        }
    }
}

/// How long scripts get after the page has loaded.
const SETTLE: Duration = Duration::from_millis(1500);
const OUTER_HTML: &str = "document.documentElement ? document.documentElement.outerHTML : ''";

async fn drive_firefox(ws: &str, url: &Url) -> Result<String, String> {
    let mut rpc = Rpc::connect(ws).await?;
    rpc.call("session.new", json!({"capabilities": {}}), None)
        .await?;
    let tree = rpc.call("browsingContext.getTree", json!({}), None).await?;
    let context = tree
        .pointer("/contexts/0/context")
        .and_then(Value::as_str)
        .ok_or("the browser has no tab")?
        .to_string();
    rpc.call(
        "browsingContext.navigate",
        json!({"context": context, "url": url.as_str(), "wait": "complete"}),
        None,
    )
    .await?;
    tokio::time::sleep(SETTLE).await;
    let result = rpc
        .call(
            "script.evaluate",
            json!({"expression": OUTER_HTML, "target": {"context": context}, "awaitPromise": false}),
            None,
        )
        .await?;
    let html = result
        .pointer("/result/value")
        .and_then(Value::as_str)
        .ok_or("the page gave no HTML")?
        .to_string();
    let _ = rpc.call("session.end", json!({}), None).await;
    Ok(html)
}

async fn drive_chromium(ws: &str, url: &Url, persona: &Persona) -> Result<String, String> {
    let mut rpc = Rpc::connect(ws).await?;
    let target = rpc
        .call("Target.createTarget", json!({"url": "about:blank"}), None)
        .await?;
    let target = target
        .get("targetId")
        .and_then(Value::as_str)
        .ok_or("the browser made no tab")?
        .to_string();
    let attached = rpc
        .call(
            "Target.attachToTarget",
            json!({"targetId": target, "flatten": true}),
            None,
        )
        .await?;
    let session = attached
        .get("sessionId")
        .and_then(Value::as_str)
        .ok_or("the browser gave no session")?
        .to_string();
    rpc.call("Page.enable", json!({}), Some(&session)).await?;
    // The same User-Agent, client hints, languages and time zone as the
    // plain requests, before the page loads.
    for (method, params) in crate::fingerprint::cdp_overrides(persona) {
        rpc.call(method, params, Some(&session)).await?;
    }
    let nav = rpc
        .call(
            "Page.navigate",
            json!({"url": url.as_str()}),
            Some(&session),
        )
        .await?;
    if let Some(e) = nav.get("errorText").and_then(Value::as_str) {
        return Err(format!("the browser couldn't load the page: {e}"));
    }
    rpc.wait_event("Page.loadEventFired", Some(&session))
        .await?;
    tokio::time::sleep(SETTLE).await;
    let result = rpc
        .call(
            "Runtime.evaluate",
            json!({"expression": OUTER_HTML, "returnByValue": true}),
            Some(&session),
        )
        .await?;
    let html = result
        .pointer("/result/value")
        .and_then(Value::as_str)
        .ok_or("the page gave no HTML")?
        .to_string();
    let _ = rpc.call("Browser.close", json!({}), None).await;
    Ok(html)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_browser_is_a_note_not_a_failure() {
        let e = find(Some(Path::new("/nonexistent/firefox"))).unwrap_err();
        assert!(e.contains("wasn't found"), "{e}");
    }

    #[test]
    fn browser_kinds() {
        assert_eq!(kind_of(Path::new("/usr/bin/firefox")), Kind::Firefox);
        assert_eq!(kind_of(Path::new("/usr/bin/chromium")), Kind::Chromium);
        assert_eq!(kind_of(Path::new("C:/x/chrome.exe")), Kind::Chromium);
    }

    #[test]
    fn private_settings() {
        let prefs = firefox_prefs(4242, &Persona::default());
        for needed in [
            "\"network.proxy.socks_port\", 4242",
            "\"network.proxy.socks_remote_dns\", true",
            "\"media.peerconnection.enabled\", false",
            "\"privacy.fingerprintingProtection\", true",
            "\"general.platform.override\", \"Win32\"",
            "\"intl.accept_languages\", \"en-US,en\"",
            "\"network.captive-portal-service.enabled\", false",
            "\"app.update.auto\", false",
            "\"network.trr.mode\", 5",
        ] {
            assert!(prefs.contains(needed), "{needed}");
        }
        let args = chromium_args(Path::new("/tmp/p"), 4242, &Persona::default()).join(" ");
        for needed in [
            "--proxy-server=socks5://127.0.0.1:4242",
            "--disable-quic",
            "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
            "MAP * ~NOTFOUND",
            "--user-data-dir=/tmp/p",
            "--disable-background-networking",
            "--lang=en-US",
        ] {
            assert!(args.contains(needed), "{needed}");
        }
    }
}
