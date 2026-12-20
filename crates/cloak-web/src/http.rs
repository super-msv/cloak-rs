//! Requests: each with its own isolation key (so its own exit), redirects
//! followed by hand so every hop is checked, bodies read up to a cap after
//! decompression (so a small compressed bomb can't fill memory), no cookies
//! kept beyond one request's redirects.

use std::time::Duration;

use cloak_reqwest::Impersonate;
use tokio::sync::OnceCell;
use url::Url;

use crate::error::{Error, Result};
use crate::network::Network;
use crate::proxy::{Policy, Proxy};
use crate::ssrf;
use crate::{Exit, RequestHook};

/// The User-Agent of plain requests: Chrome on Windows, the same browser
/// and version the `impersonate` feature copies, so cloak's users look
/// alike either way.
pub const CHROME_UA: &str = cloak_reqwest::persona::BROWSER_UA;
const ACCEPT_HTML: &str = "text/html,application/xhtml+xml,application/xml;q=0.9,\
     image/avif,image/webp,image/apng,*/*;q=0.8";

/// One request.
#[derive(Debug, Clone)]
pub(crate) struct Request {
    pub url: Url,
    /// A form to POST instead of a GET.
    pub form: Option<Vec<(String, String)>>,
    /// Extra headers (lower-case names).
    pub headers: Vec<(String, String)>,
    /// Cookies to send to the first host (set here, never fetched).
    pub cookies: Vec<(String, String)>,
    /// Read bodies that aren't text (images, archives…).
    pub binary_body: bool,
}

impl Request {
    pub fn get(url: Url) -> Request {
        Request {
            url,
            form: None,
            headers: Vec::new(),
            cookies: Vec::new(),
            binary_body: false,
        }
    }
}

/// The answer, after redirects.
#[derive(Debug, Clone)]
pub(crate) struct Response {
    pub status: u16,
    /// Where the body came from, after redirects.
    pub url: Url,
    /// Headers, lower-case names.
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    /// The body went past the cap and was cut.
    pub truncated: bool,
    /// The body wasn't read (not text, and not asked for).
    pub skipped: bool,
    /// Each URL redirected through.
    pub redirects: Vec<String>,
    /// Where the request left from.
    pub exit: Option<Exit>,
}

impl Response {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }

    pub fn content_type(&self) -> String {
        self.header("content-type")
            .map(|v| v.to_ascii_lowercase())
            .unwrap_or_default()
    }
}

/// Size and time limits for one request.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Limits {
    pub max_body: usize,
    pub max_redirects: usize,
    pub timeout: Duration,
}

/// Whether a content type is text worth reading (or a PDF).
pub(crate) fn is_textual(content_type: &str) -> bool {
    let ct = content_type.split(';').next().unwrap_or("").trim();
    ct.is_empty()
        || ct.starts_with("text/")
        || ct.contains("html")
        || ct.contains("xml")
        || ct.contains("json")
        || ct.contains("javascript")
        || ct == "application/pdf"
        || ct == "application/x-pdf"
}

/// The HTTP side of a [`Web`](crate::Web): where requests may go, and the
/// local proxy (started on first use) each request logs in to with its
/// isolation key.
pub(crate) struct Http {
    pub policy: Policy,
    #[cfg_attr(not(feature = "impersonate"), allow(dead_code))]
    pub impersonate: Impersonate,
    /// The languages and time zone presented.
    pub persona: cloak_reqwest::persona::Persona,
    proxy: OnceCell<Proxy>,
}

impl Http {
    pub fn new(
        network: Network,
        impersonate: Impersonate,
        allow_local: bool,
        exempt: Vec<String>,
        persona: cloak_reqwest::persona::Persona,
    ) -> Http {
        Http {
            policy: Policy {
                network,
                allow_local,
                exempt,
            },
            impersonate,
            persona,
            proxy: OnceCell::new(),
        }
    }

    pub fn network(&self) -> &Network {
        &self.policy.network
    }

    /// Refuses URLs that mustn't be fetched (see [`ssrf`]).
    pub fn check(&self, url: &Url) -> Result<()> {
        let exempt = url.host_str().is_some_and(|h| self.policy.is_exempt(h));
        // An onion address first: `onion` alone looks like a local name,
        // but the way to reach it is Tor, and the error says so.
        let refused = url.host_str().and_then(|h| self.policy.refuse(h));
        if let Some(why) = refused.as_ref().filter(|w| w.contains("onion")) {
            return Err(Error::Config(why.clone()));
        }
        ssrf::check_url(url, self.policy.allow_local || exempt)?;
        if let Some(why) = refused {
            return Err(Error::Local(why));
        }
        Ok(())
    }

    async fn proxy(&self) -> Result<&Proxy> {
        self.proxy
            .get_or_try_init(|| Proxy::start(self.policy.clone(), None))
            .await
            .map_err(|e| Error::Network(format!("starting the local proxy: {e}")))
    }

    /// Sends `request` (following redirects, each checked), under
    /// `isolation`.
    pub async fn send(
        &self,
        request: Request,
        isolation: &str,
        limits: Limits,
    ) -> Result<Response> {
        self.send_hooked(request, isolation, limits, None).await
    }

    /// [`Http::send`], with `hook` adding headers to each hop.
    pub async fn send_hooked(
        &self,
        request: Request,
        isolation: &str,
        limits: Limits,
        hook: Option<&dyn RequestHook>,
    ) -> Result<Response> {
        let what = request.url.to_string();
        match tokio::time::timeout(
            limits.timeout,
            self.send_inner(request, isolation, limits, hook),
        )
        .await
        {
            Ok(r) => r,
            Err(_) => Err(Error::Timeout(format!(
                "{what} took longer than {}s",
                limits.timeout.as_secs()
            ))),
        }
    }

    async fn send_inner(
        &self,
        mut request: Request,
        isolation: &str,
        limits: Limits,
        hook: Option<&dyn RequestHook>,
    ) -> Result<Response> {
        let proxy = self.proxy().await?;
        let client = self.client(proxy, isolation, limits.timeout)?;
        let mut redirects = Vec::new();
        // Cookies set during this request's redirects, per host: some sites
        // need them to land. Dropped afterwards.
        let first_host = request.url.host_str().unwrap_or("").to_string();
        let mut jar: Vec<(String, String, String)> = request
            .cookies
            .drain(..)
            .map(|(k, v)| (first_host.clone(), k, v))
            .collect();
        loop {
            self.check(&request.url)?;
            let host = request.url.host_str().unwrap_or("").to_string();
            let cookies: Vec<String> = jar
                .iter()
                .filter(|(h, _, _)| *h == host)
                .map(|(_, k, v)| format!("{k}={v}"))
                .collect();
            let mut headers = request.headers.clone();
            if !cookies.is_empty() {
                headers.push(("cookie".into(), cookies.join("; ")));
            }
            // The persona's languages, where they aren't the default (an
            // impersonated browser sends the default itself).
            if self.persona.locale != cloak_reqwest::persona::DEFAULT_LOCALE
                && !headers.iter().any(|(k, _)| k == "accept-language")
            {
                headers.push(("accept-language".into(), self.persona.accept_language()));
            }
            // Asked again for each hop, with that hop's method and URL.
            if let Some(hook) = hook {
                let method = if request.form.is_some() {
                    "POST"
                } else {
                    "GET"
                };
                // Before anything is sent to it.
                if let Err(why) = hook.allow(method, &request.url) {
                    return Err(Error::Config(if redirects.is_empty() {
                        format!("{host} isn't allowed: {why}")
                    } else {
                        format!("redirected to {host}, which isn't allowed: {why}")
                    }));
                }
                for (k, v) in hook.headers(method, &request.url) {
                    let k = k.to_ascii_lowercase();
                    headers.retain(|(h, _)| *h != k);
                    headers.push((k, v));
                }
            }
            let started = std::time::Instant::now();
            let sent = client.send(&request, &headers, limits.max_body).await;
            tracing::debug!(
                host = %host,
                ms = started.elapsed().as_millis() as u64,
                ok = sent.is_ok(),
                "request answered (connect, TLS, response and body)"
            );
            let mut response = match sent {
                Ok(r) => {
                    // A note from an earlier try doesn't belong to this one.
                    proxy.notes.take_unreached(isolation);
                    r
                }
                Err(e) => {
                    if let Some(why) = proxy.notes.take_refusal(isolation) {
                        return Err(Error::Local(why));
                    }
                    let e = e.to_string();
                    // Some clients only see the proxy turn them away: the
                    // proxy knows when it was the way out that failed.
                    if proxy.notes.take_unreached(isolation) && !e.contains(CONNECT_FAILED) {
                        return Err(Error::Network(format!(
                            "{}: {CONNECT_FAILED}{e}",
                            request.url
                        )));
                    }
                    return Err(Error::Network(format!("{}: {e}", request.url)));
                }
            };
            for (k, v) in &response.headers {
                if k == "set-cookie"
                    && let Some((name, value)) = v.split(';').next().and_then(|p| p.split_once('='))
                {
                    jar.retain(|(h, n, _)| !(h == &host && n == name.trim()));
                    jar.push((host.clone(), name.trim().into(), value.trim().into()));
                }
            }
            let location = response.header("location").map(str::to_string);
            match (response.status, location) {
                (301 | 302 | 303 | 307 | 308, Some(location)) => {
                    if redirects.len() >= limits.max_redirects {
                        return Err(Error::Network(format!(
                            "{}: more than {} redirects",
                            redirects.first().unwrap_or(&request.url.to_string()),
                            limits.max_redirects,
                        )));
                    }
                    let next = request.url.join(&location).map_err(|_| {
                        Error::Network(format!("{}: a redirect to a bad URL", request.url))
                    })?;
                    redirects.push(request.url.to_string());
                    if response.status != 307 && response.status != 308 {
                        request.form = None;
                    }
                    request.url = next;
                }
                _ => {
                    response.redirects = redirects;
                    response.exit = proxy.notes.take_exit(isolation);
                    return Ok(response);
                }
            }
        }
    }

    #[cfg_attr(not(feature = "impersonate"), allow(unused_variables))]
    fn client(&self, proxy: &Proxy, isolation: &str, timeout: Duration) -> Result<Client> {
        let (user, pass) = proxy
            .login_for(isolation)
            .expect("the shared proxy takes logins");
        #[cfg(feature = "impersonate")]
        if let Some(emulation) = self.impersonate.emulation() {
            let proxy = cloak_reqwest::wreq::Proxy::all(proxy.url())
                .map_err(|e| Error::Config(e.to_string()))?
                .basic_auth(&user, &pass);
            let http = cloak_reqwest::wreq::Client::builder()
                .emulation(emulation)
                .no_proxy()
                .proxy(proxy)
                .redirect(cloak_reqwest::wreq::redirect::Policy::none())
                .build()
                .map_err(|e| Error::Config(e.to_string()))?;
            return Ok(Client::Browser(http));
        }
        let proxy = reqwest::Proxy::all(proxy.url())
            .map_err(|e| Error::Config(e.to_string()))?
            .basic_auth(&user, &pass);
        // No overall timeout here: `send` has one, which says it was a
        // timeout (reqwest's would read as a network error).
        // A connection gets 30s at most; under that, `send`'s own limit
        // covers it (two equal limits race, and a connect timeout would read
        // as a network error).
        let mut builder = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .user_agent(CHROME_UA)
            .no_proxy()
            .proxy(proxy);
        if timeout > CONNECT_LIMIT {
            builder = builder.connect_timeout(CONNECT_LIMIT);
        }
        let http = builder.build().map_err(|e| Error::Config(e.to_string()))?;
        Ok(Client::Plain(http))
    }
}

/// reqwest with rustls, or wreq looking like a browser.
enum Client {
    Plain(reqwest::Client),
    #[cfg(feature = "impersonate")]
    Browser(cloak_reqwest::wreq::Client),
}

impl Client {
    async fn send(
        &self,
        request: &Request,
        headers: &[(String, String)],
        max_body: usize,
    ) -> std::result::Result<Response, String> {
        match self {
            Client::Plain(http) => {
                let mut builder = match &request.form {
                    Some(form) => http
                        .post(request.url.clone())
                        .header("content-type", FORM)
                        .body(form_body(form)),
                    None => http.get(request.url.clone()),
                };
                if !headers.iter().any(|(k, _)| k == "accept") {
                    builder = builder.header("accept", ACCEPT_HTML);
                }
                if !headers.iter().any(|(k, _)| k == "accept-language") {
                    builder = builder.header(
                        "accept-language",
                        cloak_reqwest::persona::Persona::default().accept_language(),
                    );
                }
                for (k, v) in headers {
                    builder = builder.header(k.as_str(), v.as_str());
                }
                let mut response = builder
                    .send()
                    .await
                    .map_err(|e| sending(e.is_connect(), e))?;
                let status = response.status().as_u16();
                let url = response.url().clone();
                let headers = response
                    .headers()
                    .iter()
                    .map(|(k, v)| {
                        (
                            k.as_str().to_string(),
                            String::from_utf8_lossy(v.as_bytes()).into_owned(),
                        )
                    })
                    .collect();
                let mut out = Response {
                    status,
                    url,
                    headers,
                    body: Vec::new(),
                    truncated: false,
                    skipped: false,
                    redirects: Vec::new(),
                    exit: None,
                };
                if is_redirect(status) {
                    return Ok(out);
                }
                if !request.binary_body && !is_textual(&out.content_type()) {
                    out.skipped = true;
                    return Ok(out);
                }
                while let Some(chunk) = response.chunk().await.map_err(error_chain)? {
                    if push_capped(&mut out.body, &chunk, max_body) {
                        out.truncated = true;
                        break;
                    }
                }
                Ok(out)
            }
            #[cfg(feature = "impersonate")]
            Client::Browser(http) => {
                let mut builder = match &request.form {
                    Some(form) => http
                        .post(request.url.as_str())
                        .header("content-type", FORM)
                        .body(form_body(form)),
                    None => http.get(request.url.as_str()),
                };
                for (k, v) in headers {
                    builder = builder.header(k.as_str(), v.as_str());
                }
                let response = builder
                    .send()
                    .await
                    .map_err(|e| sending(e.is_connect(), e))?;
                let status = response.status().as_u16();
                let url =
                    Url::parse(&response.uri().to_string()).unwrap_or_else(|_| request.url.clone());
                let headers = response
                    .headers()
                    .iter()
                    .map(|(k, v)| {
                        (
                            k.as_str().to_string(),
                            String::from_utf8_lossy(v.as_bytes()).into_owned(),
                        )
                    })
                    .collect();
                let mut out = Response {
                    status,
                    url,
                    headers,
                    body: Vec::new(),
                    truncated: false,
                    skipped: false,
                    redirects: Vec::new(),
                    exit: None,
                };
                if is_redirect(status) {
                    return Ok(out);
                }
                if !request.binary_body && !is_textual(&out.content_type()) {
                    out.skipped = true;
                    return Ok(out);
                }
                use futures_util::StreamExt;
                let mut body = std::pin::pin!(response.bytes_stream());
                while let Some(chunk) = body.next().await {
                    if push_capped(&mut out.body, &chunk.map_err(error_chain)?, max_body) {
                        out.truncated = true;
                        break;
                    }
                }
                Ok(out)
            }
        }
    }
}

const FORM: &str = "application/x-www-form-urlencoded";

fn form_body(form: &[(String, String)]) -> String {
    url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(form)
        .finish()
}

fn is_redirect(status: u16) -> bool {
    matches!(status, 301 | 302 | 303 | 307 | 308)
}

/// Appends `chunk` to `body` up to `max` bytes; true when it didn't all
/// fit.
fn push_capped(body: &mut Vec<u8>, chunk: &[u8], max: usize) -> bool {
    let room = max.saturating_sub(body.len());
    if chunk.len() > room {
        body.extend_from_slice(&chunk[..room]);
        true
    } else {
        body.extend_from_slice(chunk);
        false
    }
}

/// How a network error's message goes on when the connection itself
/// failed (through the proxy: the VPN, Tor, or the direct connection), as
/// opposed to the site's answer.
pub(crate) const CONNECT_FAILED: &str = "couldn't connect: ";

/// The longest a connection may take when the request's own limit is
/// longer.
const CONNECT_LIMIT: Duration = Duration::from_secs(30);

/// A sending error in one line, saying so when it was the connection.
fn sending(connect: bool, e: impl std::error::Error) -> String {
    let text = error_chain(e);
    if connect {
        format!("{CONNECT_FAILED}{text}")
    } else {
        text
    }
}

/// An error and its causes in one line: the cause says which side failed
/// (no VPN tunnel, a name that doesn't exist…).
fn error_chain(e: impl std::error::Error) -> String {
    let mut parts = vec![e.to_string()];
    let mut source = e.source();
    while let Some(s) = source {
        let text = s.to_string();
        if !parts.iter().any(|p| p.contains(&text)) {
            parts.push(text);
        }
        source = s.source();
    }
    parts.join(": ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn caps_bodies() {
        let mut body = Vec::new();
        assert!(!push_capped(&mut body, b"abc", 5));
        assert!(push_capped(&mut body, b"defg", 5));
        assert_eq!(body, b"abcde");
    }

    #[test]
    fn textual_types() {
        assert!(is_textual("text/html; charset=utf-8"));
        assert!(is_textual("application/json"));
        assert!(is_textual("application/rss+xml"));
        assert!(is_textual("application/pdf"));
        assert!(is_textual(""));
        assert!(!is_textual("image/png"));
        assert!(!is_textual("application/octet-stream"));
        assert!(!is_textual("video/mp4"));
    }
}
