//! The browser tools: `browser_navigate`, `browser_read`, `browser_click`,
//! `browser_type`, `browser_screenshot` and `browser_close`, over the
//! session's private headless browser ([`crate::browser`]). On only with
//! `[browser] enabled = true`.
//!
//! Permissions are web_fetch's: opening a page, clicking and typing
//! reach the network (they ask, unless a `web(domain:...)` rule allows the
//! site), a host the egress profile's allow list doesn't name is asked
//! about, and offline mode refuses them (but for the ports on this
//! machine you named). Reading the open page and taking a screenshot ask
//! nothing. Everything a page says counts as untrusted.

use std::sync::Arc;

use serde_json::{Value, json};

use crate::browser::{self, Browser, Page};
use crate::model::ToolSpec;
use crate::permissions::{Kind, url_host};
use crate::tools::{Context, Output, Tool, field, one_line};

/// The tools, over `browser`.
pub fn tools(browser: Arc<Browser>) -> Vec<Arc<dyn Tool>> {
    vec![
        Arc::new(Navigate(browser.clone())),
        Arc::new(ReadPage(browser.clone())),
        Arc::new(Click(browser.clone())),
        Arc::new(TypeText(browser.clone())),
        Arc::new(Screenshot(browser.clone())),
        Arc::new(Close(browser)),
    ]
}

/// The names of the tools.
pub const NAMES: &[&str] = &[
    "browser_navigate",
    "browser_read",
    "browser_click",
    "browser_type",
    "browser_screenshot",
    "browser_close",
];

const OFFLINE: &str =
    "the browser reaches the internet, and nothing leaves this machine in offline mode";

/// `text` as a URL: `example.com/x` is `https://example.com/x`; only
/// http and https.
pub fn url_of(text: &str) -> Result<String, String> {
    let t = text.trim();
    let with_scheme = if t.contains("://") {
        t.to_string()
    } else {
        format!("https://{t}")
    };
    let u = reqwest::Url::parse(&with_scheme).map_err(|e| format!("{t}: not a URL ({e})"))?;
    if !matches!(u.scheme(), "http" | "https") {
        return Err(format!("{t}: the browser opens http and https pages only"));
    }
    if u.host_str().is_none_or(str::is_empty) {
        return Err(format!("{t}: no host"));
    }
    Ok(u.to_string())
}

/// A page for the model: where it is, what it says, what can be clicked.
fn render(head: &str, page: &Page, notes: &[String]) -> String {
    let mut s = String::new();
    if !head.is_empty() {
        s.push_str(head);
        s.push('\n');
    }
    s.push_str(&format!(
        "Title: {}\nURL: {}\n",
        cloak_reqwest::safe::line(&page.title),
        cloak_reqwest::safe::line(&page.url)
    ));
    for n in notes {
        s.push_str(&format!("Note: {n}\n"));
    }
    s.push_str("\nText:\n");
    s.push_str(if page.text.trim().is_empty() {
        "(none)"
    } else {
        page.text.trim()
    });
    s.push_str("\n\nElements (refs for browser_click and browser_type):\n");
    s.push_str(if page.snapshot.is_empty() {
        "(none)"
    } else {
        &page.snapshot
    });
    // A page's words may carry escape sequences or bidi controls: shown
    // in the terminal, never as they are.
    cloak_reqwest::safe::text(&s).into_owned()
}

/// The result of an action on a page: untrusted, its words noted as
/// public (`sent`: what the session sent to get it).
fn page_output(
    ctx: &Context,
    r: Result<(Page, Vec<String>), String>,
    head: &str,
    sent: &str,
) -> Output {
    match r {
        Ok((page, notes)) => {
            ctx.agents
                .session()
                .note_read(&format!("{}\n{}", page.text, page.snapshot), sent);
            Output {
                content: render(head, &page, &notes),
                untrusted: true,
                ..Output::default()
            }
        }
        // A page's words may be in it (a link it offered).
        Err(e) => Output {
            content: e,
            is_error: true,
            untrusted: true,
            ..Output::default()
        },
    }
}

/// The open page's site, as a URL for rules (`web(domain:...)`).
fn current(browser: &Browser) -> String {
    match browser.current_site() {
        Some(s) if browser.current_is_local() => {
            format!("http://{}/", s.trim_end_matches(" (this machine)"))
        }
        Some(s) => format!("https://{s}/"),
        None => String::new(),
    }
}

struct Navigate(Arc<Browser>);

#[async_trait::async_trait]
impl Tool for Navigate {
    fn spec(&self) -> ToolSpec {
        ToolSpec {
            name: "browser_navigate".into(),
            description: "Open a page in cloak's private headless browser: for pages that need \
                JavaScript, or to click and type (to just read a page, web_fetch is lighter). \
                Each site gets a fresh, isolated context, and its traffic goes through cloak's \
                VPN or Tor. Returns the page's text and its elements, with refs for \
                browser_click and browser_type. A link to another site isn't followed: open it \
                with this tool."
                .into(),
            schema: json!({"type": "object", "properties": {
                "url": {"type": "string", "description": "The page (https:// is assumed)"},
            }, "required": ["url"]}),
        }
    }

    fn kind(&self) -> Kind {
        Kind::Network
    }

    fn subject(&self, input: &Value, _ctx: &Context) -> String {
        let raw = input["url"].as_str().unwrap_or("");
        url_of(raw).unwrap_or_else(|_| raw.to_string())
    }

    fn offline(&self, input: &Value, _ctx: &Context) -> Option<String> {
        let url = url_of(input["url"].as_str().unwrap_or("")).unwrap_or_default();
        (!browser::is_local(&url, &self.0.settings().local_ports)).then(|| OFFLINE.to_string())
    }

    fn summary(&self, input: &Value) -> String {
        format!(
            "Browse {}",
            one_line(input["url"].as_str().unwrap_or(""), 80)
        )
    }

    async fn run(&self, input: Value, ctx: &Context) -> Output {
        let raw = match field(&input, "url") {
            Ok(u) => u,
            Err(o) => return o,
        };
        let url = match url_of(raw) {
            Ok(u) => u,
            Err(e) => return Output::error(e),
        };
        let mut egress = ctx.agents.egress().clone();
        if !browser::is_local(&url, &self.0.settings().local_ports) {
            // A host the profile refuses only for its allow list: the
            // user may let it through, as for web_fetch.
            let host = url_host(&url);
            if let Some(why) = crate::agents::approvable(&egress, &host) {
                let allowed = ctx.hosts.take_once(&host)
                    || ctx.hosts.allowed(&host)
                    || match &ctx.events {
                        Some(events) => {
                            ctx.hosts
                                .ask(events, &ctx.cancel, "browser", &host, None, &why)
                                .await
                        }
                        None => false,
                    };
                if allowed {
                    egress = egress.with_allowed(&[host.as_str()]);
                }
            }
        }
        let r = tokio::select! {
            r = self.0.navigate(&url, egress, ctx) => r,
            _ = ctx.cancel.cancelled() => Err("interrupted by the user".into()),
        };
        let head = match self.0.about().await {
            Some(a) => format!("Browser: {a}"),
            None => String::new(),
        };
        page_output(ctx, r, &head, &url)
    }
}

struct ReadPage(Arc<Browser>);

#[async_trait::async_trait]
impl Tool for ReadPage {
    fn spec(&self) -> ToolSpec {
        ToolSpec {
            name: "browser_read".into(),
            description: "Read the page open in the browser again: its text and its elements, \
                with fresh refs for browser_click and browser_type."
                .into(),
            schema: json!({"type": "object", "properties": {}}),
        }
    }

    fn kind(&self) -> Kind {
        Kind::Read
    }

    fn summary(&self, _input: &Value) -> String {
        "Read the page".into()
    }

    async fn run(&self, _input: Value, ctx: &Context) -> Output {
        page_output(ctx, self.0.read(ctx).await, "", "")
    }
}

struct Click(Arc<Browser>);

#[async_trait::async_trait]
impl Tool for Click {
    fn spec(&self) -> ToolSpec {
        ToolSpec {
            name: "browser_click".into(),
            description: "Click an element of the open page by its ref (from browser_navigate \
                or browser_read). Returns the page after."
                .into(),
            schema: json!({"type": "object", "properties": {
                "ref": {"type": "string", "description": "The element's ref, like e3"},
            }, "required": ["ref"]}),
        }
    }

    fn kind(&self) -> Kind {
        Kind::Network
    }

    fn subject(&self, _input: &Value, _ctx: &Context) -> String {
        current(&self.0)
    }

    fn offline(&self, _input: &Value, _ctx: &Context) -> Option<String> {
        (!self.0.current_is_local()).then(|| OFFLINE.to_string())
    }

    fn summary(&self, input: &Value) -> String {
        format!("Click {}", input["ref"].as_str().unwrap_or("?"))
    }

    async fn run(&self, input: Value, ctx: &Context) -> Output {
        let r = match field(&input, "ref") {
            Ok(r) => r,
            Err(o) => return o,
        };
        let res = tokio::select! {
            x = self.0.click(r, ctx) => x,
            _ = ctx.cancel.cancelled() => Err("interrupted by the user".into()),
        };
        page_output(ctx, res, "", "")
    }
}

struct TypeText(Arc<Browser>);

#[async_trait::async_trait]
impl Tool for TypeText {
    fn spec(&self) -> ToolSpec {
        ToolSpec {
            name: "browser_type".into(),
            description: "Type text into an element of the open page (a text field) by its \
                ref. With `submit`, press Enter after; with `clear`, empty it first. What's \
                typed goes to the page's site: never type secrets or private data."
                .into(),
            schema: json!({"type": "object", "properties": {
                "ref": {"type": "string", "description": "The element's ref, like e4"},
                "text": {"type": "string"},
                "submit": {"type": "boolean", "description": "Press Enter after"},
                "clear": {"type": "boolean", "description": "Empty the field first"},
            }, "required": ["ref", "text"]}),
        }
    }

    fn kind(&self) -> Kind {
        Kind::Network
    }

    fn subject(&self, _input: &Value, _ctx: &Context) -> String {
        current(&self.0)
    }

    fn offline(&self, _input: &Value, _ctx: &Context) -> Option<String> {
        (!self.0.current_is_local()).then(|| OFFLINE.to_string())
    }

    fn summary(&self, input: &Value) -> String {
        format!(
            "Type into {}: {}",
            input["ref"].as_str().unwrap_or("?"),
            one_line(input["text"].as_str().unwrap_or(""), 60)
        )
    }

    async fn run(&self, input: Value, ctx: &Context) -> Output {
        let (r, text) = match (field(&input, "ref"), field(&input, "text")) {
            (Ok(r), Ok(t)) => (r, t),
            (Err(o), _) | (_, Err(o)) => return o,
        };
        let submit = input["submit"].as_bool().unwrap_or(false);
        let clear = input["clear"].as_bool().unwrap_or(false);
        let res = tokio::select! {
            x = self.0.type_text(r, text, clear, submit, ctx) => x,
            _ = ctx.cancel.cancelled() => Err("interrupted by the user".into()),
        };
        page_output(ctx, res, "", text)
    }
}

struct Screenshot(Arc<Browser>);

#[async_trait::async_trait]
impl Tool for Screenshot {
    fn spec(&self) -> ToolSpec {
        ToolSpec {
            name: "browser_screenshot".into(),
            description: "A screenshot of the page open in the browser (the part shown, or \
                the whole page with full_page), as an image (metadata removed)."
                .into(),
            schema: json!({"type": "object", "properties": {
                "full_page": {"type": "boolean"},
            }}),
        }
    }

    fn kind(&self) -> Kind {
        Kind::Read
    }

    fn summary(&self, _input: &Value) -> String {
        "Screenshot the page".into()
    }

    async fn run(&self, input: Value, ctx: &Context) -> Output {
        let full = input["full_page"].as_bool().unwrap_or(false);
        let (bytes, url) = match self.0.screenshot(full, ctx).await {
            Ok(x) => x,
            Err(e) => return Output::error(e),
        };
        match crate::images::prepare(&bytes, "screenshot.png") {
            Ok(img) => {
                let text = format!("Screenshot of {url} ({}).", img.describe());
                Output {
                    content: text,
                    untrusted: true,
                    ..Output::default()
                }
                .with_images(vec![img])
            }
            Err(e) => Output::error(format!("the screenshot: {e}")),
        }
    }
}

struct Close(Arc<Browser>);

#[async_trait::async_trait]
impl Tool for Close {
    fn spec(&self) -> ToolSpec {
        ToolSpec {
            name: "browser_close".into(),
            description: "Close the browser: its profile (cookies, cache, history) is deleted. \
                It starts fresh on the next browser_navigate."
                .into(),
            schema: json!({"type": "object", "properties": {}}),
        }
    }

    fn kind(&self) -> Kind {
        Kind::Read
    }

    fn summary(&self, _input: &Value) -> String {
        "Close the browser".into()
    }

    async fn run(&self, _input: Value, _ctx: &Context) -> Output {
        if self.0.close().await {
            Output::ok("Closed the browser: its profile (cookies, cache, history) is deleted.")
        } else {
            Output::ok("The browser wasn't open.")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn page_words_are_made_safe() {
        let page = Page {
            title: "A\u{1b}]0;owned\u{7}\nB".into(),
            url: "https://a.example/\u{202e}x".into(),
            text: "one\n\u{1b}[2Jtwo\tthree".into(),
            snapshot: "- button \"Go\u{1b}[31m\" [ref=e1]".into(),
        };
        let s = render("", &page, &[]);
        assert!(cloak_reqwest::safe::is_safe(&s), "{s:?}");
        assert!(!s.contains("owned") && !s.contains('\u{202e}'), "{s:?}");
        assert!(s.contains("one\ntwo\tthree"), "{s:?}");
    }
}
