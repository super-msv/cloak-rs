//! The web tools, `web_fetch` and `web_search`: cloak-web's fetch and
//! search (its `agent` API), inside the egress policy, the audit log and
//! taint (feature `web`).
//!
//! For each call:
//!
//! 1. The arguments are cloak-web's request types ([`FetchRequest`],
//!    [`SearchRequest`]), which can never ask for a direct connection,
//!    local addresses or higher limits. A model may ask for a country or
//!    Tor; that route must be one the agent's profile allows, and without
//!    one the profile's first route is used.
//! 2. cloak-web's own [`Session`](cloak_web::agent::Session) (one per
//!    agent session, kept here) checks its budgets and where the URL came
//!    from.
//! 3. The egress policy decides ([`Egress::authorize`](crate::egress::Egress::authorize)
//!    for a fetch, [`Egress::authorize_other`](crate::egress::Egress::authorize_other)
//!    for a search, whose query is checked for secrets), asking the user
//!    when it should.
//! 4. Each host the fetch is redirected to must be allowed too: if one
//!    isn't, it's never sent a request, and the fetch fails.
//! 5. A fetch may name a credential (`auth`, from the
//!    [credential broker](crate::secrets)): it's checked against the URL
//!    first (refused if it isn't for that host, over HTTPS, with GET), then
//!    added to each hop only when that hop's host is one it's for
//!    ([`CredentialHook`]), so a redirect to another host goes without it.
//! 6. The audit record gets the bytes and the exit the page says it left
//!    from; the session is tainted with what was read; credential values
//!    are scrubbed; the model reads cloak-web's untrusted envelope.
//!
//! The `Web` for each route comes from a [`WebSource`]: [`DefaultWebs`]
//! (feature `link`) builds them from your VPN settings, as `cloak fetch`
//! does.
//!
//! A host that wants the web tools in its registry, going out the way
//! `cloak fetch` would:
//!
//! ```no_run
//! # #[cfg(feature = "link")] {
//! use std::sync::Arc;
//! use cloak_agents::egress::Egress;
//! use cloak_agents::tool::{Context, Group, Registry};
//! use cloak_agents::Session;
//!
//! # async fn run() -> Result<(), cloak_agents::Error> {
//! cloak_agents::web::install_default(); // once, before building registries
//! let registry = Registry::with_groups(&[Group::Web]);
//! let dir = cloak_agents::default_dir().expect("a settings folder");
//! let ctx = Context::new(Egress::new(&dir, Arc::new(Session::new("coder")))?);
//! let page = registry
//!     .call("web_fetch", serde_json::json!({"url": "https://docs.rs/tokio"}), &ctx)
//!     .await?;
//! println!("{page}");
//! # Ok(()) }
//! # }
//! ```
//!
//! With a network of its own (a [`Web`] it built), a host passes that
//! instead: `install(WebTools::new(Arc::new(web), Limits::default()))`.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use cloak_web::agent::{self, FetchRequest, SearchRequest, ToolSpec};

/// cloak-web's types a [`WebSource`] works with, so a host needn't depend
/// on cloak-web itself.
pub use cloak_web::agent::Limits;
pub use cloak_web::{CHROME_UA, Network, Web, fingerprint};
use serde_json::Value;

use crate::Error;
use crate::egress::{Request, Route};
use crate::secrets::Broker;
use crate::tool::{Annotations, BoxFuture, Context, Tool};

/// Gives the [`Web`] for a route. Hosts build them and keep them.
pub trait WebSource: Send + Sync {
    /// The `Web` that goes out by `route`, or why there's none.
    fn web(&self, route: &Route) -> BoxFuture<'_, Result<Web, String>>;
}

/// One `Web` for every route: for tests, and hosts with one network.
impl WebSource for Web {
    fn web(&self, _route: &Route) -> BoxFuture<'_, Result<Web, String>> {
        Box::pin(async move { Ok(self.clone()) })
    }
}

/// `Web`s built from your settings, as `cloak fetch` builds them, one per
/// route and kept: `vpn` (your VPN, or Tor when none is set up), `vpn:CC`
/// (your VPN's servers in that country), `tor`, and `direct` (only if the
/// profile has it).
///
/// A host with VPN options of its own (a command line's `--provider`,
/// `--country`, multihop…) passes them with [`DefaultWebs::from_args`], so
/// the web tools leave the way the rest of its traffic does.
#[cfg(feature = "link")]
#[cfg_attr(docsrs, doc(cfg(feature = "link")))]
#[derive(Default)]
pub struct DefaultWebs {
    built: tokio::sync::Mutex<HashMap<Route, Web>>,
    vpn: Option<cloak_reqwest::cli::VpnArgs>,
}

#[cfg(feature = "link")]
impl DefaultWebs {
    /// None built yet; the VPN settings from the environment and the
    /// settings files.
    pub fn new() -> DefaultWebs {
        DefaultWebs::default()
    }

    /// None built yet; the VPN settings as a command line parsed them
    /// (with the environment and the settings files under them). A
    /// `vpn:CC` route keeps them and changes only the country.
    pub fn from_args(vpn: cloak_reqwest::cli::VpnArgs) -> DefaultWebs {
        DefaultWebs {
            built: Default::default(),
            vpn: Some(vpn),
        }
    }

    /// The VPN options given to [`DefaultWebs::from_args`].
    pub fn vpn_args(&self) -> Option<&cloak_reqwest::cli::VpnArgs> {
        self.vpn.as_ref()
    }
}

#[cfg(feature = "link")]
impl WebSource for DefaultWebs {
    fn web(&self, route: &Route) -> BoxFuture<'_, Result<Web, String>> {
        let route = route.clone();
        Box::pin(async move {
            let mut built = self.built.lock().await;
            if let Some(w) = built.get(&route) {
                return Ok(w.clone());
            }
            let network = network(&route, self.vpn.clone()).await?;
            let web = Web::builder(network)
                .persona(cloak_reqwest::persona::Persona::from_env())
                .build();
            built.insert(route, web.clone());
            Ok(web)
        })
    }
}

#[cfg(feature = "link")]
async fn network(
    route: &Route,
    vpn: Option<cloak_reqwest::cli::VpnArgs>,
) -> Result<cloak_web::Network, String> {
    use clap::Parser;
    use cloak_web::Network;

    #[derive(Parser)]
    #[command(name = "cloak", no_binary_name = true)]
    struct Options {
        #[command(flatten)]
        vpn: cloak_reqwest::cli::VpnArgs,
    }
    let mut vpn = match vpn {
        Some(v) => v,
        None => {
            Options::try_parse_from(Vec::<String>::new())
                .map_err(|e| e.to_string())?
                .vpn
        }
    };
    let locked = cloak_reqwest::envfile::locked();
    match route {
        Route::Direct => Ok(Network::Direct),
        Route::Tor => Network::tor().await.map_err(|e| e.to_string()),
        Route::Vpn { country: None } => Network::connect(false, vpn.builder(), locked)
            .await
            .map_err(|e| e.to_string()),
        Route::Vpn { country: Some(c) } => {
            vpn.country = vec![c.clone()];
            // A country needs a VPN: never Tor instead.
            let builder = vpn
                .builder()
                .map_err(|e| format!("{e} (a country needs a VPN set up: `cloak setup`)"))?;
            Network::from_builder(builder)
                .await
                .map_err(|e| e.to_string())
        }
    }
}

/// The web tools over `source`, each agent session with cloak-web's
/// `limits`.
#[derive(Clone)]
pub struct WebTools {
    source: Arc<dyn WebSource>,
    limits: Limits,
    sessions: Arc<Mutex<HashMap<String, agent::Session>>>,
}

impl WebTools {
    /// The tools over `source`.
    pub fn new(source: Arc<dyn WebSource>, limits: Limits) -> WebTools {
        WebTools {
            source,
            limits,
            sessions: Arc::default(),
        }
    }

    /// `web_fetch` and `web_search`, to add to a [`Registry`](crate::tool::Registry).
    pub fn tools(&self) -> Vec<Arc<dyn Tool>> {
        vec![
            Arc::new(WebTool {
                fetch: true,
                web: self.clone(),
            }),
            Arc::new(WebTool {
                fetch: false,
                web: self.clone(),
            }),
        ]
    }

    fn with_session<T>(&self, ctx: &Context, f: impl FnOnce(&mut agent::Session) -> T) -> T {
        let mut sessions = self.sessions.lock().unwrap();
        let s = sessions
            .entry(ctx.session().id().to_string())
            .or_insert_with(|| agent::Session::new(self.limits.clone()));
        f(s)
    }
}

static TOOLS: std::sync::OnceLock<WebTools> = std::sync::OnceLock::new();

/// Sets the web tools [`Registry::with_groups`](crate::tool::Registry::with_groups)
/// gives for [`Group::Web`](crate::tool::Group::Web) (once; later calls
/// are ignored). Without it, the group has no tools: add
/// [`WebTools::tools`] to a registry yourself.
pub fn install(tools: WebTools) {
    let _ = TOOLS.set(tools);
}

/// Installs the web tools over [`DefaultWebs`], with cloak-web's default
/// limits: what `cloak mcp` does.
#[cfg(feature = "link")]
#[cfg_attr(docsrs, doc(cfg(feature = "link")))]
pub fn install_default() {
    install(WebTools::new(
        Arc::new(DefaultWebs::new()),
        Limits::default(),
    ));
}

pub(crate) fn tools() -> Vec<Arc<dyn Tool>> {
    TOOLS.get().map(WebTools::tools).unwrap_or_default()
}

struct WebTool {
    fetch: bool,
    web: WebTools,
}

impl WebTool {
    fn spec(&self) -> ToolSpec {
        if self.fetch {
            agent::fetch_tool()
        } else {
            agent::search_tool()
        }
    }
}

/// A credential from the [broker](crate::secrets), added to a fetch hop
/// by hop: each request gets the header only if the broker binds the
/// credential to that request's host, method and agent (over HTTPS). A
/// redirect to another host goes without it; [`CredentialHook::withheld`]
/// says where.
pub struct CredentialHook {
    broker: Broker,
    name: String,
    agent: String,
    withheld: Mutex<Vec<String>>,
}

impl CredentialHook {
    /// The credential `name`, for `agent`.
    pub fn new(broker: Broker, name: &str, agent: &str) -> CredentialHook {
        CredentialHook {
            broker,
            name: name.to_string(),
            agent: agent.to_string(),
            withheld: Mutex::default(),
        }
    }

    /// Whether it may be sent with a `method` request to `url`, and why
    /// not: for checking the first request before anything is sent.
    pub fn check(&self, method: &str, url: &reqwest::Url) -> Result<(), String> {
        self.broker
            .authorize(&self.name, &self.agent, method, url)
            .map(drop)
    }

    /// The hosts it was held back from.
    pub fn withheld(&self) -> Vec<String> {
        self.withheld.lock().unwrap().clone()
    }
}

impl cloak_web::RequestHook for CredentialHook {
    fn headers(&self, method: &str, url: &reqwest::Url) -> Vec<(String, String)> {
        match self.broker.authorize(&self.name, &self.agent, method, url) {
            Ok(h) => vec![(h.name.clone(), h.value.to_string())],
            Err(_) => {
                let host = url.host_str().unwrap_or("").to_string();
                let mut w = self.withheld.lock().unwrap();
                if !w.contains(&host) {
                    w.push(host);
                }
                Vec::new()
            }
        }
    }
}

/// A fetch's hook: the egress policy's check of each hop before it's
/// sent, and the credential, if one was named.
struct Guarded<'a> {
    credential: Option<&'a CredentialHook>,
    egress: &'a crate::egress::Egress,
    route: &'a Route,
    /// Why a hop was refused, if one was.
    refused: Mutex<Option<String>>,
}

impl cloak_web::RequestHook for Guarded<'_> {
    fn headers(&self, method: &str, url: &reqwest::Url) -> Vec<(String, String)> {
        self.credential
            .map(|c| c.headers(method, url))
            .unwrap_or_default()
    }

    fn allow(&self, _method: &str, url: &reqwest::Url) -> Result<(), String> {
        let host = host_of(url.as_str());
        self.egress
            .check_host(&host, self.route)
            .inspect_err(|why| {
                *self.refused.lock().unwrap() =
                    Some(format!("redirected to {host}, which isn't allowed: {why}"));
            })
    }
}

/// The `auth` argument (a credential's name), taken out of a fetch's
/// arguments (cloak-web's own don't have it).
fn take_auth(args: &mut Value) -> Result<Option<String>, Error> {
    match args.as_object_mut().and_then(|o| o.remove("auth")) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) if !s.trim().is_empty() => Ok(Some(s.trim().to_string())),
        Some(_) => Err(Error::Invalid(
            "auth must be a credential's name (see secrets_list)".into(),
        )),
    }
}

/// The fetch tool's arguments, with `auth`.
fn fetch_schema() -> Value {
    let mut schema = agent::fetch_tool().input_schema;
    if let Some(p) = schema.get_mut("properties").and_then(Value::as_object_mut) {
        p.insert(
            "auth".into(),
            serde_json::json!({
                "type": "string",
                "description": "The name of a credential to send with the request (secrets_list shows them). It's sent only to the hosts it's for, over HTTPS, and never to a host the page redirects to. You never see its value."
            }),
        );
    }
    schema
}

/// The route asked for, or the profile's.
fn route(ctx: &Context, country: Option<String>, tor: bool) -> Result<Route, Error> {
    let egress = ctx.egress();
    let route = if tor {
        Route::Tor
    } else if let Some(c) = country {
        Route::Vpn {
            country: Some(c.to_ascii_lowercase()),
        }
    } else {
        return Ok(egress.route());
    };
    if !egress.allows_route(&route) {
        let agent = egress.agent();
        return Err(Error::Denied(format!(
            "the route `{route}` isn't allowed for the agent `{agent}` (its routes: {}); leave out country and tor to use those",
            egress.profile().routes.join(", ")
        )));
    }
    Ok(route)
}

fn host_of(url: &str) -> String {
    reqwest::Url::parse(url)
        .ok()
        .and_then(|u| {
            u.host_str()
                .map(|h| h.trim_end_matches('.').to_ascii_lowercase())
        })
        .unwrap_or_default()
}

impl WebTool {
    async fn fetch(
        &self,
        mut args: Value,
        ctx: &Context,
    ) -> Result<(Value, Option<String>), Error> {
        let auth = take_auth(&mut args)?;
        let request: FetchRequest = serde_json::from_value(args)
            .map_err(|e| Error::Invalid(format!("bad arguments: {e}")))?;
        let r = request.route();
        let route = route(ctx, r.country, r.tor)?;
        let hook = match &auth {
            None => None,
            Some(name) => {
                let broker = Broker::load(ctx.egress().dir()).map_err(Error::Failed)?;
                let hook = CredentialHook::new(broker, name, ctx.egress().agent());
                let url = reqwest::Url::parse(&request.url)
                    .map_err(|e| Error::Invalid(format!("{}: {e}", request.url)))?;
                hook.check("GET", &url).map_err(Error::Denied)?;
                Some(hook)
            }
        };
        let mut options = self
            .web
            .with_session(ctx, |s| {
                s.check_fetch(&request.url)
                    .map(|()| request.options(s.limits()))
            })
            .map_err(Error::Denied)?;
        let mut permit = ctx
            .egress()
            .authorize(
                &Request::new("web_fetch", "GET", &request.url, route.clone()),
                ctx.confirmer(),
            )
            .await?;
        if let Some(left) = permit.bytes_left() {
            let left = usize::try_from(left).unwrap_or(usize::MAX).max(1);
            options.max_body = Some(options.max_body.map_or(left, |m| m.min(left)));
        }
        let web = match self.web.source.web(&route).await {
            Ok(w) => w,
            Err(e) => {
                permit.fail(0, &e);
                return Err(Error::Failed(e));
            }
        };
        ctx.progress(0.0, None, Some("fetching"));
        // Each redirect is checked before it's followed: a host the
        // profile denies is never sent a request.
        let guard = Guarded {
            credential: hook.as_ref(),
            egress: ctx.egress(),
            route: &route,
            refused: Mutex::new(None),
        };
        let fetched = web.fetch_with(&request.url, &options, &guard).await;
        let refused = guard.refused;
        let mut page = match fetched {
            Ok(p) => p,
            Err(e) => {
                if let Some(why) = refused.into_inner().unwrap() {
                    permit.fail(0, &why);
                    return Err(Error::Denied(why));
                }
                permit.fail(0, &e.to_string());
                return Err(Error::Failed(e.to_string()));
            }
        };
        permit.set_exit(&page.exit.to_string());
        // Where it was redirected must be allowed as well.
        for hop in page
            .redirects
            .iter()
            .skip(1)
            .chain(std::iter::once(&page.final_url))
        {
            let host = host_of(hop);
            if let Err(why) = ctx.egress().check_host(&host, &route) {
                let why = format!("redirected to {host}, which isn't allowed: {why}");
                permit.fail(page.bytes as u64, &why);
                return Err(Error::Denied(why));
            }
        }
        if let (Some(h), Some(name)) = (&hook, &auth) {
            for host in h.withheld() {
                page.notes.push(format!(
                    "the credential `{name}` wasn't sent to {host}, which it isn't for"
                ));
            }
        }
        self.web
            .with_session(ctx, |s| s.record_page(&mut page, request.include_links));
        ctx.session().taint(&page.final_url);
        permit.finish(page.bytes as u64);
        let text = agent::page_text(&page);
        // A public page's words are the outside's already: sending them
        // back out leaks nothing. Not a page fetched with a credential
        // (it may be private), nor words of the URL it was asked for.
        if auth.is_none() {
            ctx.session().note_read(&text, &request.url);
        }
        let value = serde_json::to_value(&page).map_err(|e| Error::Failed(e.to_string()))?;
        Ok((value, Some(text)))
    }

    async fn search(&self, args: Value, ctx: &Context) -> Result<(Value, Option<String>), Error> {
        let request: SearchRequest = serde_json::from_value(args)
            .map_err(|e| Error::Invalid(format!("bad arguments: {e}")))?;
        let r = request.route();
        let route = route(ctx, r.country, r.tor)?;
        let options = self
            .web
            .with_session(ctx, |s| {
                s.check_search().map(|()| request.options(s.limits()))
            })
            .map_err(Error::Denied)?;
        let mut permit = ctx
            .egress()
            .authorize_other(
                "web_search",
                "SEARCH",
                "search engines",
                &route,
                &request.query,
                ctx.confirmer(),
            )
            .await?;
        let web = match self.web.source.web(&route).await {
            Ok(w) => w,
            Err(e) => {
                permit.fail(0, &e);
                return Err(Error::Failed(e));
            }
        };
        ctx.progress(0.0, None, Some("searching"));
        let progress = |p: cloak_web::SearchProgress| {
            let text = format!("searching · {} of {} answered", p.answered, p.asked);
            ctx.progress(p.answered as f64, Some(p.asked as f64), Some(&text));
        };
        let found = match web.search_with_progress(&options, &progress).await {
            Ok(f) => f,
            Err(e) => {
                permit.fail(0, &e.to_string());
                return Err(Error::Failed(e.to_string()));
            }
        };
        permit.set_exit(web.network().name());
        self.web.with_session(ctx, |s| s.record_search(&found));
        ctx.session()
            .taint(&format!("web search: {}", request.query));
        let value = serde_json::to_value(&found).map_err(|e| Error::Failed(e.to_string()))?;
        let text = agent::search_text(&found);
        ctx.session().note_read(&text, &request.query);
        permit.finish(text.len() as u64);
        Ok((value, Some(text)))
    }
}

impl Tool for WebTool {
    fn name(&self) -> &str {
        if self.fetch {
            "web_fetch"
        } else {
            "web_search"
        }
    }
    fn title(&self) -> &str {
        self.spec().title
    }
    fn description(&self) -> &str {
        self.spec().description
    }
    fn input_schema(&self) -> Value {
        if self.fetch {
            fetch_schema()
        } else {
            self.spec().input_schema
        }
    }
    fn output_schema(&self) -> Option<Value> {
        Some(self.spec().output_schema)
    }
    fn annotations(&self) -> Annotations {
        Annotations {
            read_only: true,
            destructive: false,
            idempotent: false,
            open_world: true,
        }
    }
    fn call<'a>(&'a self, args: Value, ctx: &'a Context) -> BoxFuture<'a, Result<Value, Error>> {
        Box::pin(async move { self.call_with_text(args, ctx).await.map(|(v, _)| v) })
    }
    fn call_with_text<'a>(
        &'a self,
        args: Value,
        ctx: &'a Context,
    ) -> BoxFuture<'a, Result<(Value, Option<String>), Error>> {
        Box::pin(async move {
            if self.fetch {
                self.fetch(args, ctx).await
            } else {
                self.search(args, ctx).await
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use cloak_web::RequestHook;

    use super::*;
    use crate::Session;
    use crate::egress::{Egress, Profile};
    use crate::secrets::{NewSecret, Scrubber};

    fn url(u: &str) -> reqwest::Url {
        reqwest::Url::parse(u).unwrap()
    }

    fn broker(dir: &std::path::Path) -> Broker {
        let mut b = Broker::load(dir).unwrap();
        b.add(
            NewSecret::new("gh", ["=api.github.com"]).prefix("Bearer "),
            "ghp_supersecret1",
        )
        .unwrap();
        b.add(
            NewSecret::new("poster", ["api.github.com"]).methods(["POST"]),
            "post-only-secret",
        )
        .unwrap();
        b
    }

    #[test]
    fn credentials_go_only_where_they_belong() {
        let dir = crate::store::test_dir("web-hook");
        let hook = CredentialHook::new(broker(&dir), "gh", "coder");
        // The host it's for.
        let h = hook.headers("GET", &url("https://api.github.com/user"));
        assert_eq!(h.len(), 1);
        assert_eq!(h[0].0, "Authorization");
        assert_eq!(h[0].1, "Bearer ghp_supersecret1");
        // A redirect elsewhere, plain HTTP, another method: nothing.
        assert!(
            hook.headers("GET", &url("https://evil.example/"))
                .is_empty()
        );
        assert!(
            hook.headers("GET", &url("http://api.github.com/"))
                .is_empty()
        );
        assert!(
            hook.headers("POST", &url("https://api.github.com/"))
                .is_empty()
        );
        assert!(
            hook.headers("GET", &url("https://x.api.github.com/"))
                .is_empty()
        );
        assert_eq!(
            hook.withheld(),
            ["evil.example", "api.github.com", "x.api.github.com"]
        );
        // A credential for POST only can't be used to fetch.
        let poster = CredentialHook::new(broker(&dir), "poster", "coder");
        let e = poster
            .check("GET", &url("https://api.github.com/"))
            .unwrap_err();
        assert!(e.contains("only for POST"), "{e}");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn fetches_name_credentials() {
        let dir = crate::store::test_dir("web-auth");
        drop(broker(&dir));
        let egress = Egress::with_profile(
            &dir,
            Arc::new(Session::new("coder")),
            Profile::default(),
            Scrubber::default(),
        );
        let ctx = Context::new(egress);
        let web = Web::new(cloak_web::Network::LocalOnly);
        let tools = WebTools::new(Arc::new(web), Limits::default()).tools();
        let fetch = tools.iter().find(|t| t.name() == "web_fetch").unwrap();
        assert!(fetch.input_schema()["properties"]["auth"].is_object());
        // Refused before anything is sent: wrong method, wrong host,
        // unknown name.
        for (args, want) in [
            (
                serde_json::json!({"url": "https://api.github.com/x", "auth": "poster"}),
                "only for POST",
            ),
            (
                serde_json::json!({"url": "https://evil.example/", "auth": "gh"}),
                "isn't for evil.example",
            ),
            (
                serde_json::json!({"url": "https://api.github.com/", "auth": "nope"}),
                "no credential",
            ),
        ] {
            let e = fetch.call(args, &ctx).await.unwrap_err();
            assert!(matches!(e, Error::Denied(_)), "{e:?}");
            assert!(e.message().contains(want), "{e}");
        }
        let e = fetch
            .call(
                serde_json::json!({"url": "https://api.github.com/", "auth": 5}),
                &ctx,
            )
            .await
            .unwrap_err();
        assert!(matches!(e, Error::Invalid(_)), "{e:?}");
        assert_eq!(ctx.session().usage().requests, 0);
        std::fs::remove_dir_all(&dir).ok();
    }
}
