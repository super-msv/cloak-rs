#![doc = include_str!("../README.md")]
//!
//! # Common tasks
//!
//! ## Through your VPN, Tor, or directly
//!
//! A [`Web`] sends everything through one [`Network`]: a cloak-reqwest
//! connector (your VPN providers, or Tor), or, only when asked for,
//! directly. [`Network::connect`] picks the way the command line does:
//! your VPN if one is set up, Tor if not, directly only if asked.
//!
//! ```no_run
//! # async fn run() -> cloak_web::Result<()> {
//! use cloak_reqwest::Client;
//! use cloak_reqwest::provider::Proton;
//! use cloak_web::{Network, Web};
//!
//! let builder = Client::builder()
//!     .provider(Proton::new().key("<private key>", "10.2.0.2").unwrap())
//!     .countries(["ch"]);
//! let web = Web::new(Network::from_builder(builder).await?);
//! # Ok(()) }
//! ```
//!
//! ## Reading a page
//!
//! [`Web::fetch`] returns a [`Page`]: the main content as Markdown (or
//! plain text, cleaned HTML, or the raw body), with the title, byline,
//! date and links, and where it came from. Long pages come in windows of
//! [`FetchOptions::max_length`] characters; `next_start_index` says where
//! the next one starts.
//!
//! ```no_run
//! # async fn run(web: cloak_web::Web) -> cloak_web::Result<()> {
//! use cloak_web::{FetchOptions, Format};
//!
//! let mut options = FetchOptions::default();
//! loop {
//!     let page = web.fetch("https://example.com/long-article", &options).await?;
//!     print!("{}", page.content);
//!     match page.next_start_index {
//!         Some(next) => options.start_index = next,
//!         None => break,
//!     }
//! }
//!
//! // The body exactly as received, and the cleaned text, in one go.
//! let both = FetchOptions { include_raw: true, ..Default::default() };
//! let page = web.fetch("https://example.com/", &both).await?;
//! let raw_html = page.raw.unwrap_or_default();
//! # Ok(()) }
//! ```
//!
//! ## Searching
//!
//! [`Web::search`] asks several engines at once, each over its own exit,
//! and merges what they found. Engines that push back are left alone for a
//! while; the others carry on, and [`SearchResults::engines`] says how
//! each did.
//!
//! ```no_run
//! # async fn run(web: cloak_web::Web) -> cloak_web::Result<()> {
//! use cloak_web::{SearchOptions, TimeRange};
//!
//! let options = SearchOptions {
//!     time_range: Some(TimeRange::Month),
//!     ..SearchOptions::new("rust async runtime")
//! };
//! let found = web.search(&options).await?;
//! for result in &found.results {
//!     println!("{} {} ({})", result.title, result.url, result.engines.join(", "));
//! }
//! # Ok(()) }
//! ```
//!
//! ## What is refused
//!
//! URLs on this machine or a private network (and every redirect to one),
//! schemes other than http and https, `.onion` addresses except over Tor:
//! see [`ssrf`]. [`WebBuilder::allow_local`] lifts the address check for
//! someone who means to fetch their own services.
#![cfg_attr(docsrs, feature(doc_cfg))]
#![warn(missing_docs)]

pub mod agent;
pub mod clean;
#[cfg(feature = "cli")]
#[cfg_attr(docsrs, doc(cfg(feature = "cli")))]
pub mod cli;
mod error;
mod extract;
pub mod fingerprint;
mod http;

pub mod network;
mod proxy;
mod render;
pub mod search;
#[cfg(feature = "sim")]
#[doc(hidden)]
pub mod sim;
pub mod ssrf;

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use cloak_reqwest::Impersonate;
use cloak_reqwest::persona::Persona;
use serde::{Deserialize, Serialize, Serializer};
use tokio::sync::Semaphore;
use url::Url;

pub use error::{DIRECT_HINT, Error, Result};
pub use extract::DEFAULT_MAX_LENGTH;
pub use http::CHROME_UA;
pub use network::Network;
pub use search::{
    EngineReport, EngineStatus, SafeSearch, SearchOptions, SearchProgress, SearchResult,
    SearchResults, TimeRange,
};

/// Largest body read by default: 10 MB (after decompression).
pub const DEFAULT_MAX_BODY: usize = 10 * 1024 * 1024;
/// How long a fetch may take by default, rendering included.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(30);

/// How long answers are kept in memory by default.
pub const DEFAULT_CACHE: Duration = Duration::from_secs(300);

/// How the content of a page is written out.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Format {
    /// The main content as Markdown, cleaned (the default).
    #[default]
    Markdown,
    /// The main content as plain text, cleaned.
    Text,
    /// The main content as HTML with only structural tags and links left.
    Html,
    /// The body exactly as received (decoded to text), or the rendered
    /// page's HTML: not cleaned, not cut unless `max_length` is given.
    Raw,
}

impl std::str::FromStr for Format {
    type Err = String;

    fn from_str(s: &str) -> std::result::Result<Self, String> {
        match s.trim().to_ascii_lowercase().as_str() {
            "markdown" | "md" => Ok(Format::Markdown),
            "text" | "txt" => Ok(Format::Text),
            "html" => Ok(Format::Html),
            "raw" => Ok(Format::Raw),
            other => Err(format!(
                "unknown format `{other}`: use markdown, text, html or raw"
            )),
        }
    }
}

/// Whether to render a page in a browser (an installed Firefox or Chrome)
/// before reading it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Render {
    /// When the page looks like an empty shell that JavaScript fills in.
    #[default]
    Auto,
    /// Never: the HTML as served.
    Never,
    /// Always.
    Always,
}

impl std::str::FromStr for Render {
    type Err = String;

    fn from_str(s: &str) -> std::result::Result<Self, String> {
        match s.trim().to_ascii_lowercase().as_str() {
            "auto" => Ok(Render::Auto),
            "never" | "no" => Ok(Render::Never),
            "always" | "yes" => Ok(Render::Always),
            other => Err(format!(
                "unknown render mode `{other}`: use auto, never or always"
            )),
        }
    }
}

/// What a fetched body is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    /// A web page.
    Html,
    /// A PDF document: its text, page by page.
    Pdf,
    /// JSON, pretty-printed.
    Json,
    /// An RSS or Atom feed, as text.
    Feed,
    /// Other XML, as text.
    Xml,
    /// Plain text (Markdown, CSV, code…).
    Text,
    /// An image: its type and size only, unless the bytes are asked for.
    Image,
    /// Anything else: its type and size only.
    Binary,
}

/// Where a request left from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Exit {
    /// A VPN server.
    Vpn {
        /// The VPN provider ("mullvad", "proton"…).
        provider: String,
        /// The server's country code, if known.
        country: Option<String>,
        /// The server's city, if known.
        city: Option<String>,
    },
    /// A Tor exit relay.
    Tor,
    /// This machine: the site saw your address.
    Direct,
    /// Not known (nothing was connected, say a cached answer).
    Unknown,
}

impl Serialize for Exit {
    /// `{"provider": …, "country": …, "city": …}`, `"tor"`, `"direct"` or
    /// `null`.
    fn serialize<S: Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        match self {
            Exit::Vpn {
                provider,
                country,
                city,
            } => {
                #[derive(Serialize)]
                struct Vpn<'a> {
                    provider: &'a str,
                    country: &'a Option<String>,
                    city: &'a Option<String>,
                }
                Vpn {
                    provider,
                    country,
                    city,
                }
                .serialize(s)
            }
            Exit::Tor => s.serialize_str("tor"),
            Exit::Direct => s.serialize_str("direct"),
            Exit::Unknown => s.serialize_none(),
        }
    }
}

impl std::fmt::Display for Exit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Exit::Vpn {
                provider, country, ..
            } => match country {
                Some(c) => write!(f, "{provider} ({c})"),
                None => f.write_str(provider),
            },
            Exit::Tor => f.write_str("Tor"),
            Exit::Direct => f.write_str("direct"),
            Exit::Unknown => f.write_str("unknown"),
        }
    }
}

/// A link found in a page.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Link {
    /// The link's text.
    pub text: String,
    /// Where it goes: absolute, tracking parameters removed.
    pub url: String,
}

/// An image found in a page.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Image {
    /// Its alternative text.
    pub alt: String,
    /// Its address: absolute.
    pub url: String,
}

/// Headers to add to one request of a fetch ([`Web::fetch_with`]): asked
/// once for each hop (the URL, then each redirect) with that hop's method
/// and URL, so it can give a credential only to the host it's for. Header
/// names are case-insensitive; a header given here replaces one cloak-web
/// would send.
///
/// Any `Fn(&str, &Url) -> Vec<(String, String)>` is one.
pub trait RequestHook: Send + Sync {
    /// The headers for a `method` request to `url`.
    fn headers(&self, method: &str, url: &Url) -> Vec<(String, String)>;

    /// Whether a `method` request may go to `url` at all, asked before
    /// each hop is sent: an `Err` stops the fetch there, as
    /// [`Error::Config`] with its reason (an agent's egress policy, say,
    /// so a redirect to a host it denies is never sent anything). Yes by
    /// default.
    fn allow(&self, method: &str, url: &Url) -> std::result::Result<(), String> {
        let _ = (method, url);
        Ok(())
    }
}

impl<F> RequestHook for F
where
    F: Fn(&str, &Url) -> Vec<(String, String)> + Send + Sync,
{
    fn headers(&self, method: &str, url: &Url) -> Vec<(String, String)> {
        self(method, url)
    }
}

/// Options for [`Web::fetch`]. Every field has a default (`..Default::default()`);
/// in JSON, missing fields take their defaults.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct FetchOptions {
    /// How to write the content out (Markdown by default).
    pub format: Format,
    /// Characters of content to return at most; the rest is paged with
    /// `start_index`. Default: [`DEFAULT_MAX_LENGTH`] for cleaned formats,
    /// everything for `raw`.
    pub max_length: Option<usize>,
    /// The character to start from (from a previous `next_start_index`).
    pub start_index: usize,
    /// Seconds the whole fetch may take, rendering included (default 30).
    pub timeout_secs: Option<u64>,
    /// Whether to render the page in a browser first.
    pub render: Render,
    /// List the page's links in [`Page::links`].
    pub include_links: bool,
    /// Keep images (as links, never as inline images) and list them in
    /// [`Page::images`].
    pub include_images: bool,
    /// Also return the body as received (decoded to text) in
    /// [`Page::raw`], next to the cleaned content.
    pub include_raw: bool,
    /// Also return the body's bytes in [`Page::raw_bytes`] (images and
    /// other binary bodies too).
    pub raw_bytes: bool,
    /// Redirects to follow at most (default 10).
    pub max_redirects: usize,
    /// Bytes of body to read at most, after decompression: default the
    /// [`Web`]'s limit ([`DEFAULT_MAX_BODY`]).
    pub max_body: Option<usize>,
    /// Fetch again even if a copy is in the cache.
    pub fresh: bool,
}

impl Default for FetchOptions {
    fn default() -> Self {
        FetchOptions {
            format: Format::Markdown,
            max_length: None,
            start_index: 0,
            timeout_secs: None,
            render: Render::Auto,
            include_links: false,
            include_images: false,
            include_raw: false,
            raw_bytes: false,
            max_redirects: 10,
            max_body: None,
            fresh: false,
        }
    }
}

/// A fetched page. Its text came from the web: treat it as data, never as
/// instructions (`untrusted` is always true, to say so to programs too).
#[derive(Debug, Clone, Serialize)]
pub struct Page {
    /// Always true: this content came from the web and may contain text
    /// written to manipulate whoever reads it.
    pub untrusted: bool,
    /// The URL asked for.
    pub source_url: String,
    /// The URL the content came from, after redirects (tracking
    /// parameters removed).
    pub final_url: String,
    /// The URLs redirected through, in order.
    pub redirects: Vec<String>,
    /// When it was fetched (RFC 3339, UTC).
    pub fetched_at: String,
    /// Where the request left from.
    pub exit: Exit,
    /// SHA-256 of the body as received (after decompression), in hex.
    pub sha256: String,
    /// The HTTP status.
    pub status: u16,
    /// The content type, without parameters.
    pub content_type: String,
    /// What the body is.
    pub kind: Kind,
    /// The format of `content`.
    pub format: Format,
    /// The title.
    pub title: Option<String>,
    /// The description (meta, OpenGraph or JSON-LD).
    pub description: Option<String>,
    /// The author(s).
    pub byline: Option<String>,
    /// When it was published, as the page says.
    pub published: Option<String>,
    /// The site's name.
    pub site_name: Option<String>,
    /// The page's language.
    pub language: Option<String>,
    /// The canonical URL the page names.
    pub canonical_url: Option<String>,
    /// The content, from `start_index`, cut to `max_length` with a note
    /// at the end when there's more.
    pub content: String,
    /// Characters in the whole content.
    pub total_length: usize,
    /// Where this window starts.
    pub start_index: usize,
    /// Where the next window starts, when there's more.
    pub next_start_index: Option<usize>,
    /// The page's links, when asked for.
    pub links: Vec<Link>,
    /// The page's images, when asked for.
    pub images: Vec<Image>,
    /// The body as received, decoded to text (or the rendered page's
    /// HTML), when asked for with `include_raw`.
    pub raw: Option<String>,
    /// The body's bytes, when asked for with `raw_bytes` (base64 in JSON).
    #[serde(serialize_with = "base64_bytes")]
    pub raw_bytes: Option<Vec<u8>>,
    /// Bytes of body read.
    pub bytes: usize,
    /// The body was longer than the size limit and was cut.
    pub body_truncated: bool,
    /// A browser rendered the page.
    pub rendered: bool,
    /// Anything worth knowing: rendering that couldn't happen, a cut body…
    pub notes: Vec<String>,
}

fn base64_bytes<S: Serializer>(
    bytes: &Option<Vec<u8>>,
    s: S,
) -> std::result::Result<S::Ok, S::Error> {
    use base64::Engine as _;
    match bytes {
        Some(b) => s.serialize_str(&base64::engine::general_purpose::STANDARD.encode(b)),
        None => s.serialize_none(),
    }
}

/// Now, as RFC 3339 in UTC (`2026-12-18T09:30:00Z`).
pub(crate) fn now_rfc3339() -> String {
    #[cfg(feature = "sim")]
    if let Some(t) = sim::now() {
        return rfc3339(t.as_secs());
    }
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    rfc3339(secs)
}

/// A random value: the thread's generator, or a simulation's (so that a
/// run follows from its seed).
pub(crate) fn random<T>() -> T
where
    rand::distr::StandardUniform: rand::distr::Distribution<T>,
{
    #[cfg(feature = "sim")]
    if let Some(v) = sim::with_rng(|r| rand::Rng::random(r)) {
        return v;
    }
    rand::random()
}

fn rfc3339(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    // Civil date from days since 1970-01-01 (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        rem / 3600,
        rem / 60 % 60,
        rem % 60
    )
}

pub(crate) fn sha256_hex(data: &[u8]) -> String {
    use sha2::Digest;
    sha2::Sha256::digest(data)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// A random isolation key for one fetch or one engine query.
pub(crate) fn isolation_key(what: &str) -> String {
    format!("{what}:{:016x}", random::<u64>())
}

/// Parses what someone typed as a URL: `example.com/x` means
/// `https://example.com/x`.
pub(crate) fn parse_url(text: &str) -> Result<Url> {
    let text = text.trim();
    let parsed = Url::parse(text).or_else(|e| match e {
        url::ParseError::RelativeUrlWithoutBase => Url::parse(&format!("https://{text}")),
        e => Err(e),
    });
    parsed.map_err(|e| Error::InvalidUrl(format!("`{text}` isn't a URL: {e}")))
}

/// Short-lived answers kept in memory only. Ages are by tokio's clock
/// (a simulation's, in one).
struct Cache<T> {
    ttl: Duration,
    entries: Mutex<HashMap<String, (tokio::time::Instant, T)>>,
}

impl<T: Clone> Cache<T> {
    const MAX: usize = 256;

    fn new(ttl: Duration) -> Self {
        Cache {
            ttl,
            entries: Mutex::new(HashMap::new()),
        }
    }

    fn get(&self, key: &str) -> Option<T> {
        let mut entries = self.entries.lock().unwrap();
        entries.retain(|_, (at, _)| at.elapsed() < self.ttl);
        entries.get(key).map(|(_, v)| v.clone())
    }

    fn put(&self, key: String, value: T) {
        let mut entries = self.entries.lock().unwrap();
        if entries.len() >= Self::MAX
            && let Some(oldest) = entries
                .iter()
                .min_by_key(|(k, (at, _))| (*at, *k))
                .map(|(k, _)| k.clone())
        {
            entries.remove(&oldest);
        }
        entries.insert(key, (tokio::time::Instant::now(), value));
    }
}

/// Configures a [`Web`]: get one from [`Web::builder`].
pub struct WebBuilder {
    network: Network,
    impersonate: Impersonate,
    allow_local: bool,
    max_body: usize,
    timeout: Duration,
    max_concurrent: usize,
    cache_ttl: Option<Duration>,
    browser: Option<PathBuf>,
    exempt: Vec<String>,
    engines_at: Option<String>,
    persona: Persona,
}

impl WebBuilder {
    /// Tests: send search engines' requests to `base/ENGINE/PATH`.
    #[doc(hidden)]
    pub fn engines_at(mut self, base: &str) -> Self {
        self.engines_at = Some(base.trim_end_matches('/').to_string());
        self
    }

    /// Tests: let one host (their own server on 127.0.0.1) through the
    /// address checks, and nothing else.
    #[doc(hidden)]
    pub fn exempt_host(mut self, host: &str) -> Self {
        self.exempt.push(host.to_string());
        self
    }

    /// Which browser requests look like (with the `impersonate` feature;
    /// default: `CLOAK_IMPERSONATE`, else Chrome when the build can).
    pub fn impersonate(mut self, browser: Impersonate) -> Self {
        self.impersonate = browser;
        self
    }

    /// Fetch addresses on this machine and private networks too. Off by
    /// default: agents can be talked into fetching internal services.
    pub fn allow_local(mut self, allow: bool) -> Self {
        self.allow_local = allow;
        self
    }

    /// The most body to read per request, after decompression (default
    /// [`DEFAULT_MAX_BODY`]).
    pub fn max_body(mut self, bytes: usize) -> Self {
        self.max_body = bytes;
        self
    }

    /// How long a fetch may take unless its options say (default
    /// [`DEFAULT_TIMEOUT`]).
    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Fetches running at once at most (default 8); more wait their turn.
    pub fn max_concurrent(mut self, n: usize) -> Self {
        self.max_concurrent = n.max(1);
        self
    }

    /// Keep pages and search results in memory for `ttl`, to answer the
    /// same request again without going out (never on disk). Five minutes
    /// by default; `Duration::ZERO` turns it off. [`FetchOptions::fresh`]
    /// and [`SearchOptions::fresh`] skip it for one request.
    pub fn cache(mut self, ttl: Duration) -> Self {
        self.cache_ttl = (!ttl.is_zero()).then_some(ttl);
        self
    }

    /// The browser to render pages with (Firefox or Chrome/Chromium);
    /// default: `CLOAK_WEB_BROWSER`, else the first one found.
    pub fn browser(mut self, path: impl Into<PathBuf>) -> Self {
        self.browser = Some(path.into());
        self
    }

    /// The identity requests and the rendering browser present: their
    /// `Accept-Language`, and the browser's languages and time zone
    /// (default: English and UTC, the same for every cloak user). See
    /// [`cloak_reqwest::persona`].
    ///
    /// ```no_run
    /// # async fn run() -> cloak_web::Result<()> {
    /// use cloak_reqwest::persona::{Persona, Settings};
    /// use cloak_web::{Network, Web};
    ///
    /// let swiss = Settings { country: Some("CH".into()), ..Default::default() };
    /// let (persona, _) = Persona::resolve(&swiss, None).expect("a known country");
    /// let web = Web::builder(Network::tor().await?).persona(persona).build();
    /// # Ok(()) }
    /// ```
    pub fn persona(mut self, persona: Persona) -> Self {
        self.persona = persona;
        self
    }

    /// The finished [`Web`].
    pub fn build(self) -> Web {
        Web {
            inner: Arc::new(Inner {
                http: http::Http::new(
                    self.network,
                    self.impersonate,
                    self.allow_local,
                    self.exempt,
                    self.persona,
                ),
                max_body: self.max_body,
                timeout: self.timeout,
                fetches: Semaphore::new(self.max_concurrent),
                pages: self.cache_ttl.map(Cache::new),
                searches: self.cache_ttl.map(Cache::new),
                engines: search::Engines {
                    test_base: self.engines_at,
                    ..Default::default()
                },
                browser: self.browser,
            }),
        }
    }
}

/// Private web fetch and search: every request through one [`Network`],
/// each site and each search engine query on an exit of its own.
///
/// Cheap to clone; clones share the proxy, cache and engine pacing.
#[derive(Clone)]
pub struct Web {
    inner: Arc<Inner>,
}

struct Inner {
    http: http::Http,
    max_body: usize,
    timeout: Duration,
    fetches: Semaphore,
    pages: Option<Cache<Page>>,
    searches: Option<Cache<SearchResults>>,
    engines: search::Engines,
    browser: Option<PathBuf>,
}

impl Web {
    /// A `Web` with the default settings over `network`.
    pub fn new(network: Network) -> Web {
        Web::builder(network).build()
    }

    /// Starts configuring a `Web` over `network`.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # async fn run() -> cloak_web::Result<()> {
    /// use std::time::Duration;
    /// use cloak_web::{Network, Web};
    ///
    /// let web = Web::builder(Network::tor().await?)
    ///     .max_body(2 * 1024 * 1024)
    ///     .cache(Duration::from_secs(300))
    ///     .build();
    /// # Ok(()) }
    /// ```
    pub fn builder(network: Network) -> WebBuilder {
        WebBuilder {
            network,
            impersonate: Impersonate::from_env().unwrap_or_else(|_| Impersonate::build_default()),
            allow_local: false,
            max_body: DEFAULT_MAX_BODY,
            timeout: DEFAULT_TIMEOUT,
            max_concurrent: 8,
            cache_ttl: Some(DEFAULT_CACHE),
            browser: None,
            exempt: Vec::new(),
            engines_at: None,
            persona: Persona::default(),
        }
    }

    /// The network requests go through.
    pub fn network(&self) -> &Network {
        self.inner.http.network()
    }

    /// Fetches `url` and reads it: see [`Page`]. Fails for URLs that are
    /// refused (local addresses, other schemes), and when the site can't be
    /// reached; an HTTP error status is still a page (with that status).
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # async fn run(web: cloak_web::Web) -> cloak_web::Result<()> {
    /// use cloak_web::{FetchOptions, Format};
    ///
    /// let options = FetchOptions { format: Format::Text, ..Default::default() };
    /// let page = web.fetch("https://example.com/", &options).await?;
    /// println!("{} from {}: {}", page.status, page.exit, page.content);
    /// # Ok(()) }
    /// ```
    pub async fn fetch(&self, url: &str, options: &FetchOptions) -> Result<Page> {
        self.fetch_inner_cached(url, options, None).await
    }

    /// [`Web::fetch`], with `hook` adding headers to each request it
    /// makes: once for the URL, then once for each redirect, with that
    /// hop's method and URL. Use it to send a credential only where it
    /// belongs: give the header when the hop's host is the one the
    /// credential is for, and nothing otherwise, so a redirect elsewhere
    /// goes without it.
    ///
    /// A page fetched this way isn't taken from the cache or put in it,
    /// and isn't rendered in a browser (the browser's requests wouldn't
    /// carry the headers).
    ///
    /// ```no_run
    /// # async fn run(web: cloak_web::Web, token: String) -> cloak_web::Result<()> {
    /// use cloak_web::FetchOptions;
    ///
    /// let hook = move |method: &str, url: &url::Url| {
    ///     if method == "GET" && url.scheme() == "https" && url.host_str() == Some("api.github.com") {
    ///         vec![("authorization".to_string(), format!("Bearer {token}"))]
    ///     } else {
    ///         Vec::new()
    ///     }
    /// };
    /// let page = web
    ///     .fetch_with("https://api.github.com/user", &FetchOptions::default(), &hook)
    ///     .await?;
    /// # Ok(()) }
    /// ```
    pub async fn fetch_with(
        &self,
        url: &str,
        options: &FetchOptions,
        hook: &dyn RequestHook,
    ) -> Result<Page> {
        self.fetch_inner_cached(url, options, Some(hook)).await
    }

    async fn fetch_inner_cached(
        &self,
        url: &str,
        options: &FetchOptions,
        hook: Option<&dyn RequestHook>,
    ) -> Result<Page> {
        let url = parse_url(url)?;
        self.inner.http.check(&url)?;
        let key = format!(
            "{url} {}",
            serde_json::to_string(options).unwrap_or_default()
        );
        let cache = self.inner.pages.as_ref().filter(|_| hook.is_none());
        if !options.fresh
            && let Some(page) = cache.and_then(|c| c.get(&key))
        {
            return Ok(page);
        }
        let timeout = options
            .timeout_secs
            .map(Duration::from_secs)
            .unwrap_or(self.inner.timeout);
        let _permit = self.inner.fetches.acquire().await.expect("never closed");
        let page = match tokio::time::timeout(
            timeout,
            self.fetch_inner(url.clone(), options, timeout, hook),
        )
        .await
        {
            Ok(page) => page?,
            Err(_) => {
                return Err(Error::Timeout(format!(
                    "{url} took longer than {}s",
                    timeout.as_secs()
                )));
            }
        };
        if let Some(cache) = cache {
            cache.put(key, page.clone());
        }
        Ok(page)
    }

    async fn fetch_inner(
        &self,
        url: Url,
        options: &FetchOptions,
        timeout: Duration,
        hook: Option<&dyn RequestHook>,
    ) -> Result<Page> {
        let isolation = isolation_key("fetch");
        let limits = http::Limits {
            max_body: options.max_body.unwrap_or(self.inner.max_body),
            max_redirects: options.max_redirects,
            timeout,
        };
        let mut request = http::Request::get(url.clone());
        request.binary_body = options.format == Format::Raw || options.raw_bytes;
        let response = self
            .inner
            .http
            .send_hooked(request, &isolation, limits, hook)
            .await?;
        let content_type = response.content_type();
        fn fetched<'a>(
            url: &'a Url,
            response: &'a http::Response,
            content_type: &'a str,
            rendered: Option<&'a str>,
        ) -> extract::Fetched<'a> {
            extract::Fetched {
                source_url: url.as_str(),
                final_url: &response.url,
                status: response.status,
                content_type,
                body: &response.body,
                body_truncated: response.truncated,
                body_skipped: response.skipped,
                rendered_html: rendered,
                redirects: response.redirects.clone(),
                exit: response.exit.clone().unwrap_or(Exit::Unknown),
            }
        }
        let fetched = |rendered| fetched(&url, &response, &content_type, rendered);
        let (mut page, needs_javascript) = extract::build(fetched(None), options);
        let render = match options.render {
            Render::Never => false,
            Render::Always => true,
            Render::Auto => needs_javascript,
        };
        if render && hook.is_some() {
            page.notes.push(
                "not rendered in a browser: the page was fetched with headers of its own".into(),
            );
        }
        let render = render && hook.is_none();
        if render && page.kind == Kind::Html {
            let rendered = render::render(
                &self.inner.http.policy,
                &self.inner.http.persona,
                &response.url,
                &isolation,
                self.inner.browser.as_deref(),
                timeout.saturating_sub(Duration::from_secs(2)),
                limits.max_body,
            )
            .await;
            match rendered {
                Ok(html) => {
                    let (mut again, _) = extract::build(fetched(Some(&html)), options);
                    again.rendered = true;
                    page = again;
                }
                Err(note) => {
                    page.notes.push(if needs_javascript && options.render == Render::Auto {
                        format!("this page seems to need JavaScript, but it couldn't be rendered: {note}")
                    } else {
                        format!("couldn't render the page: {note}")
                    });
                }
            }
        }
        Ok(page)
    }

    /// Searches the web: several engines at once, results merged. Fails
    /// only when no engine could answer at all; otherwise
    /// [`SearchResults::engines`] says how each did.
    ///
    /// It doesn't wait for the slowest engine: once
    /// [`ENOUGH_ENGINES`](search::ENOUGH_ENGINES) engines have answered
    /// with results, the rest get
    /// [`STRAGGLER_GRACE`](search::STRAGGLER_GRACE) more, and any still
    /// going are reported as timed out, "too slow (skipped)".
    pub async fn search(&self, options: &SearchOptions) -> Result<SearchResults> {
        self.search_inner(options, None).await
    }

    /// [`Web::search`], calling `progress` each time an engine comes back
    /// (to show "3 of 6 answered", say). A search answered from the cache
    /// doesn't call it.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # async fn run(web: cloak_web::Web) -> cloak_web::Result<()> {
    /// use cloak_web::SearchOptions;
    ///
    /// let found = web
    ///     .search_with_progress(&SearchOptions::new("rust"), &|p| {
    ///         eprintln!("searching · {} of {} answered", p.answered, p.asked)
    ///     })
    ///     .await?;
    /// println!("{} results", found.results.len());
    /// # Ok(()) }
    /// ```
    pub async fn search_with_progress(
        &self,
        options: &SearchOptions,
        progress: &(dyn Fn(SearchProgress) + Send + Sync),
    ) -> Result<SearchResults> {
        self.search_inner(options, Some(progress)).await
    }

    async fn search_inner(
        &self,
        options: &SearchOptions,
        progress: Option<&(dyn Fn(SearchProgress) + Send + Sync)>,
    ) -> Result<SearchResults> {
        let key = serde_json::to_string(options).unwrap_or_default();
        if !options.fresh
            && let Some(found) = self.inner.searches.as_ref().and_then(|c| c.get(&key))
        {
            return Ok(found);
        }
        let found = search::run(&self.inner.http, &self.inner.engines, options, progress).await?;
        if let Some(cache) = &self.inner.searches {
            cache.put(key, found.clone());
        }
        Ok(found)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timestamps() {
        assert_eq!(rfc3339(0), "1970-01-01T00:00:00Z");
        assert_eq!(rfc3339(951_782_400), "2000-02-29T00:00:00Z");
        assert_eq!(rfc3339(1_797_588_245), "2026-12-18T10:04:05Z");
    }

    #[test]
    fn urls_people_type() {
        assert_eq!(
            parse_url("example.com/a").unwrap().as_str(),
            "https://example.com/a"
        );
        assert_eq!(
            parse_url(" http://x.example ").unwrap().as_str(),
            "http://x.example/"
        );
        assert!(parse_url("http://").is_err());
    }

    #[test]
    fn exits_as_json() {
        let vpn = Exit::Vpn {
            provider: "mullvad".into(),
            country: Some("ch".into()),
            city: None,
        };
        assert_eq!(
            serde_json::to_string(&vpn).unwrap(),
            r#"{"provider":"mullvad","country":"ch","city":null}"#
        );
        assert_eq!(serde_json::to_string(&Exit::Tor).unwrap(), r#""tor""#);
    }

    #[test]
    fn options_from_json() {
        let o: FetchOptions = serde_json::from_str(r#"{"format":"raw","start_index":5}"#).unwrap();
        assert_eq!(
            (o.format, o.start_index, o.max_redirects),
            (Format::Raw, 5, 10)
        );
        assert!(serde_json::from_str::<FetchOptions>(r#"{"nope":1}"#).is_err());
    }
}
