#![doc = include_str!("../README.md")]
//!
//! # The library
//!
//! This crate is mainly a program. Its library is [`main_from`], which the
//! `cloak` program runs for `cloak curl`.
#![cfg_attr(docsrs, feature(doc_cfg))]
#![warn(missing_docs)]

use std::io::{self, IsTerminal, Read, Write};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use clap::Parser;
use cloak_reqwest::cli::{TorArgs, VpnArgs};
use cloak_reqwest::{Client, Endpoint, Impersonate};
use reqwest::header::{CONTENT_TYPE, HeaderMap, HeaderName, HeaderValue};
use reqwest::{Method, StatusCode, Version, redirect};
use tokio::io::AsyncWriteExt;

#[derive(Parser, Debug)]
#[command(
    name = "cloak-curl",
    version,
    about = "curl, but every connection goes out through a rotating VPN tunnel",
    after_help = "VPN settings can also come from the environment variables shown \
                  above. Each URL is fetched on a new connection; URLs on the \
                  same site go through the same VPN endpoint, others through \
                  the next one (--sticky 0: every URL through the next one)."
)]
struct Args {
    /// URLs to fetch.
    #[arg(required_unless_present = "list_endpoints")]
    urls: Vec<String>,

    /// Request method to use.
    #[arg(short = 'X', long = "request")]
    method: Option<String>,

    /// Extra header, e.g. "Accept: text/html". Repeatable.
    #[arg(short = 'H', long = "header")]
    headers: Vec<String>,

    /// HTTP POST data. `@file` reads a file (newlines stripped), `@-` reads stdin.
    #[arg(short = 'd', long = "data")]
    data: Vec<String>,

    /// Like --data, but `@file` contents are sent unchanged.
    #[arg(long = "data-binary")]
    data_binary: Vec<String>,

    /// Like --data, without `@file` handling.
    #[arg(long = "data-raw")]
    data_raw: Vec<String>,

    /// POST JSON data (sets Content-Type and Accept). `@file` reads a file.
    #[arg(long)]
    json: Vec<String>,

    /// Write the body to this file instead of stdout.
    #[arg(short = 'o', long)]
    output: Option<PathBuf>,

    /// Include response headers in the output.
    #[arg(short = 'i', long)]
    include: bool,

    /// Fetch headers only (HEAD request).
    #[arg(short = 'I', long)]
    head: bool,

    /// Follow redirects.
    #[arg(short = 'L', long)]
    location: bool,

    /// Maximum redirects to follow with -L.
    #[arg(long = "max-redirs", default_value_t = 50)]
    max_redirs: usize,

    /// Silent mode: no error messages.
    #[arg(short = 's', long)]
    silent: bool,

    /// With -s, still show errors.
    #[arg(short = 'S', long = "show-error")]
    show_error: bool,

    /// Show the request, response headers and the VPN endpoint used (on stderr).
    #[arg(short = 'v', long)]
    verbose: bool,

    /// Fail with exit code 22 on HTTP errors (status >= 400), printing no body.
    #[arg(short = 'f', long)]
    fail: bool,

    /// Maximum time in seconds for each request.
    #[arg(short = 'm', long = "max-time")]
    max_time: Option<f64>,

    /// Maximum time in seconds to set up a connection, VPN tunnel included.
    #[arg(long = "connect-timeout")]
    connect_timeout: Option<f64>,

    /// User-Agent header to send.
    #[arg(short = 'A', long = "user-agent")]
    user_agent: Option<String>,

    /// Basic auth credentials, "user:password".
    #[arg(short = 'u', long)]
    user: Option<String>,

    /// Allow insecure TLS connections (skip certificate checks).
    #[arg(short = 'k', long)]
    insecure: bool,

    /// Request a compressed response and decompress it (always on when
    /// looking like a browser, as browsers do).
    #[arg(long)]
    compressed: bool,

    /// Look like this browser to websites: its TLS handshake, HTTP/2
    /// settings and headers (User-Agent included, unless -A is given).
    /// chrome, firefox, or none for a plain Rust client. Default: chrome,
    /// in builds that can impersonate.
    #[arg(long, env = "CLOAK_IMPERSONATE", value_name = "BROWSER")]
    impersonate: Option<Impersonate>,

    #[command(flatten)]
    vpn: VpnArgs,
    #[command(flatten)]
    tor: TorArgs,
}

/// A failure, with curl's exit code for it.
struct Failure {
    code: u8,
    message: String,
}

impl Failure {
    fn new(code: u8, message: impl Into<String>) -> Self {
        Failure {
            code,
            message: message.into(),
        }
    }
}

/// Set when connections go over Tor, so errors name the right culprit.
static TOR: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

impl From<reqwest::Error> for Failure {
    fn from(e: reqwest::Error) -> Self {
        let code = curl_code(
            e.is_builder(),
            e.is_timeout(),
            e.is_connect(),
            e.is_redirect(),
        );
        Failure::request(code, &e)
    }
}

#[cfg(feature = "impersonate")]
impl From<cloak_reqwest::wreq::Error> for Failure {
    fn from(e: cloak_reqwest::wreq::Error) -> Self {
        let code = curl_code(
            e.is_builder(),
            e.is_timeout(),
            e.is_connect(),
            e.is_redirect(),
        );
        Failure::request(code, &e)
    }
}

/// curl: 3 bad URL, 7 couldn't connect, 28 timeout, 47 too many redirects.
fn curl_code(builder: bool, timeout: bool, connect: bool, redirect: bool) -> u8 {
    if builder {
        3
    } else if timeout {
        28
    } else if connect {
        7
    } else if redirect {
        47
    } else {
        56
    }
}

impl Failure {
    /// A failed request, either client's.
    fn request(code: u8, e: &dyn std::error::Error) -> Self {
        // The source chain holds the useful part, e.g. the VPN or SOCKS error.
        let mut message = e.to_string();
        let mut source = e.source();
        while let Some(s) = source {
            message = format!("{message}: {s}");
            source = s.source();
        }
        // The local proxy's reply code says which side failed. reqwest words
        // it "SOCKS error: network unreachable", wreq "Network unreachable".
        let tor = TOR.load(std::sync::atomic::Ordering::Relaxed);
        let (unreachable, working, resolved) = if tor {
            (
                "Tor problem: couldn't connect to the Tor network",
                "Tor is working",
                "looked up by the Tor exit",
            )
        } else {
            (
                "VPN problem: no working VPN tunnel could be established",
                "the VPN is working",
                "looked up through the VPN",
            )
        };
        let refused = format!("the destination refused the connection ({working})");
        let silent = format!("the destination did not respond ({working})");
        let unresolved = format!("could not resolve host: the name doesn't exist ({resolved})");
        // Over a VPN, the only names refused outright are onion addresses
        // (a redirect to one, say).
        let not_allowed = if tor {
            "refused: the destination isn't allowed"
        } else {
            "refused: a Tor onion address can only be reached over Tor (use --tor)"
        };
        let verdicts = [
            ("not allowed by ruleset", 6, not_allowed),
            ("network unreachable", 97, unreachable),
            ("host unreachable", 6, unresolved.as_str()),
            ("connection refused", 7, refused.as_str()),
            ("ttl expired", 28, silent.as_str()),
        ];
        let lower = message.to_ascii_lowercase();
        if lower.contains("socks") {
            for (needle, code, verdict) in verdicts {
                if lower.contains(needle) {
                    return Failure::new(code, format!("{verdict}; run with -v for details"));
                }
            }
        }
        Failure::new(code, message)
    }
}

impl From<cloak_reqwest::Error> for Failure {
    fn from(e: cloak_reqwest::Error) -> Self {
        Failure::new(2, e.to_string())
    }
}

/// Runs the command line (`args` includes the program name).
pub fn main_from(args: Vec<std::ffi::OsString>) -> ExitCode {
    // Settings from ~/.config/cloak/*.env, under real environment variables.
    // Done before anything else: it sets environment variables.
    let warnings = cloak_reqwest::envfile::load_default();
    let args = match Args::try_parse_from(args) {
        Ok(a) => a,
        Err(e) => e.exit(),
    };
    for warning in warnings {
        eprintln!("cloak: warning: {warning}");
    }
    let quiet = args.silent && !args.show_error;

    if args.verbose {
        tracing_subscriber::fmt()
            .with_env_filter("cloak_reqwest=debug")
            .with_writer(io::stderr)
            .with_ansi(io::stderr().is_terminal())
            .without_time()
            .with_target(false)
            .with_level(false)
            .init();
    }

    let runtime = match tokio::runtime::Runtime::new() {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("cloak-curl: {e}");
            return ExitCode::from(2);
        }
    };
    match runtime.block_on(run(args)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(f) => {
            if !quiet && !f.message.is_empty() {
                eprintln!("cloak-curl: ({}) {}", f.code, f.message);
            }
            ExitCode::from(f.code)
        }
    }
}

async fn run(args: Args) -> Result<(), Failure> {
    TOR.store(args.tor.enabled(), std::sync::atomic::Ordering::Relaxed);
    if args.output.is_some() && args.urls.len() > 1 {
        return Err(Failure::new(2, "-o can only be used with a single URL"));
    }
    if !args.tor.enabled() {
        for url in &args.urls {
            refuse_onion(url)?;
        }
    }
    let client = build_client(&args).await?;

    if args.vpn.list_endpoints {
        let mut out = io::stdout().lock();
        // A fifth column marks routes with a post-quantum key exchange.
        let pq = if args.vpn.quantum_resistant && !args.tor.enabled() {
            "\tpost-quantum"
        } else {
            ""
        };
        for e in client.endpoints() {
            let line = writeln!(
                out,
                "{}\t{}\t{}\t{}{pq}",
                e.provider,
                e.country.as_deref().unwrap_or("-"),
                e.name,
                e.wireguard.remote_label()
            );
            // A closed pipe (e.g. `| head`) just means nobody wants the rest.
            if line.is_err() {
                return Ok(());
            }
        }
        if let Some(bridges) = client.tor_bridges() {
            let _ = writeln!(out, "tor\t-\tbridges\t{bridges}");
        }
        return Ok(());
    }

    let body = request_body(&args)?;
    let headers = parse_headers(&args.headers)?;
    for url in &args.urls {
        fetch(&client, &args, url, &headers, body.as_ref()).await?;
    }
    Ok(())
}

/// An onion address off Tor fails before anything connects (curl's code
/// 6, couldn't resolve): it's never looked up with DNS.
fn refuse_onion(url: &str) -> Result<(), Failure> {
    let host = reqwest::Url::parse(url)
        .or_else(|_| reqwest::Url::parse(&format!("http://{url}")))
        .ok()
        .and_then(|u| u.host_str().map(str::to_string));
    match host {
        Some(host) if cloak_reqwest::onion::is_onion(&host) => {
            Err(Failure::new(6, cloak_reqwest::onion::message(&host)))
        }
        _ => Ok(()),
    }
}

/// The HTTP client: reqwest with rustls, or wreq looking like a browser.
enum Http {
    Plain(Client),
    #[cfg(feature = "impersonate")]
    Browser(cloak_reqwest::BrowserClient),
}

impl Http {
    fn endpoints(&self) -> &[Endpoint] {
        match self {
            Http::Plain(c) => c.endpoints(),
            #[cfg(feature = "impersonate")]
            Http::Browser(c) => c.endpoints(),
        }
    }

    fn tor_bridges(&self) -> Option<&str> {
        match self {
            Http::Plain(c) => c.connector().tor_bridges(),
            #[cfg(feature = "impersonate")]
            Http::Browser(c) => c.connector().tor_bridges(),
        }
    }
}

async fn build_client(args: &Args) -> Result<Http, Failure> {
    let mut builder = args
        .tor
        .builder(&args.vpn)
        .map_err(|e| Failure::new(2, e))?;

    let (insecure, compressed, location, max_redirs) = (
        args.insecure,
        args.compressed,
        args.location,
        args.max_redirs,
    );
    let max_time = seconds(args.max_time)?;
    let connect_timeout = seconds(args.connect_timeout)?;

    if let Some(t) = connect_timeout {
        builder = builder.connect_timeout(t);
    }

    let impersonate = args.impersonate.unwrap_or_else(Impersonate::build_default);
    #[cfg(feature = "impersonate")]
    if impersonate != Impersonate::None {
        use cloak_reqwest::wreq::redirect::Policy;
        let user_agent = args.user_agent.clone();
        let connector = builder.build_connector().await?;
        let client = connector
            .browser_client(impersonate, move |mut b| {
                b = b
                    // A fresh connection, and so the next VPN endpoint, per request.
                    .pool_max_idle_per_host(0)
                    .tls_cert_verification(!insecure)
                    .tls_verify_hostname(!insecure)
                    // Browsers always ask for compressed responses.
                    .gzip(true)
                    .brotli(true)
                    .deflate(true)
                    .zstd(true)
                    .redirect(if location {
                        Policy::limited(max_redirs)
                    } else {
                        Policy::none()
                    });
                if let Some(ua) = user_agent {
                    b = b.user_agent(ua);
                }
                if let Some(t) = max_time {
                    b = b.timeout(t);
                }
                if let Some(t) = connect_timeout {
                    b = b.connect_timeout(t);
                }
                b
            })
            .await?;
        return Ok(Http::Browser(client));
    }
    // Without the feature, only `none` parses.
    debug_assert_eq!(impersonate, Impersonate::None);

    let user_agent = args
        .user_agent
        .clone()
        // A browser's, never this program's name and version.
        .unwrap_or_else(|| cloak_reqwest::persona::BROWSER_UA.to_string());
    builder = builder.reqwest(move |mut b| {
        b = b
            // A fresh connection, and so a fresh pick (unless sticky), per request.
            .pool_max_idle_per_host(0)
            .user_agent(user_agent)
            .danger_accept_invalid_certs(insecure)
            .gzip(compressed)
            .brotli(compressed)
            .deflate(compressed)
            .zstd(compressed)
            .redirect(if location {
                redirect::Policy::limited(max_redirs)
            } else {
                redirect::Policy::none()
            });
        if let Some(t) = max_time {
            b = b.timeout(t);
        }
        if let Some(t) = connect_timeout {
            b = b.connect_timeout(t);
        }
        b
    });

    Ok(Http::Plain(builder.build().await?))
}

fn seconds(value: Option<f64>) -> Result<Option<Duration>, Failure> {
    value
        .map(|s| {
            Duration::try_from_secs_f64(s).map_err(|_| Failure::new(2, format!("bad time: {s}")))
        })
        .transpose()
}

struct Body {
    bytes: Vec<u8>,
    content_type: &'static str,
    json: bool,
}

/// Combines -d/--data-*/--json values the way curl does.
fn request_body(args: &Args) -> Result<Option<Body>, Failure> {
    if !args.json.is_empty() {
        let mut bytes = Vec::new();
        for value in &args.json {
            bytes.extend(read_data(value, false)?);
        }
        return Ok(Some(Body {
            bytes,
            content_type: "application/json",
            json: true,
        }));
    }

    let mut parts: Vec<Vec<u8>> = Vec::new();
    for value in &args.data {
        parts.push(read_data(value, true)?);
    }
    for value in &args.data_binary {
        parts.push(read_data(value, false)?);
    }
    for value in &args.data_raw {
        parts.push(value.clone().into_bytes());
    }
    if parts.is_empty() {
        return Ok(None);
    }
    Ok(Some(Body {
        bytes: parts.join(&b'&'),
        content_type: "application/x-www-form-urlencoded",
        json: false,
    }))
}

/// `@file` / `@-` reads a file / stdin; anything else is used as-is.
fn read_data(value: &str, strip_newlines: bool) -> Result<Vec<u8>, Failure> {
    let Some(path) = value.strip_prefix('@') else {
        return Ok(value.as_bytes().to_vec());
    };
    let mut data = Vec::new();
    let result = if path == "-" {
        io::stdin().read_to_end(&mut data).map(|_| ())
    } else {
        std::fs::File::open(path).and_then(|mut f| f.read_to_end(&mut data).map(|_| ()))
    };
    result.map_err(|e| Failure::new(26, format!("can't read {path}: {e}")))?;
    if strip_newlines {
        data.retain(|&b| b != b'\n' && b != b'\r');
    }
    Ok(data)
}

fn parse_headers(raw: &[String]) -> Result<HeaderMap, Failure> {
    let mut headers = HeaderMap::new();
    for h in raw {
        let bad = || Failure::new(2, format!("bad header: {h}"));
        let (name, value) = h.split_once(':').ok_or_else(bad)?;
        let name = HeaderName::from_bytes(name.trim().as_bytes()).map_err(|_| bad())?;
        let value = HeaderValue::from_str(value.trim()).map_err(|_| bad())?;
        headers.append(name, value);
    }
    Ok(headers)
}

async fn fetch(
    client: &Http,
    args: &Args,
    url: &str,
    headers: &HeaderMap,
    body: Option<&Body>,
) -> Result<(), Failure> {
    let method = match (&args.method, args.head, body) {
        (Some(m), _, _) => Method::from_bytes(m.as_bytes())
            .map_err(|_| Failure::new(2, format!("bad method: {m}")))?,
        (None, true, _) => Method::HEAD,
        (None, false, Some(_)) => Method::POST,
        (None, false, None) => Method::GET,
    };

    let mut request_headers = headers.clone();
    if let Some(body) = body {
        if !headers.contains_key(CONTENT_TYPE) {
            request_headers.insert(CONTENT_TYPE, HeaderValue::from_static(body.content_type));
        }
        if body.json && !headers.contains_key(reqwest::header::ACCEPT) {
            request_headers.insert(
                reqwest::header::ACCEPT,
                HeaderValue::from_static("application/json"),
            );
        }
    }
    let bytes = body.map(|b| b.bytes.clone());
    let user = args
        .user
        .as_deref()
        .map(|u| u.split_once(':').unwrap_or((u, "")));

    if args.verbose {
        #[cfg(feature = "impersonate")]
        if let Http::Browser(c) = client {
            eprintln!("* looking like {}", c.browser());
        }
        eprintln!("> {method} {url}");
        for (name, value) in headers {
            eprintln!("> {name}: {}", String::from_utf8_lossy(value.as_bytes()));
        }
        eprintln!(">");
    }

    let response = match client {
        Http::Plain(c) => {
            let mut request = c.request(method, url).headers(request_headers);
            if let Some(bytes) = bytes {
                request = request.body(bytes);
            }
            if let Some((name, password)) = user {
                request = request.basic_auth(name, Some(password));
            }
            Reply::Plain(request.send().await?)
        }
        #[cfg(feature = "impersonate")]
        Http::Browser(c) => {
            let mut request = c.request(method, url).headers(request_headers);
            if let Some(bytes) = bytes {
                request = request.body(bytes);
            }
            if let Some((name, password)) = user {
                request = request.basic_auth(name, Some(password));
            }
            Reply::Browser(request.send().await?)
        }
    };
    let status = response.status();

    let mut head = format!("{:?} {}\r\n", response.version(), status);
    for (name, value) in response.headers() {
        head += &format!("{name}: {}\r\n", String::from_utf8_lossy(value.as_bytes()));
    }
    head += "\r\n";
    if args.verbose {
        for line in head.trim_end().lines() {
            eprintln!("< {line}");
        }
        eprintln!("<");
    }

    if args.fail && (status.is_client_error() || status.is_server_error()) {
        return Err(Failure::new(
            22,
            format!("The requested URL returned error: {}", status.as_u16()),
        ));
    }

    let mut out: Box<dyn tokio::io::AsyncWrite + Unpin> = match &args.output {
        Some(path) => Box::new(
            tokio::fs::File::create(path)
                .await
                .map_err(|e| Failure::new(23, format!("can't create {}: {e}", path.display())))?,
        ),
        None => Box::new(tokio::io::stdout()),
    };

    if args.include || args.head {
        out.write_all(head.as_bytes()).await.map_err(write_err)?;
    }
    if !args.head {
        response.copy_body(&mut out).await?;
    }
    out.flush().await.map_err(write_err)
}

fn write_err(e: io::Error) -> Failure {
    match e.kind() {
        // The reader went away (e.g. `| head`): stop quietly, like curl.
        io::ErrorKind::BrokenPipe => Failure::new(23, ""),
        _ => Failure::new(23, format!("write error: {e}")),
    }
}

/// A response from either client.
enum Reply {
    Plain(reqwest::Response),
    #[cfg(feature = "impersonate")]
    Browser(cloak_reqwest::wreq::Response),
}

impl Reply {
    fn status(&self) -> StatusCode {
        match self {
            Reply::Plain(r) => r.status(),
            #[cfg(feature = "impersonate")]
            Reply::Browser(r) => r.status(),
        }
    }

    fn version(&self) -> Version {
        match self {
            Reply::Plain(r) => r.version(),
            #[cfg(feature = "impersonate")]
            Reply::Browser(r) => r.version(),
        }
    }

    fn headers(&self) -> &HeaderMap {
        match self {
            Reply::Plain(r) => r.headers(),
            #[cfg(feature = "impersonate")]
            Reply::Browser(r) => r.headers(),
        }
    }

    /// Writes the body to `out` as it arrives.
    async fn copy_body(self, out: &mut (dyn tokio::io::AsyncWrite + Unpin)) -> Result<(), Failure> {
        match self {
            Reply::Plain(mut r) => {
                while let Some(chunk) = r.chunk().await? {
                    out.write_all(&chunk).await.map_err(write_err)?;
                }
            }
            #[cfg(feature = "impersonate")]
            Reply::Browser(r) => {
                use futures_util::StreamExt;
                let mut body = std::pin::pin!(r.bytes_stream());
                while let Some(chunk) = body.next().await {
                    out.write_all(&chunk?).await.map_err(write_err)?;
                }
            }
        }
        Ok(())
    }
}
