//! Tor as a route (feature `tor`), through Arti, the Rust Tor client.
//!
//! Connections leave from a Tor exit relay instead of a VPN server. Names
//! are resolved by the exit: nothing is looked up on this machine. Each site
//! gets its own circuits, as each site gets its own VPN endpoint otherwise.
//!
//! Over a VPN ([`Tor::over_vpn`]), Arti's own connections to the Tor network
//! go through cloak's VPN tunnels, so the Tor entry relay sees a VPN address
//! instead of yours, and your network sees only WireGuard.
//!
//! Where Tor itself is blocked, [bridges](Tor::bridge) (unlisted entry
//! relays) take the place of the public ones: with any set, every
//! connection Arti makes to the Tor network goes to a bridge, never to a
//! public relay. A bridge behind a pluggable transport (obfs4, snowflake,
//! webtunnel; feature `tor-pt`) is reached through a program you install,
//! named with [`Tor::transport`].
//!
//! Onion services (`.onion` names) are reached inside Tor; off Tor they're
//! refused without a lookup (see [`crate::onion`]).
//!
//! # Examples
//!
//! ```no_run
//! # async fn run() -> cloak_reqwest::Result<()> {
//! use cloak_reqwest::Client;
//! use cloak_reqwest::tor::Tor;
//!
//! // Through a plain bridge (no transport program needed).
//! let tor = Tor::new().bridge("192.0.2.10:443 4352E58420E68F5E40BF7C74FADDCCD9D1349413");
//! let client = Client::builder().tor(tor).build().await?;
//! let page = client.get("http://duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion/")
//!     .send().await?;
//! # drop(page); Ok(()) }
//! ```

use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use arti_client::config::TorClientConfigBuilder;
use arti_client::{BootstrapBehavior, ErrorKind, HasKind, IsolationToken, StreamPrefs, TorClient};
use bytes::Bytes;
use tokio::io::{AsyncRead as _, AsyncReadExt, AsyncWrite as _, AsyncWriteExt, ReadBuf};
use tor_rtcompat::{
    CompoundRuntime, NetStreamListener, NetStreamProvider, PreferredRuntime, RuntimeSubstExt,
    StreamOps, TcpConnectOptions, TcpListenOptions,
};

use crate::pool::Pool;
use crate::strategy::{DEFAULT_STICKY, site};
use crate::tunnel::{Host, Stream};
use crate::{Endpoint, Error, Result};

/// Settings for sending connections over Tor; see
/// [`ClientBuilder::tor`](crate::ClientBuilder::tor).
///
/// # Examples
///
/// ```no_run
/// # async fn run() -> cloak_reqwest::Result<()> {
/// use std::time::Duration;
/// use cloak_reqwest::Client;
/// use cloak_reqwest::tor::Tor;
///
/// // Each site keeps its circuits for 10 minutes; Tor's state in a folder of its own.
/// let tor = Tor::new().dir("/home/me/.cache/my-tool/tor").isolation(Duration::from_secs(600));
/// let client = Client::builder().tor(tor).build().await?;
/// # Ok(()) }
/// ```
#[derive(Clone, Debug)]
pub struct Tor {
    dir: Option<PathBuf>,
    over_vpn: bool,
    isolation: Duration,
    bridges: Vec<String>,
    transports: Vec<PtProgram>,
    /// A bad CLOAK_TOR_TRANSPORTS entry, reported when Tor starts.
    env_error: Option<String>,
    #[cfg(feature = "sim")]
    dialer: Option<SimDialer>,
}

/// For simulation tests (feature `sim`): sees each connection Arti makes
/// (to a relay, a bridge, or a transport program on this machine) and
/// says whether it goes ahead; refused ones fail as refused.
#[cfg(feature = "sim")]
#[doc(hidden)]
#[derive(Clone)]
pub struct SimDialer(pub Arc<dyn Fn(SocketAddr) -> bool + Send + Sync>);

#[cfg(feature = "sim")]
impl std::fmt::Debug for SimDialer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SimDialer")
    }
}

/// A pluggable transport program and the transports it provides.
#[derive(Clone, Debug, PartialEq, Eq)]
struct PtProgram {
    names: Vec<String>,
    path: PathBuf,
}

/// The environment variable with bridge lines, `;` or a new line between
/// them (as `--tor-bridge` takes them, one each).
pub const BRIDGES_ENV: &str = "CLOAK_TOR_BRIDGES";
/// The environment variable with pluggable transports, `NAME=PATH` with
/// `;` between them (as `--tor-transport` takes them).
pub const TRANSPORTS_ENV: &str = "CLOAK_TOR_TRANSPORTS";

impl Default for Tor {
    /// Tor from this machine, with the bridges and transports in
    /// [`BRIDGES_ENV`] and [`TRANSPORTS_ENV`] if set (so every part of
    /// cloak that falls back to Tor uses the same bridges).
    fn default() -> Self {
        let env = |name: &str| std::env::var(name).unwrap_or_default();
        let mut env_error = None;
        let mut transports = Vec::new();
        for t in split_list(&env(TRANSPORTS_ENV)) {
            match parse_transport(&t) {
                Ok((names, path)) => transports.push(PtProgram { names, path }),
                Err(e) => env_error = Some(format!("{TRANSPORTS_ENV}: {e}")),
            }
        }
        Tor {
            dir: None,
            over_vpn: false,
            isolation: DEFAULT_STICKY,
            bridges: split_list(&env(BRIDGES_ENV)),
            transports,
            env_error,
            #[cfg(feature = "sim")]
            dialer: None,
        }
    }
}

/// Splits a list of bridge lines or transports: `;` or new lines between
/// them, blank entries and `#` comments skipped.
pub fn split_list(value: &str) -> Vec<String> {
    value
        .split([';', '\n'])
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(str::to_string)
        .collect()
}

/// Reads `NAME[,NAME...]=PATH`, as Tor's `ClientTransportPlugin` names a
/// program for transports: `obfs4=/usr/bin/lyrebird`,
/// `snowflake=snowflake-client` (looked up on `PATH` when used).
///
/// # Examples
///
/// ```
/// let (names, path) = cloak_reqwest::tor::parse_transport("obfs4,webtunnel=/opt/lyrebird").unwrap();
/// assert_eq!(names, ["obfs4", "webtunnel"]);
/// assert_eq!(path, std::path::Path::new("/opt/lyrebird"));
/// assert!(cloak_reqwest::tor::parse_transport("lyrebird").is_err());
/// ```
pub fn parse_transport(value: &str) -> std::result::Result<(Vec<String>, PathBuf), String> {
    let (names, path) = value.split_once('=').ok_or_else(|| {
        format!("`{value}`: a transport looks like NAME=PATH, e.g. obfs4=/usr/bin/lyrebird")
    })?;
    let names: Vec<String> = names
        .split(',')
        .map(|n| n.trim().to_string())
        .filter(|n| !n.is_empty())
        .collect();
    let path = path.trim();
    if names.is_empty() || path.is_empty() {
        return Err(format!(
            "`{value}`: a transport looks like NAME=PATH, e.g. obfs4=/usr/bin/lyrebird"
        ));
    }
    if let Some(bad) = names
        .iter()
        .find(|n| !n.chars().all(|c| c.is_ascii_alphanumeric() || c == '_'))
    {
        return Err(format!(
            "`{bad}` isn't a transport name (letters, digits and _ only)"
        ));
    }
    Ok((names, PathBuf::from(path)))
}

impl Tor {
    /// Tor reached straight from this machine, with its state in
    /// `tor/` under the cloak settings directory, and the bridges and
    /// transports of [`BRIDGES_ENV`] and [`TRANSPORTS_ENV`], if any.
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds a bridge, as a bridge line: `ADDRESS:PORT FINGERPRINT` for a
    /// plain one, `TRANSPORT ADDRESS:PORT FINGERPRINT KEY=VALUE...` for one
    /// behind a pluggable transport (a leading `Bridge` is fine). With any
    /// bridge set, Tor is entered only through bridges.
    pub fn bridge(mut self, line: impl Into<String>) -> Self {
        self.bridges.push(line.into());
        self
    }

    /// Sets the bridges, replacing any (from the environment, say); none
    /// means Tor's public relays.
    pub fn bridges<S: Into<String>>(mut self, lines: impl IntoIterator<Item = S>) -> Self {
        self.bridges = lines.into_iter().map(Into::into).collect();
        self
    }

    /// The bridge lines set.
    pub fn bridge_lines(&self) -> &[String] {
        &self.bridges
    }

    /// Runs `program` for the pluggable transports `names` (e.g. `obfs4`
    /// with lyrebird), as Tor's `ClientTransportPlugin` does. A bare name
    /// is looked up on `PATH`. Needs the `tor-pt` feature to be used.
    pub fn transport<S: Into<String>>(
        mut self,
        names: impl IntoIterator<Item = S>,
        program: impl Into<PathBuf>,
    ) -> Self {
        let names: Vec<String> = names.into_iter().map(Into::into).collect();
        self.transports
            .retain(|t| !t.names.iter().any(|n| names.contains(n)));
        self.transports.push(PtProgram {
            names,
            path: program.into(),
        });
        self
    }

    /// Sets the transports from `NAME=PATH` values (see
    /// [`parse_transport`]), replacing any.
    pub fn transports<S: AsRef<str>>(
        mut self,
        values: impl IntoIterator<Item = S>,
    ) -> std::result::Result<Self, String> {
        self.transports.clear();
        self.env_error = None;
        for v in values {
            let (names, path) = parse_transport(v.as_ref())?;
            self = self.transport(names, path);
        }
        Ok(self)
    }

    /// Watches Arti's connections (simulation tests).
    #[cfg(feature = "sim")]
    #[doc(hidden)]
    pub fn sim_dialer(mut self, dialer: SimDialer) -> Self {
        self.dialer = Some(dialer);
        self
    }

    /// What the bridges are, for status lines: `None` without bridges,
    /// else e.g. `2 bridges (obfs4, plain)`.
    pub fn bridges_summary(&self) -> Option<String> {
        summary(&self.bridges)
    }

    /// Keeps Arti's state and directory cache here instead (created with
    /// owner-only permissions).
    pub fn dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.dir = Some(dir.into());
        self
    }

    /// Reaches the Tor network through the VPN providers set on the
    /// builder: the Tor entry relay sees a VPN address, not yours.
    pub fn over_vpn(mut self) -> Self {
        self.over_vpn = true;
        self
    }

    /// Whether Tor is reached through the VPN.
    pub fn is_over_vpn(&self) -> bool {
        self.over_vpn
    }

    /// How long a site keeps its circuits after its last connection
    /// (default [`DEFAULT_STICKY`]). Different sites never share a
    /// circuit; zero gives every connection circuits of its own.
    pub fn isolation(mut self, ttl: Duration) -> Self {
        self.isolation = ttl;
        self
    }

    /// Where Arti's state and cache go: the chosen directory, else `tor/`
    /// under the cloak settings directory.
    pub fn state_dir(&self) -> Option<PathBuf> {
        self.dir
            .clone()
            .or_else(|| crate::envfile::config_dir().map(|d| d.join("tor")))
    }
}

/// One bridge line, read far enough to check it against the transports
/// (Arti parses it fully).
#[derive(Debug, PartialEq, Eq)]
struct BridgeLine {
    /// The pluggable transport, `None` for a plain bridge.
    transport: Option<String>,
    /// Where it is: a plain bridge's address, or the address a transport
    /// is given (for some, like snowflake, only a placeholder).
    addr: Option<SocketAddr>,
}

impl BridgeLine {
    fn parse(line: &str) -> std::result::Result<BridgeLine, String> {
        let mut words = line.split_whitespace().peekable();
        if words
            .peek()
            .is_some_and(|w| w.eq_ignore_ascii_case("bridge"))
        {
            words.next();
        }
        let first = words
            .next()
            .ok_or_else(|| "an empty bridge line".to_string())?;
        let (transport, addr) = match first.parse::<SocketAddr>() {
            Ok(addr) => (None, Some(addr)),
            Err(_) if first.contains(':') || first.contains('.') => {
                return Err(format!(
                    "`{line}`: a bridge's address must be an IP address and port \
                     (ADDRESS:PORT FINGERPRINT, or TRANSPORT ADDRESS:PORT FINGERPRINT ...)"
                ));
            }
            Err(_) => (
                Some(first.to_string()),
                words.next().and_then(|a| a.parse().ok()),
            ),
        };
        if words.next().is_none() {
            return Err(format!(
                "`{line}`: a bridge line needs the bridge's fingerprint after its address"
            ));
        }
        Ok(BridgeLine { transport, addr })
    }
}

/// See [`Tor::bridges_summary`].
fn summary(lines: &[String]) -> Option<String> {
    if lines.is_empty() {
        return None;
    }
    let mut kinds: Vec<String> = lines
        .iter()
        .map(|l| {
            BridgeLine::parse(l)
                .ok()
                .and_then(|b| b.transport)
                .unwrap_or_else(|| "plain".into())
        })
        .collect();
    kinds.sort();
    kinds.dedup();
    let n = lines.len();
    Some(format!(
        "{n} bridge{} ({})",
        if n == 1 { "" } else { "s" },
        kinds.join(", ")
    ))
}

/// Where Tor Browser keeps lyrebird, which runs obfs4, webtunnel, meek_lite
/// and snowflake for it (no separate snowflake-client there).
const TOR_BROWSER_LYREBIRD: &str = "Browser/TorBrowser/Tor/PluggableTransports/lyrebird \
     in its folder on Linux and Windows, \
     Tor Browser.app/Contents/MacOS/Tor/PluggableTransports/lyrebird on macOS";

/// Where to get the program for a pluggable transport, and how to point
/// cloak at it: for errors and docs.
///
/// # Examples
///
/// ```
/// let hint = cloak_reqwest::tor::install_hint("obfs4");
/// assert!(hint.contains("lyrebird") && hint.contains("--tor-transport obfs4="));
/// ```
pub fn install_hint(transport: &str) -> String {
    match transport {
        "obfs4" | "meek_lite" | "webtunnel" => format!(
            "The {transport} transport comes with lyrebird (formerly obfs4proxy): install your \
             system's `lyrebird` or `obfs4proxy` package, or use the copy inside Tor Browser \
             ({TOR_BROWSER_LYREBIRD}), then add --tor-transport \
             {transport}=/path/to/lyrebird (or {TRANSPORTS_ENV}=\"{transport}=/path/to/lyrebird\")"
        ),
        "snowflake" => format!(
            "The snowflake transport comes with lyrebird, which runs it too, or with \
             snowflake-client: install your system's `lyrebird` or `snowflake-client` \
             package, or use the lyrebird inside Tor Browser ({TOR_BROWSER_LYREBIRD}), then \
             add --tor-transport snowflake=/path/to/lyrebird (or \
             {TRANSPORTS_ENV}=\"snowflake=/path/to/lyrebird\")"
        ),
        other => format!(
            "Install the program that provides the {other} transport, then add \
             --tor-transport {other}=/path/to/program (or {TRANSPORTS_ENV})"
        ),
    }
}

/// `program` as a file to run: a path as given, a bare name looked up on
/// `PATH`. `None` if there's no such file.
fn find_program(program: &std::path::Path) -> Option<PathBuf> {
    if program.components().count() > 1 || program.is_absolute() {
        return program.is_file().then(|| program.to_path_buf());
    }
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path).find_map(|dir| {
        let candidate = dir.join(program);
        #[cfg(windows)]
        let candidate = if candidate.extension().is_none() {
            candidate.with_extension("exe")
        } else {
            candidate
        };
        candidate.is_file().then_some(candidate)
    })
}

/// Checks the bridges and transports (every transport a bridge needs is
/// built in, set and installed) and puts them in Arti's configuration.
/// Without bridges, bridges are off: Tor's public relays, as usual.
fn configure_bridges(tor: &Tor, builder: &mut TorClientConfigBuilder) -> Result<()> {
    use arti_client::config::{BoolOrAuto, BridgeConfigBuilder};

    if let Some(e) = &tor.env_error {
        return Err(Error::Config(e.clone()));
    }
    #[cfg(not(feature = "tor-pt"))]
    if let Some(t) = tor.transports.first() {
        return Err(Error::Config(format!(
            "--tor-transport {}: this build has no pluggable transports. Use a release build \
             of cloak, or build with `cargo install cloak-cli --features tor-pt`",
            t.names.join(",")
        )));
    }
    if tor.bridges.is_empty() {
        builder.bridges().enabled(BoolOrAuto::Explicit(false));
        return Ok(());
    }
    let mut programs: Vec<(&PtProgram, PathBuf)> = Vec::new();
    for line in &tor.bridges {
        let parsed = BridgeLine::parse(line).map_err(Error::Config)?;
        if let Some(transport) = &parsed.transport {
            if !cfg!(feature = "tor-pt") {
                return Err(Error::Config(format!(
                    "the bridge `{line}` uses the {transport} pluggable transport, which this \
                     build can't run. Use a release build of cloak, or build with `cargo \
                     install cloak-cli --features tor-pt`; or use a plain bridge (ADDRESS:PORT \
                     FINGERPRINT)"
                )));
            }
            if tor.over_vpn {
                return Err(Error::Config(format!(
                    "the bridge `{line}` uses the {transport} pluggable transport, whose \
                     program connects on its own and can't be sent through cloak's VPN: use \
                     --tor (not --tor-over-vpn) with it, or a plain bridge over the VPN"
                )));
            }
            let Some(program) = tor.transports.iter().find(|t| t.names.contains(transport)) else {
                return Err(Error::Config(format!(
                    "the bridge `{line}` needs a program for the {transport} transport, and \
                     none is set. {}",
                    install_hint(transport)
                )));
            };
            let Some(found) = find_program(&program.path) else {
                return Err(Error::Config(format!(
                    "{} (for the {transport} transport) isn't installed there. {}",
                    program.path.display(),
                    install_hint(transport)
                )));
            };
            if !programs.iter().any(|(p, _)| *p == program) {
                programs.push((program, found));
            }
        }
        let words: Vec<&str> = line.split_whitespace().collect();
        let line = match words.first() {
            Some(w) if w.eq_ignore_ascii_case("bridge") => words[1..].join(" "),
            _ => words.join(" "),
        };
        let bridge: BridgeConfigBuilder = line
            .parse()
            .map_err(|e| Error::Config(format!("the bridge `{line}`: {e}")))?;
        builder.bridges().bridges().push(bridge);
    }
    builder.bridges().enabled(BoolOrAuto::Explicit(true));
    #[cfg(feature = "tor-pt")]
    for (program, path) in programs {
        use arti_client::config::CfgPath;
        use arti_client::config::pt::TransportConfigBuilder;
        let names = program
            .names
            .iter()
            .map(|n| n.parse())
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(|e| Error::Config(format!("transport {}: {e}", program.names.join(","))))?;
        let mut transport = TransportConfigBuilder::default();
        transport
            .protocols(names)
            .path(CfgPath::new_literal(path))
            .run_on_startup(false);
        builder.bridges().transports().push(transport);
    }
    #[cfg(not(feature = "tor-pt"))]
    let _ = programs;
    Ok(())
}

/// The runtime Arti runs on: Tokio, with TCP replaced by [`Transport`].
type Runtime = CompoundRuntime<
    PreferredRuntime,
    PreferredRuntime,
    PreferredRuntime,
    Transport,
    PreferredRuntime,
    PreferredRuntime,
    PreferredRuntime,
>;

/// Opens connections over Tor, one isolation group per site.
pub(crate) struct TorRoute {
    client: Arc<TorClient<Runtime>>,
    isolation: Isolation,
    /// The VPN that carries Tor's own connections, if any.
    vpn: Option<Arc<Pool>>,
    /// The bridges Tor is entered through (see [`Tor::bridges_summary`]).
    bridges: Option<String>,
}

impl TorRoute {
    /// Sets up Arti without contacting the network: it connects to Tor on
    /// first use. With `vpn`, its connections go through those tunnels.
    pub fn new(tor: Tor, vpn: Option<Arc<Pool>>) -> Result<TorRoute> {
        let transport = match &vpn {
            Some(pool) => Transport::Vpn(pool.clone()),
            #[cfg(feature = "sim")]
            None if tor.dialer.is_some() => {
                Transport::Watched(direct_runtime()?, tor.dialer.clone().unwrap())
            }
            None => Transport::Direct(direct_runtime()?),
        };
        Self::with_transport(tor, transport, vpn)
    }

    fn with_transport(tor: Tor, transport: Transport, vpn: Option<Arc<Pool>>) -> Result<TorRoute> {
        if tor.over_vpn && vpn.is_none() {
            return Err(Error::Config("Tor over a VPN needs a VPN provider".into()));
        }
        let dir = tor.state_dir().ok_or_else(|| {
            Error::Tor("no settings directory for Tor's state: set CLOAK_CONFIG_DIR".into())
        })?;
        // Arti puts its state in `state/` under the first directory.
        let cache = dir.join("cache");
        make_private_dir(&dir)?;
        make_private_dir(&cache)?;

        let mut builder = TorClientConfigBuilder::from_directories(&dir, &cache);
        configure_bridges(&tor, &mut builder)?;
        let config = builder
            .build()
            .map_err(|e| Error::Config(format!("Tor's settings: {e}")))?;
        let runtime = direct_runtime()?.with_tcp_provider(transport);
        let client = TorClient::with_runtime(runtime)
            .config(config)
            .bootstrap_behavior(BootstrapBehavior::OnDemand)
            .create_unbootstrapped()
            .map_err(|e| Error::Tor(describe(&e)))?;
        Ok(TorRoute {
            client,
            isolation: Isolation::new(tor.isolation),
            vpn,
            bridges: tor.bridges_summary(),
        })
    }

    /// The bridges, if Tor is entered through bridges.
    pub fn bridges(&self) -> Option<&str> {
        self.bridges.as_deref()
    }

    /// The VPN endpoints Tor is reached through; empty without a VPN.
    pub fn endpoints(&self) -> &[Endpoint] {
        self.vpn.as_deref().map_or(&[], Pool::endpoints)
    }

    /// Opens a connection to `host:port` through a Tor exit, which resolves
    /// the name. Different `isolation` keys never share circuits.
    pub async fn connect(&self, host: Host, port: u16, isolation: &str) -> io::Result<Stream> {
        let host = match host {
            Host::Ip(ip) => ip.to_string(),
            // The exit looks the name up; its policy (private addresses refused,
            // by default) decides.
            Host::Name(name) | Host::PublicName(name) => name,
        };
        let mut prefs = StreamPrefs::new();
        prefs.set_isolation(self.isolation.token(isolation, &host));
        // Onion services are reached inside Tor (no exit, no lookup).
        prefs.connect_to_onion_services(arti_client::config::BoolOrAuto::Explicit(true));
        // A (name, port) pair: the exit resolves it, never this machine.
        let stream = self
            .client
            .connect_with_prefs((host.as_str(), port), &prefs)
            .await
            .map_err(|e| {
                tracing::debug!("{host}:{port} over Tor: {e}");
                io::Error::new(io_kind(e.kind()), format!("over Tor: {e}"))
            })?;
        tracing::debug!("{host}:{port} via Tor");
        Ok(bridge_tor(stream))
    }
}

fn direct_runtime() -> Result<PreferredRuntime> {
    // Arti uses rustls, which needs a process-wide crypto provider.
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    PreferredRuntime::current().map_err(|e| Error::Tor(format!("no Tokio runtime: {e}")))
}

/// An Arti error with its causes, and what to do about permission problems.
fn describe(e: &arti_client::Error) -> String {
    let mut text = e.to_string();
    let mut source = std::error::Error::source(e);
    while let Some(s) = source {
        let s_text = s.to_string();
        if !text.contains(&s_text) {
            text = format!("{text}: {s_text}");
        }
        source = s.source();
    }
    if let Some(hint) = arti_client::HintableError::hint(e) {
        text = format!("{text}\n{hint}");
    } else if e.kind() == ErrorKind::FsPermissions {
        text += "\nArti only keeps its state where nobody else could change it, all the \
                 way up from the directory to /. In a container or user namespace, where \
                 those directories may belong to an unknown user, \
                 ARTI_FS_DISABLE_PERMISSION_CHECKS=yes turns that check off.";
    }
    text
}

/// Creates `dir` if missing and makes it readable by its owner only: Arti
/// refuses to use state others can change, and it holds Tor's guard choices.
fn make_private_dir(dir: &std::path::Path) -> Result<()> {
    std::fs::create_dir_all(dir)
        .map_err(|e| Error::Tor(format!("creating {}: {e}", dir.display())))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
            .map_err(|e| Error::Tor(format!("securing {}: {e}", dir.display())))?;
    }
    Ok(())
}

/// What an Arti failure means for the caller, in the error kinds the SOCKS
/// server turns into replies: `NotConnected` is Tor itself not working,
/// the rest are the destination's doing.
fn io_kind(kind: ErrorKind) -> io::ErrorKind {
    match kind {
        ErrorKind::RemoteHostNotFound | ErrorKind::RemoteHostResolutionFailed => {
            io::ErrorKind::NotFound
        }
        ErrorKind::RemoteConnectionRefused => io::ErrorKind::ConnectionRefused,
        ErrorKind::RemoteNetworkTimeout | ErrorKind::ExitTimeout => io::ErrorKind::TimedOut,
        ErrorKind::RemoteNetworkFailed
        | ErrorKind::RemoteStreamClosed
        | ErrorKind::RemoteStreamReset
        | ErrorKind::RemoteStreamError
        | ErrorKind::RemoteProtocolViolation
        | ErrorKind::ExitPolicyRejected
        | ErrorKind::InvalidStreamTarget
        | ErrorKind::ForbiddenStreamTarget => io::ErrorKind::Other,
        _ => io::ErrorKind::NotConnected,
    }
}

/// One isolation token per site and isolation key, kept while in use: a
/// site's connections under one key share circuits, different sites or
/// keys never do.
struct Isolation {
    ttl: Duration,
    sites: Mutex<HashMap<(String, String), (IsolationToken, Instant)>>,
}

impl Isolation {
    fn new(ttl: Duration) -> Self {
        Isolation {
            ttl,
            sites: Mutex::new(HashMap::new()),
        }
    }

    fn token(&self, isolation: &str, host: &str) -> IsolationToken {
        if self.ttl.is_zero() {
            return IsolationToken::new();
        }
        let now = Instant::now();
        let mut sites = self.sites.lock().unwrap();
        if sites.len() >= 10_000 {
            sites.retain(|_, (_, t)| now.duration_since(*t) < self.ttl);
        }
        let entry = sites
            .entry((isolation.to_string(), site(host)))
            .or_insert_with(|| (IsolationToken::new(), now));
        if now.duration_since(entry.1) >= self.ttl {
            entry.0 = IsolationToken::new();
        }
        entry.1 = now;
        entry.0
    }
}

/// A Tor stream as a [`Stream`]. Tor has no half-close: when our side is
/// done sending, the stream stays open until the other side finishes.
fn bridge_tor(stream: arti_client::DataStream) -> Stream {
    let (mut reader, mut writer) = stream.split();
    let (stream, mut outgoing, incoming) = Stream::channel();
    let (done_tx, done_rx) = tokio::sync::oneshot::channel::<()>();
    tokio::spawn(async move {
        while let Some(data) = outgoing.recv().await {
            if writer.write_all(&data).await.is_err() || writer.flush().await.is_err() {
                return;
            }
        }
        // Closing the writer would end the whole stream: keep it until the
        // reading side is done.
        let _ = done_rx.await;
    });
    tokio::spawn(async move {
        let mut buf = vec![0u8; 16 * 1024];
        loop {
            match reader.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if incoming
                        .send(Bytes::copy_from_slice(&buf[..n]))
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
            }
        }
        drop(done_tx);
    });
    stream
}

/// How Arti reaches Tor relays.
#[derive(Clone)]
pub(crate) enum Transport {
    /// Straight from this machine.
    Direct(PreferredRuntime),
    /// Through cloak's VPN tunnels.
    Vpn(Arc<Pool>),
    /// Straight from this machine, each connection shown to a simulation
    /// test first.
    #[cfg(feature = "sim")]
    Watched(PreferredRuntime, SimDialer),
    /// Refuses every connection (tests: never touch the real network).
    #[cfg(test)]
    Refuse(Arc<Mutex<Vec<SocketAddr>>>),
}

type DirectStream = <PreferredRuntime as NetStreamProvider>::Stream;

/// A connection to a Tor relay.
pub(crate) enum RelayStream {
    Direct(DirectStream),
    Vpn(tokio::io::DuplexStream),
}

type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

impl NetStreamProvider for Transport {
    type Stream = RelayStream;
    type Listener = NoListener;
    type ConnectOptions = TcpConnectOptions;
    type ListenOptions = TcpListenOptions;

    // `async_trait`'s shape, written out.
    fn connect<'a, 'b, 'c, 'd>(
        &'a self,
        addr: &'b SocketAddr,
        options: &'c TcpConnectOptions,
    ) -> BoxFuture<'d, io::Result<RelayStream>>
    where
        'a: 'd,
        'b: 'd,
        'c: 'd,
        Self: 'd,
    {
        Box::pin(async move {
            match self {
                Transport::Direct(rt) => rt.connect(addr, options).await.map(RelayStream::Direct),
                #[cfg(feature = "sim")]
                Transport::Watched(rt, dialer) => {
                    if (dialer.0)(*addr) {
                        rt.connect(addr, options).await.map(RelayStream::Direct)
                    } else {
                        Err(io::ErrorKind::ConnectionRefused.into())
                    }
                }
                Transport::Vpn(pool) => {
                    let stream = pool.connect(Host::Ip(addr.ip()), addr.port()).await?;
                    Ok(RelayStream::Vpn(stream.into_io()))
                }
                #[cfg(test)]
                Transport::Refuse(seen) => {
                    seen.lock().unwrap().push(*addr);
                    Err(io::ErrorKind::ConnectionRefused.into())
                }
            }
        })
    }

    fn listen<'a, 'b, 'c, 'd>(
        &'a self,
        _addr: &'b SocketAddr,
        _options: &'c TcpListenOptions,
    ) -> BoxFuture<'d, io::Result<NoListener>>
    where
        'a: 'd,
        'b: 'd,
        'c: 'd,
        Self: 'd,
    {
        Box::pin(async { Err(io::ErrorKind::Unsupported.into()) })
    }
}

impl futures_io::AsyncRead for RelayStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            RelayStream::Direct(s) => Pin::new(s).poll_read(cx, buf),
            RelayStream::Vpn(s) => {
                let mut buf = ReadBuf::new(buf);
                match Pin::new(s).poll_read(cx, &mut buf) {
                    Poll::Ready(Ok(())) => Poll::Ready(Ok(buf.filled().len())),
                    Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
                    Poll::Pending => Poll::Pending,
                }
            }
        }
    }
}

impl futures_io::AsyncWrite for RelayStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            RelayStream::Direct(s) => Pin::new(s).poll_write(cx, buf),
            RelayStream::Vpn(s) => Pin::new(s).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            RelayStream::Direct(s) => Pin::new(s).poll_flush(cx),
            RelayStream::Vpn(s) => Pin::new(s).poll_flush(cx),
        }
    }

    fn poll_close(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            RelayStream::Direct(s) => Pin::new(s).poll_close(cx),
            RelayStream::Vpn(s) => Pin::new(s).poll_shutdown(cx),
        }
    }
}

impl StreamOps for RelayStream {
    fn set_tcp_notsent_lowat(&self, notsent_lowat: u32) -> io::Result<()> {
        match self {
            RelayStream::Direct(s) => s.set_tcp_notsent_lowat(notsent_lowat),
            RelayStream::Vpn(_) => Err(io::ErrorKind::Unsupported.into()),
        }
    }

    fn new_handle(&self) -> Box<dyn StreamOps + Send + Unpin> {
        match self {
            RelayStream::Direct(s) => s.new_handle(),
            RelayStream::Vpn(_) => Box::new(NoOps),
        }
    }
}

/// Socket options on a stream that has no socket of its own.
struct NoOps;

impl StreamOps for NoOps {}

/// Arti only listens for onion services, which cloak doesn't run.
pub(crate) enum NoListener {}

/// The connections a [`NoListener`] never accepts.
pub(crate) enum NoIncoming {}

impl NetStreamListener for NoListener {
    type Stream = RelayStream;
    type Incoming = NoIncoming;

    fn incoming(self) -> NoIncoming {
        match self {}
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        match *self {}
    }
}

impl futures_core::Stream for NoIncoming {
    type Item = io::Result<(RelayStream, SocketAddr)>;

    fn poll_next(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        match *self.get_mut() {}
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;

    #[test]
    fn isolation_is_per_site() {
        let iso = Isolation::new(Duration::from_secs(60));
        let a = iso.token("", "www.example.com");
        assert_eq!(iso.token("", "api.example.com"), a);
        assert_eq!(iso.token("", "EXAMPLE.com."), a);
        assert_ne!(iso.token("", "example.org"), a);
        assert_ne!(
            iso.token("", "alice.github.io"),
            iso.token("", "bob.github.io")
        );
    }

    /// The same site under two isolation keys (two mailboxes on one relay)
    /// never shares circuits; one key keeps its own.
    #[test]
    fn isolation_keys_get_their_own_circuits() {
        let iso = Isolation::new(Duration::from_secs(60));
        let plain = iso.token("", "relay.example.com");
        let a = iso.token("box-a", "relay.example.com");
        let b = iso.token("box-b", "relay.example.com");
        assert_ne!(a, b);
        assert_ne!(a, plain);
        assert_eq!(iso.token("box-a", "relay.example.com"), a);
        assert_eq!(iso.token("", "relay.example.com"), plain);
    }

    #[test]
    fn isolation_renews_idle_sites_and_zero_isolates_every_connection() {
        let iso = Isolation::new(Duration::ZERO);
        assert_ne!(iso.token("", "example.com"), iso.token("", "example.com"));

        let iso = Isolation::new(Duration::from_millis(20));
        let a = iso.token("", "example.com");
        std::thread::sleep(Duration::from_millis(40));
        assert_ne!(iso.token("", "example.com"), a);
    }

    #[test]
    fn failures_map_to_socks_replies() {
        assert_eq!(
            io_kind(ErrorKind::RemoteHostNotFound),
            io::ErrorKind::NotFound
        );
        assert_eq!(
            io_kind(ErrorKind::RemoteConnectionRefused),
            io::ErrorKind::ConnectionRefused
        );
        assert_eq!(
            io_kind(ErrorKind::RemoteNetworkTimeout),
            io::ErrorKind::TimedOut
        );
        assert_eq!(
            io_kind(ErrorKind::TorAccessFailed),
            io::ErrorKind::NotConnected
        );
        assert_eq!(
            io_kind(ErrorKind::BootstrapRequired),
            io::ErrorKind::NotConnected
        );
    }

    #[test]
    fn state_dir_defaults_under_the_settings_dir() {
        let tor = Tor::new().dir("/x/tor");
        assert_eq!(tor.state_dir(), Some(PathBuf::from("/x/tor")));
        assert!(!Tor::new().is_over_vpn());
        assert!(Tor::new().over_vpn().is_over_vpn());
    }

    /// Arti's relay connections go through the transport it is given (here
    /// one that refuses everything, so no real network is touched); the
    /// destination name is never resolved here; and the state directory is
    /// private.
    #[tokio::test]
    async fn arti_dials_only_through_the_transport() {
        let dir = std::env::temp_dir().join(format!("cloak-tor-{:x}", rand::random::<u64>()));
        let seen = Arc::new(Mutex::new(Vec::new()));
        let route =
            TorRoute::with_transport(Tor::new().dir(&dir), Transport::Refuse(seen.clone()), None)
                .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&dir).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o700);
        }
        assert!(route.endpoints().is_empty());

        let route = Arc::new(route);
        let connecting = tokio::spawn({
            let route = route.clone();
            async move {
                route
                    .connect(Host::parse("name-that-must-not-resolve.invalid"), 443, "")
                    .await
            }
        });
        // Arti keeps retrying relays; its first attempts are enough.
        let deadline = Instant::now() + Duration::from_secs(30);
        while seen.lock().unwrap().is_empty() && Instant::now() < deadline {
            if connecting.is_finished() {
                let err = connecting
                    .await
                    .unwrap()
                    .err()
                    .expect("no Tor network here");
                assert_eq!(err.kind(), io::ErrorKind::NotConnected, "{err}");
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(
            !seen.lock().unwrap().is_empty(),
            "Arti made no connection attempt through the transport"
        );
        drop(route);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A browser client over Tor: its connections go to the Tor route
    /// through the local SOCKS proxy (here Arti's relay connections are
    /// refused, so no real network is touched), and the name isn't resolved
    /// here.
    #[cfg(feature = "impersonate")]
    #[tokio::test]
    async fn browser_client_goes_over_tor() {
        let dir = std::env::temp_dir().join(format!("cloak-tor-{:x}", rand::random::<u64>()));
        let seen = Arc::new(Mutex::new(Vec::new()));
        let route =
            TorRoute::with_transport(Tor::new().dir(&dir), Transport::Refuse(seen.clone()), None)
                .unwrap();
        let connector = crate::Connector::over_tor(route);
        let client = connector
            .browser_client(crate::Impersonate::Chrome, |b| {
                b.timeout(Duration::from_secs(30))
            })
            .await
            .unwrap();
        let request = tokio::spawn({
            let client = client.clone();
            async move {
                client
                    .get("https://name-that-must-not-resolve.invalid/")
                    .send()
                    .await
            }
        });
        let deadline = Instant::now() + Duration::from_secs(30);
        while seen.lock().unwrap().is_empty() && !request.is_finished() && Instant::now() < deadline
        {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(
            !seen.lock().unwrap().is_empty(),
            "the browser client's connection didn't reach Arti"
        );
        request.abort();
        drop(client);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A VPN stream carries Arti's bytes both ways, and the far end
    /// closing shows up as the end of the stream.
    #[tokio::test]
    async fn vpn_streams_carry_relay_traffic() {
        use futures_io::{AsyncRead, AsyncWrite};
        use std::future::poll_fn;

        let (stream, mut outgoing, incoming) = Stream::channel();
        let mut relay = RelayStream::Vpn(stream.into_io());

        let mut sent = 0;
        while sent < 5 {
            sent += poll_fn(|cx| Pin::new(&mut relay).poll_write(cx, &b"hello"[sent..]))
                .await
                .unwrap();
        }
        assert_eq!(&outgoing.recv().await.unwrap()[..], b"hello");

        incoming.send(Bytes::from_static(b"world")).await.unwrap();
        drop(incoming);
        let mut got = Vec::new();
        let mut buf = [0u8; 16];
        loop {
            let n = poll_fn(|cx| Pin::new(&mut relay).poll_read(cx, &mut buf))
                .await
                .unwrap();
            if n == 0 {
                break;
            }
            got.extend_from_slice(&buf[..n]);
        }
        assert_eq!(got, b"world");
    }

    const PLAIN_A: &str = "192.0.2.10:443 4352E58420E68F5E40BF7C74FADDCCD9D1349413";
    const PLAIN_B: &str = "Bridge 198.51.100.7:9001 0123456789ABCDEF0123456789ABCDEF01234567";
    const OBFS4: &str = "obfs4 192.0.2.55:38114 316E643333645F6D79216558614D3931657A5F5F \
                         cert=YXJlIGZyZXF1ZW50bHkgZnVsbCBvZiBsaXR0bGUgbWVzc2FnZXMgeW91IGNhbiBmaW5kLg \
                         iat-mode=0";

    fn temp_dir() -> PathBuf {
        std::env::temp_dir().join(format!("cloak-tor-{:x}", rand::random::<u64>()))
    }

    /// A Tor route whose relay connections are refused and recorded, and
    /// the addresses Arti tried while connecting to `host`.
    async fn dials(tor: Tor, host: &str) -> (Vec<SocketAddr>, Option<io::Error>) {
        let dir = temp_dir();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let route = Arc::new(
            TorRoute::with_transport(tor.dir(&dir), Transport::Refuse(seen.clone()), None).unwrap(),
        );
        let connecting = tokio::spawn({
            let route = route.clone();
            let host = host.to_string();
            async move { route.connect(Host::parse(&host), 443, "").await }
        });
        let deadline = Instant::now() + Duration::from_secs(30);
        let mut error = None;
        // A few seconds of attempts: Arti tries several relays in that time.
        let enough = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline
            && (seen.lock().unwrap().is_empty() || Instant::now() < enough)
        {
            if connecting.is_finished() {
                error = connecting.await.unwrap().err();
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        drop(route);
        let _ = std::fs::remove_dir_all(&dir);
        let seen = seen.lock().unwrap().clone();
        (seen, error)
    }

    #[test]
    fn reads_bridge_lines() {
        assert_eq!(
            BridgeLine::parse(PLAIN_A).unwrap(),
            BridgeLine {
                transport: None,
                addr: Some("192.0.2.10:443".parse().unwrap())
            }
        );
        assert_eq!(
            BridgeLine::parse(PLAIN_B).unwrap().addr,
            Some("198.51.100.7:9001".parse().unwrap())
        );
        let pt = BridgeLine::parse(OBFS4).unwrap();
        assert_eq!(pt.transport.as_deref(), Some("obfs4"));
        assert_eq!(pt.addr, Some("192.0.2.55:38114".parse().unwrap()));
        for bad in [
            "",
            "Bridge",
            "192.0.2.1:443",
            "bridge.example:443 ABCD",
            "obfs4",
        ] {
            assert!(BridgeLine::parse(bad).is_err(), "{bad}");
        }
        assert_eq!(
            summary(&[PLAIN_A.into(), OBFS4.into(), PLAIN_B.into()]).as_deref(),
            Some("3 bridges (obfs4, plain)")
        );
        assert_eq!(summary(&[]), None);
    }

    #[test]
    fn reads_transports_and_lists() {
        assert_eq!(
            split_list(" a ; b\n# no\n\nc;"),
            vec!["a".to_string(), "b".into(), "c".into()]
        );
        let tor = Tor::new()
            .bridges(Vec::<String>::new())
            .transports(["obfs4=/a", "snowflake=/b", "obfs4,webtunnel=/c"])
            .unwrap();
        // A later program for a transport replaces the earlier one.
        assert_eq!(tor.transports.len(), 2);
        assert!(
            tor.transports
                .iter()
                .any(|t| t.path == Path::new("/c") && t.names == ["obfs4", "webtunnel"])
        );
        for bad in ["obfs4", "=/x", "obfs4=", "ob fs4=/x"] {
            assert!(parse_transport(bad).is_err(), "{bad}");
        }
    }

    /// Bridges that can't be used are an error that says what to do, never
    /// a quiet start without them.
    #[tokio::test]
    async fn unusable_bridges_are_errors() {
        let refuse = || Transport::Refuse(Arc::default());
        let route = |tor: Tor| TorRoute::with_transport(tor.dir(temp_dir()), refuse(), None);

        let e = route(Tor::new().bridges(["nonsense"]))
            .err()
            .unwrap()
            .to_string();
        assert!(e.contains("nonsense"), "{e}");

        let e = route(
            Tor::new()
                .bridges([OBFS4])
                .transports(Vec::<String>::new())
                .unwrap(),
        )
        .err()
        .unwrap()
        .to_string();
        if cfg!(feature = "tor-pt") {
            assert!(
                e.contains("lyrebird") && e.contains("--tor-transport obfs4="),
                "{e}"
            );
        } else {
            assert!(e.contains("--features tor-pt"), "{e}");
        }

        let e = route(
            Tor::new()
                .bridges([OBFS4])
                .transport(["obfs4"], "/nowhere/lyrebird"),
        )
        .err()
        .unwrap()
        .to_string();
        if cfg!(feature = "tor-pt") {
            assert!(
                e.contains("/nowhere/lyrebird") && e.contains("lyrebird"),
                "{e}"
            );
        } else {
            assert!(e.contains("tor-pt"), "{e}");
        }

        let e = route(Tor::new().bridges([OBFS4]).over_vpn())
            .err()
            .unwrap()
            .to_string();
        assert!(e.contains("VPN"), "{e}");

        let ok = route(
            Tor::new()
                .bridges([PLAIN_A, PLAIN_B])
                .transports(Vec::<String>::new())
                .unwrap(),
        )
        .unwrap();
        assert_eq!(ok.bridges(), Some("2 bridges (plain)"));
        let none = route(
            Tor::new()
                .bridges(Vec::<String>::new())
                .transports(Vec::<String>::new())
                .unwrap(),
        )
        .unwrap();
        assert_eq!(none.bridges(), None);
    }

    /// With bridges, Arti's connections go to the bridges and nowhere else
    /// (no public relay, directory authority or fallback directory).
    #[tokio::test]
    async fn with_bridges_only_bridges_are_dialled() {
        let bridges: Vec<SocketAddr> = ["192.0.2.10:443", "198.51.100.7:9001"]
            .iter()
            .map(|a| a.parse().unwrap())
            .collect();
        let tor = Tor::new()
            .bridges([PLAIN_A, PLAIN_B])
            .transports(Vec::<String>::new())
            .unwrap();
        let (seen, _) = dials(tor, "name-that-must-not-resolve.invalid").await;
        assert!(!seen.is_empty(), "Arti made no connection attempt");
        assert!(
            seen.iter().all(|a| bridges.contains(a)),
            "connections other than to the bridges: {seen:?}"
        );

        // Without bridges, the public network (so the test above means something).
        let tor = Tor::new()
            .bridges(Vec::<String>::new())
            .transports(Vec::<String>::new())
            .unwrap();
        let (seen, _) = dials(tor, "name-that-must-not-resolve.invalid").await;
        assert!(seen.iter().any(|a| !bridges.contains(a)), "{seen:?}");
    }

    /// An onion address goes to Arti's onion service client (here it can't
    /// reach Tor, so it fails as Tor being unreachable), not refused as an
    /// unsupported or disabled address, and isn't looked up here.
    #[tokio::test]
    async fn onion_addresses_go_into_tor() {
        let before = crate::doh::plain_lookups();
        let tor = Tor::new()
            .bridges(Vec::<String>::new())
            .transports(Vec::<String>::new())
            .unwrap();
        let onion = "duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion";
        let (seen, error) = dials(tor, onion).await;
        assert!(!seen.is_empty(), "Arti made no connection attempt");
        if let Some(e) = error {
            let text = e.to_string().to_ascii_lowercase();
            assert!(
                !text.contains("not supported") && !text.contains("disabled"),
                "{text}"
            );
        }
        assert!(!crate::doh::looked_up_in_the_clear(onion));
        let _ = before;
    }

    #[test]
    fn over_vpn_needs_a_vpn() {
        let dir = std::env::temp_dir().join(format!("cloak-tor-{:x}", rand::random::<u64>()));
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let _guard = rt.enter();
        let err = TorRoute::new(Tor::new().dir(&dir).over_vpn(), None)
            .err()
            .unwrap();
        assert!(err.to_string().contains("VPN"), "{err}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
