use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::ops::Deref;
use std::sync::Arc;
use std::time::Duration;

use crate::pool::{Pool, Settings};
use crate::socks::{SocksAuth, SocksServer};
use crate::strategy::{DEFAULT_STICKY, RoundRobin, Sticky, Strategy};
use crate::tunnel::{Host, Stream};
use crate::{Endpoint, Error, Provider, Result};

/// Opens TCP connections through VPN tunnels (or, with the `tor` feature,
/// over Tor), without HTTP on top: the building block for proxies and
/// tunnels. Get one from [`ClientBuilder::build_connector`] or
/// [`Client::connector`].
///
/// Cheap to clone; clones share tunnels.
#[derive(Clone)]
pub struct Connector {
    route: Route,
}

#[derive(Clone)]
enum Route {
    Vpn(Arc<Pool>),
    #[cfg(feature = "tor")]
    Tor(Arc<crate::tor::TorRoute>),
}

impl Connector {
    /// The endpoints connections rotate through. Over Tor, the endpoints
    /// Tor is reached through (none when reached directly).
    pub fn endpoints(&self) -> &[Endpoint] {
        match &self.route {
            Route::Vpn(pool) => pool.endpoints(),
            #[cfg(feature = "tor")]
            Route::Tor(tor) => tor.endpoints(),
        }
    }

    /// Whether connections go over Tor rather than out of a VPN endpoint.
    pub fn is_tor(&self) -> bool {
        match &self.route {
            Route::Vpn(_) => false,
            #[cfg(feature = "tor")]
            Route::Tor(_) => true,
        }
    }

    /// Opens a TCP connection to `host:port` (a name or an IP literal) through
    /// the endpoint the strategy picks. Names are resolved inside the tunnel
    /// (over Tor: by the exit relay).
    pub async fn connect(&self, host: &str, port: u16) -> io::Result<Stream> {
        self.connect_host(Host::parse(host), port).await
    }

    pub(crate) async fn connect_host(&self, host: Host, port: u16) -> io::Result<Stream> {
        match &self.route {
            Route::Vpn(pool) => pool.connect(host, port).await,
            #[cfg(feature = "tor")]
            Route::Tor(tor) => tor.connect(host, port).await,
        }
    }

    /// Like [`Connector::connect`], also saying which endpoint carries the
    /// connection. Over Tor there is none: that fails with
    /// [`io::ErrorKind::Unsupported`].
    pub async fn connect_via(&self, host: &str, port: u16) -> io::Result<(Stream, &Endpoint)> {
        match &self.route {
            Route::Vpn(pool) => {
                let (stream, index) = pool.connect_via(Host::parse(host), port).await?;
                Ok((stream, &pool.endpoints()[index]))
            }
            #[cfg(feature = "tor")]
            Route::Tor(_) => Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "connections over Tor have no VPN endpoint",
            )),
        }
    }

    /// Starts a SOCKS5 proxy on `addr` that sends every connection through
    /// this connector. With `auth`, clients must log in with it.
    ///
    /// Without auth, any local program (and, on a non-loopback address, any
    /// machine that can reach it) can use your VPN connections.
    pub async fn serve_socks(
        &self,
        addr: SocketAddr,
        auth: Option<SocksAuth>,
    ) -> io::Result<SocksServer> {
        SocksServer::start(self.clone(), addr, auth).await
    }

    /// A [`Client`] (reqwest) whose connections go through this connector.
    pub async fn client(&self) -> Result<Client> {
        self.client_with(Vec::new()).await
    }

    /// A [`BrowserClient`](crate::BrowserClient) (wreq) that looks like
    /// `browser` and whose connections go through this connector. `configure`
    /// adjusts its builder (timeouts, redirects…); proxy settings made there
    /// are overridden.
    #[cfg(feature = "impersonate")]
    pub async fn browser_client(
        &self,
        browser: crate::Impersonate,
        configure: impl FnOnce(wreq::ClientBuilder) -> wreq::ClientBuilder,
    ) -> Result<crate::BrowserClient> {
        let emulation = crate::impersonate::emulation(browser)
            .ok_or_else(|| Error::Config("no browser to impersonate".into()))?;
        let (server, auth) = self.private_socks().await?;
        let proxy = wreq::Proxy::all(format!("socks5h://{}", server.addr()))?
            .basic_auth(&auth.username, &auth.password);
        // The emulation first: it replaces TLS, HTTP/2 and header settings.
        let builder = configure(wreq::Client::builder().emulation(emulation));
        // As for `client_with`: nothing may bypass the tunnel.
        let http = builder.no_proxy().proxy(proxy).build()?;
        Ok(crate::BrowserClient {
            http,
            browser,
            connector: self.clone(),
            _server: Arc::new(server),
        })
    }

    /// A connector over a given Tor route (tests).
    #[cfg(all(test, feature = "tor"))]
    pub(crate) fn over_tor(route: crate::tor::TorRoute) -> Connector {
        Connector {
            route: Route::Tor(Arc::new(route)),
        }
    }

    /// A local SOCKS proxy into this connector, with random credentials so
    /// other local processes can't use the tunnels.
    async fn private_socks(&self) -> io::Result<(SocksServer, SocksAuth)> {
        let auth = SocksAuth::random();
        let server = self
            .serve_socks((Ipv4Addr::LOCALHOST, 0).into(), Some(auth.clone()))
            .await?;
        Ok((server, auth))
    }

    async fn client_with(&self, configure: Vec<Configure>) -> Result<Client> {
        let (server, auth) = self.private_socks().await?;
        let proxy = reqwest::Proxy::all(format!("socks5h://{}", server.addr()))?
            .basic_auth(&auth.username, &auth.password);

        let mut builder = reqwest::Client::builder();
        for configure in configure {
            builder = configure(builder);
        }
        // `no_proxy` clears any proxies set by the caller and the system ones,
        // so nothing can bypass the tunnel.
        let http = builder.no_proxy().proxy(proxy).build()?;

        Ok(Client {
            http,
            connector: self.clone(),
            _server: Arc::new(server),
        })
    }
}

/// A `reqwest::Client` whose connections go out through VPN tunnels.
///
/// Derefs to `reqwest::Client`, so it is used the same way. reqwest keeps
/// connections alive and reuses them; the strategy is consulted for each *new*
/// connection. By default a site keeps its endpoint for a while (see
/// [`ClientBuilder::strategy`]); to get a fresh pick for every request, set a
/// strategy that isn't [`Sticky`] and `.reqwest(|b| b.pool_max_idle_per_host(0))`.
///
/// Cheap to clone; the tunnels shut down when the last clone is dropped.
#[derive(Clone)]
pub struct Client {
    http: reqwest::Client,
    connector: Connector,
    _server: Arc<SocksServer>,
}

impl Client {
    pub fn builder() -> ClientBuilder {
        ClientBuilder::default()
    }

    /// The endpoints the client rotates through.
    pub fn endpoints(&self) -> &[Endpoint] {
        self.connector.endpoints()
    }

    /// Raw TCP connections through the same tunnels and strategy.
    pub fn connector(&self) -> &Connector {
        &self.connector
    }

    pub fn reqwest(&self) -> &reqwest::Client {
        &self.http
    }
}

impl Deref for Client {
    type Target = reqwest::Client;

    fn deref(&self) -> &reqwest::Client {
        &self.http
    }
}

type Configure = Box<dyn FnOnce(reqwest::ClientBuilder) -> reqwest::ClientBuilder + Send>;

pub struct ClientBuilder {
    providers: Vec<Box<dyn Provider>>,
    strategy: Box<dyn Strategy>,
    configure: Vec<Configure>,
    settings: Settings,
    countries: Vec<String>,
    only_providers: Vec<String>,
    /// Multihop: the entry provider and its allowed countries.
    entry: Option<(String, Vec<String>)>,
    #[cfg(feature = "tor")]
    tor: Option<crate::tor::Tor>,
}

impl Default for ClientBuilder {
    fn default() -> Self {
        ClientBuilder {
            providers: Vec::new(),
            strategy: Box::new(Sticky::new(RoundRobin::default(), DEFAULT_STICKY)),
            configure: Vec::new(),
            countries: Vec::new(),
            only_providers: Vec::new(),
            entry: None,
            #[cfg(feature = "tor")]
            tor: None,
            settings: Settings {
                handshake_timeout: Duration::from_secs(5),
                connect_timeout: Duration::from_secs(15),
                max_attempts: 5,
                cooldown: Duration::from_secs(300),
                bypass: None,
            },
        }
    }
}

impl ClientBuilder {
    /// Adds a provider. Endpoints from all providers are pooled, in the order
    /// the providers were added.
    pub fn provider(mut self, provider: impl Provider) -> Self {
        self.providers.push(Box::new(provider));
        self
    }

    /// How each new connection picks its endpoint. Defaults to [`Sticky`]
    /// around [`RoundRobin`]: each site keeps one endpoint while in use
    /// (until idle for [`DEFAULT_STICKY`]), and new sites take the next one.
    pub fn strategy(mut self, strategy: impl Strategy) -> Self {
        self.strategy = Box::new(strategy);
        self
    }

    /// Like [`strategy`](Self::strategy), for a strategy chosen at run time.
    pub fn strategy_boxed(mut self, strategy: Box<dyn Strategy>) -> Self {
        self.strategy = strategy;
        self
    }

    /// Customise the underlying `reqwest::ClientBuilder` (timeouts, headers…).
    /// Proxy settings made here are overridden.
    pub fn reqwest(
        mut self,
        f: impl FnOnce(reqwest::ClientBuilder) -> reqwest::ClientBuilder + Send + 'static,
    ) -> Self {
        self.configure.push(Box::new(f));
        self
    }

    /// How long to wait for a WireGuard handshake before trying another
    /// endpoint. Default 5s.
    pub fn handshake_timeout(mut self, timeout: Duration) -> Self {
        self.settings.handshake_timeout = timeout;
        self
    }

    /// How long a TCP connect inside the tunnel may take. Default 15s.
    pub fn connect_timeout(mut self, timeout: Duration) -> Self {
        self.settings.connect_timeout = timeout;
        self
    }

    /// How many endpoints to try for one connection when tunnels fail. Default 5.
    pub fn max_attempts(mut self, attempts: usize) -> Self {
        self.settings.max_attempts = attempts;
        self
    }

    /// How long an endpoint whose tunnel failed is skipped. Default 5 min.
    pub fn cooldown(mut self, cooldown: Duration) -> Self {
        self.settings.cooldown = cooldown;
        self
    }

    /// Fetches every provider's servers. Tunnels themselves are brought up
    /// lazily, on first use. Settings made with [`reqwest`](Self::reqwest)
    /// don't apply to a connector.
    /// Only uses endpoints whose traffic leaves the VPN in one of these
    /// countries (ISO 3166 codes, e.g. "US", "ch"; "UK" means "GB"). For
    /// multi-hop routes that is the exit's country. Endpoints of unknown
    /// country (plain WireGuard configs) are left out once this is set.
    /// Calling it again adds countries.
    pub fn countries<I, S>(mut self, countries: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        self.countries.extend(
            countries
                .into_iter()
                .map(|c| crate::provider::iso_country(c.as_ref().trim()))
                .filter(|c| !c.is_empty()),
        );
        self
    }

    /// Only uses endpoints of these providers (by provider name, e.g.
    /// "proton", or a `--wg-config` label). Calling it again adds names.
    pub fn only_providers<I, S>(mut self, providers: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        self.only_providers.extend(
            providers
                .into_iter()
                .map(|p| p.as_ref().trim().to_ascii_lowercase())
                .filter(|p| !p.is_empty()),
        );
        self
    }

    /// Multihop across providers: every connection enters through a server
    /// of `provider` (in one of `countries`, if any are given) and leaves
    /// through an endpoint of another provider, WireGuard inside WireGuard.
    /// The entry provider sees your address but not your destinations; the
    /// exit provider sees your destinations but only the entry server's
    /// address. The entry provider must be one of those added with
    /// [`provider`](Self::provider); its servers are then used only as
    /// entries. The country and provider filters apply to the exits.
    pub fn entry<I, S>(mut self, provider: &str, countries: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let countries = countries
            .into_iter()
            .map(|c| crate::provider::iso_country(c.as_ref().trim()))
            .filter(|c| !c.is_empty())
            .collect();
        self.entry = Some((provider.trim().to_ascii_lowercase(), countries));
        self
    }

    /// Marks the tunnels' UDP sockets with Linux's `SO_MARK` (needs
    /// `CAP_NET_ADMIN`), so policy routing can send them around a
    /// system-wide VPN route instead of into it.
    pub fn socket_mark(mut self, mark: u32) -> Self {
        self.settings.bypass = Some(crate::Bypass::Mark(mark));
        self
    }

    /// Keeps the tunnels' UDP sockets off a system-wide VPN route, by mark
    /// (Linux) or by pinning them to the physical interface (macOS,
    /// Windows).
    pub fn bypass(mut self, bypass: crate::Bypass) -> Self {
        self.settings.bypass = Some(bypass);
        self
    }

    /// Sends connections over Tor instead of out of a VPN endpoint (feature
    /// `tor`). Providers are then only used with [`Tor::over_vpn`], to
    /// reach Tor; without it they are ignored. Strategy settings don't
    /// apply to the Tor side: each site gets its own circuits instead.
    ///
    /// [`Tor::over_vpn`]: crate::tor::Tor::over_vpn
    #[cfg(feature = "tor")]
    pub fn tor(mut self, tor: crate::tor::Tor) -> Self {
        self.tor = Some(tor);
        self
    }

    pub async fn build_connector(self) -> Result<Connector> {
        self.split().await.map(|(connector, _)| connector)
    }

    #[cfg_attr(not(feature = "tor"), allow(unused_mut))]
    async fn split(mut self) -> Result<(Connector, Vec<Configure>)> {
        let configure = std::mem::take(&mut self.configure);
        #[cfg(feature = "tor")]
        if let Some(tor) = self.tor.take() {
            let vpn = if tor.is_over_vpn() {
                Some(self.pool().await?)
            } else {
                None
            };
            let route = crate::tor::TorRoute::new(tor, vpn)?;
            return Ok((
                Connector {
                    route: Route::Tor(Arc::new(route)),
                },
                configure,
            ));
        }
        let route = Route::Vpn(self.pool().await?);
        Ok((Connector { route }, configure))
    }

    /// Fetches every provider's servers into a pool.
    async fn pool(self) -> Result<Arc<Pool>> {
        // Server lists are public data, fetched directly rather than via a VPN.
        // `no_proxy`: provider logins must not go to an inherited HTTPS_PROXY.
        let direct = reqwest::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(30))
            .build()?;
        let mut endpoints = Vec::new();
        for provider in &self.providers {
            endpoints.extend(provider.endpoints(&direct).await?);
        }
        if endpoints.is_empty() {
            return Err(Error::NoEndpoints);
        }
        let entries = match &self.entry {
            Some((provider, countries)) => entries(&endpoints, provider, countries)?,
            None => Vec::new(),
        };
        if !self.only_providers.is_empty() {
            let mut available: Vec<String> = endpoints.iter().map(|e| e.provider.clone()).collect();
            endpoints.retain(|e| {
                self.only_providers
                    .iter()
                    .any(|want| want.eq_ignore_ascii_case(&e.provider))
            });
            if endpoints.is_empty() {
                available.sort();
                available.dedup();
                return Err(Error::Config(format!(
                    "no endpoints from {}; configured providers: {}",
                    self.only_providers.join(", "),
                    available.join(", ")
                )));
            }
        }
        if !self.countries.is_empty() {
            let mut available: Vec<String> =
                endpoints.iter().filter_map(|e| e.country.clone()).collect();
            endpoints.retain(|e| {
                e.country.as_deref().is_some_and(|c| {
                    self.countries
                        .iter()
                        .any(|want| want.eq_ignore_ascii_case(c))
                })
            });
            if endpoints.is_empty() {
                available.sort();
                available.dedup();
                return Err(Error::Config(format!(
                    "no endpoint exits in {}; available: {}",
                    self.countries.join(", "),
                    available.join(", ")
                )));
            }
        }
        if let Some((provider, _)) = &self.entry {
            exits_apart(&mut endpoints, provider);
        }
        Ok(Pool::new(endpoints, entries, self.strategy, self.settings))
    }

    /// Fetches every provider's servers and starts the local proxy. Tunnels
    /// themselves are brought up lazily, on first use.
    ///
    /// Must be called within a Tokio runtime.
    pub async fn build(self) -> Result<Client> {
        let (connector, configure) = self.split().await?;
        connector.client_with(configure).await
    }
}

/// The entry servers for multihop: `provider`'s, in `countries` if any.
fn entries(endpoints: &[Endpoint], provider: &str, countries: &[String]) -> Result<Vec<Endpoint>> {
    let of_provider = |e: &Endpoint| e.provider.eq_ignore_ascii_case(provider);
    let ours: Vec<Endpoint> = endpoints
        .iter()
        .filter(|e| of_provider(e))
        .cloned()
        .collect();
    if ours.is_empty() {
        let mut available: Vec<&str> = endpoints.iter().map(|e| e.provider.as_str()).collect();
        available.sort();
        available.dedup();
        return Err(Error::Config(format!(
            "the entry provider {provider} is not configured (configured: {}); \
             set its credentials too",
            available.join(", ")
        )));
    }
    let entries: Vec<Endpoint> = ours
        .iter()
        .filter(|e| {
            countries.is_empty()
                || e.country
                    .as_deref()
                    .is_some_and(|c| countries.iter().any(|w| w.eq_ignore_ascii_case(c)))
        })
        .cloned()
        .collect();
    if entries.is_empty() {
        let mut available: Vec<String> = ours.iter().filter_map(|e| e.country.clone()).collect();
        available.sort();
        available.dedup();
        return Err(Error::Config(format!(
            "no {provider} entry server in {}; available: {}",
            countries.join(", "),
            available.join(", ")
        )));
    }
    Ok(entries)
}

/// Leaves only the exits in `endpoints`: those not of the entry provider.
/// If there are no others, its servers are both, with a warning: one
/// company then sees both ends.
fn exits_apart(endpoints: &mut Vec<Endpoint>, provider: &str) {
    let of_provider = |e: &Endpoint| e.provider.eq_ignore_ascii_case(provider);
    if endpoints.iter().all(of_provider) {
        let native = match provider {
            "mullvad" => " (--mullvad-multihop)",
            "ivpn" => " (--ivpn-multihop)",
            "proton" => " (--proton-secure-core)",
            _ => "",
        };
        tracing::warn!(
            "the entry and exit are both {provider}, so it sees your address and your \
             destinations: configure another provider for the exit, or use {provider}'s \
             own multi-hop{native}"
        );
    } else {
        endpoints.retain(|e| !of_provider(e));
    }
}
