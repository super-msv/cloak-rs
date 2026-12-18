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

/// Opens TCP connections through VPN tunnels, without HTTP on top: the
/// building block for proxies and tunnels. Get one from
/// [`ClientBuilder::build_connector`] or [`Client::connector`].
///
/// Cheap to clone; clones share tunnels.
#[derive(Clone)]
pub struct Connector {
    pool: Arc<Pool>,
}

impl Connector {
    /// The endpoints connections rotate through.
    pub fn endpoints(&self) -> &[Endpoint] {
        self.pool.endpoints()
    }

    /// Opens a TCP connection to `host:port` (a name or an IP literal) through
    /// the endpoint the strategy picks. Names are resolved inside the tunnel.
    pub async fn connect(&self, host: &str, port: u16) -> io::Result<Stream> {
        self.pool.connect(Host::parse(host), port).await
    }

    /// Like [`Connector::connect`], also saying which endpoint carries the
    /// connection.
    pub async fn connect_via(&self, host: &str, port: u16) -> io::Result<(Stream, &Endpoint)> {
        let (stream, index) = self.pool.connect_via(Host::parse(host), port).await?;
        Ok((stream, &self.pool.endpoints()[index]))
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
        SocksServer::start(self.pool.clone(), addr, auth).await
    }

    /// A [`Client`] (reqwest) whose connections go through this connector.
    pub async fn client(&self) -> Result<Client> {
        self.client_with(Vec::new()).await
    }

    async fn client_with(&self, configure: Vec<Configure>) -> Result<Client> {
        // Random credentials, so other local processes can't use the tunnels.
        let auth = SocksAuth::random();
        let server = self
            .serve_socks((Ipv4Addr::LOCALHOST, 0).into(), Some(auth.clone()))
            .await?;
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
}

impl Default for ClientBuilder {
    fn default() -> Self {
        ClientBuilder {
            providers: Vec::new(),
            strategy: Box::new(Sticky::new(RoundRobin::default(), DEFAULT_STICKY)),
            configure: Vec::new(),
            countries: Vec::new(),
            only_providers: Vec::new(),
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

    pub async fn build_connector(self) -> Result<Connector> {
        self.split().await.map(|(connector, _)| connector)
    }

    async fn split(self) -> Result<(Connector, Vec<Configure>)> {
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
        let pool = Pool::new(endpoints, self.strategy, self.settings);
        Ok((Connector { pool }, self.configure))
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
