use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::ops::Deref;
use std::sync::Arc;
use std::time::Duration;

use crate::pool::{Pool, Settings};
use crate::provider::Fetch;
use crate::socks::{SocksAuth, SocksServer};
use crate::strategy::{DEFAULT_STICKY, Random, RoundRobin, Sticky, Strategy};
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

    /// Whether every tunnel gets a post-quantum key exchange on top of
    /// WireGuard's ([`ClientBuilder::quantum_resistant`]). Over Tor, never.
    pub fn is_quantum_resistant(&self) -> bool {
        match &self.route {
            Route::Vpn(pool) => pool.is_quantum_resistant(),
            #[cfg(feature = "tor")]
            Route::Tor(_) => false,
        }
    }

    /// Over Tor through bridges, what they are (e.g. `2 bridges (obfs4)`);
    /// `None` otherwise.
    pub fn tor_bridges(&self) -> Option<&str> {
        match &self.route {
            Route::Vpn(_) => None,
            #[cfg(feature = "tor")]
            Route::Tor(tor) => tor.bridges(),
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
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # async fn run(connector: cloak_reqwest::Connector) -> std::io::Result<()> {
    /// use bytes::Bytes;
    ///
    /// let mut stream = connector.connect("example.com", 80).await?;
    /// stream.tx.send(Bytes::from("HEAD / HTTP/1.0\r\nHost: example.com\r\n\r\n")).await?;
    /// while let Some(chunk) = stream.rx.recv().await {
    ///     print!("{}", String::from_utf8_lossy(&chunk));
    /// }
    /// # Ok(()) }
    /// ```
    pub async fn connect(&self, host: &str, port: u16) -> io::Result<Stream> {
        self.connect_host(Host::parse(host), port, "").await
    }

    /// Like [`Connector::connect`], keeping connections with different
    /// `isolation` keys apart: each key gets its own endpoint for a site
    /// (with a [`Sticky`] strategy, the default) and its own Tor circuits,
    /// so the destination can't link them by address. Connections with the
    /// same key to the same site share as usual. "" is no key.
    pub async fn connect_isolated(
        &self,
        host: &str,
        port: u16,
        isolation: &str,
    ) -> io::Result<Stream> {
        self.connect_host(Host::parse(host), port, isolation).await
    }

    /// Starts the tunnel a connection to `host:port` under `isolation`
    /// would go through, without connecting: so several can come up at
    /// once, before connections that must go one at a time. Only the VPN
    /// servers see anything (a handshake); the destination sees nothing.
    /// Best effort: a tunnel that won't start is left for the connection
    /// to deal with. Over Tor, nothing.
    pub async fn prepare(&self, host: &str, port: u16, isolation: &str) {
        match &self.route {
            Route::Vpn(pool) => pool.prepare(host, port, isolation).await,
            #[cfg(feature = "tor")]
            Route::Tor(_) => {}
        }
    }

    /// Like [`Connector::connect_isolated`], also saying which endpoint
    /// carries the connection (`None` over Tor), e.g. to tell someone where
    /// a request left from.
    pub async fn connect_isolated_via(
        &self,
        host: &str,
        port: u16,
        isolation: &str,
    ) -> io::Result<(Stream, Option<&Endpoint>)> {
        match &self.route {
            Route::Vpn(pool) => {
                let (stream, index) = pool.connect_via(Host::parse(host), port, isolation).await?;
                Ok((stream, Some(&pool.endpoints()[index])))
            }
            #[cfg(feature = "tor")]
            Route::Tor(tor) => Ok((tor.connect(Host::parse(host), port, isolation).await?, None)),
        }
    }

    /// Like [`Connector::connect_isolated_via`], for a destination a
    /// website (or anyone untrusted) chose: a name that the VPN's resolver
    /// answers with an address on this machine or a private network (see
    /// [`address::is_public`](crate::address::is_public)) is refused with
    /// [`io::ErrorKind::PermissionDenied`], so a name can't lead into the
    /// VPN provider's network, nor rebind to somewhere private. Over Tor
    /// the exit looks the name up, and Tor exits refuse private addresses
    /// by default. IP literals aren't checked here: check them first.
    pub async fn connect_public_via(
        &self,
        host: &str,
        port: u16,
        isolation: &str,
    ) -> io::Result<(Stream, Option<&Endpoint>)> {
        let host = match Host::parse(host) {
            Host::Name(name) => Host::PublicName(name),
            other => other,
        };
        match &self.route {
            Route::Vpn(pool) => {
                let (stream, index) = pool.connect_via(host, port, isolation).await?;
                Ok((stream, Some(&pool.endpoints()[index])))
            }
            #[cfg(feature = "tor")]
            Route::Tor(tor) => Ok((tor.connect(host, port, isolation).await?, None)),
        }
    }

    pub(crate) async fn connect_host(
        &self,
        host: Host,
        port: u16,
        isolation: &str,
    ) -> io::Result<Stream> {
        match &self.route {
            Route::Vpn(pool) => pool
                .connect_via(host, port, isolation)
                .await
                .map(|(stream, _)| stream),
            #[cfg(feature = "tor")]
            Route::Tor(tor) => tor.connect(host, port, isolation).await,
        }
    }

    /// Like [`Connector::connect`], also saying which endpoint carries the
    /// connection. Over Tor there is none: that fails with
    /// [`io::ErrorKind::Unsupported`].
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # async fn run(connector: cloak_reqwest::Connector) -> std::io::Result<()> {
    /// let (stream, endpoint) = connector.connect_via("example.com", 443).await?;
    /// println!("through {} in {:?}", endpoint.name, endpoint.country);
    /// # Ok(()) }
    /// ```
    pub async fn connect_via(&self, host: &str, port: u16) -> io::Result<(Stream, &Endpoint)> {
        match &self.route {
            Route::Vpn(pool) => {
                let (stream, index) = pool.connect_via(Host::parse(host), port, "").await?;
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
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # async fn run(connector: cloak_reqwest::Connector) -> std::io::Result<()> {
    /// use cloak_reqwest::SocksAuth;
    ///
    /// let auth = SocksAuth::random();
    /// let server = connector.serve_socks("127.0.0.1:1080".parse().unwrap(), Some(auth.clone())).await?;
    /// // socks5h: names are resolved through the VPN, not locally.
    /// let proxy = format!("socks5h://{}:{}@{}", auth.username, auth.password, server.addr());
    /// # Ok(()) }
    /// ```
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
    #[cfg_attr(docsrs, doc(cfg(feature = "impersonate")))]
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
    #[cfg(all(test, feature = "tor", feature = "impersonate"))]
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
    /// Starts configuring a client: add providers, then
    /// [`build`](ClientBuilder::build).
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # async fn run() -> cloak_reqwest::Result<()> {
    /// use cloak_reqwest::Client;
    /// use cloak_reqwest::provider::Proton;
    ///
    /// let client = Client::builder()
    ///     .provider(Proton::new().key("<private key>", "10.2.0.2")?)
    ///     .build()
    ///     .await?;
    /// let status = client.get("https://example.com").send().await?.status();
    /// # Ok(()) }
    /// ```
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

    /// The underlying `reqwest::Client` (the same one `Deref` gives).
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

/// Configures a [`Client`] or a [`Connector`]: providers, the strategy,
/// filters, timeouts, multihop and Tor. Get one from [`Client::builder`].
pub struct ClientBuilder {
    providers: Vec<Box<dyn Provider>>,
    strategy: Box<dyn Strategy>,
    configure: Vec<Configure>,
    settings: Settings,
    countries: Vec<String>,
    only_providers: Vec<String>,
    /// Multihop: the entry provider and its allowed countries.
    entry: Option<(String, Vec<String>)>,
    /// Where public server lists are cached.
    server_cache: Option<std::path::PathBuf>,
    /// How provider API calls get out when no tunnel is given for them.
    bootstrap: Option<crate::Bootstrap>,
    /// How names are looked up before a tunnel exists (None: as the
    /// bootstrap says, else over DNS over HTTPS).
    bootstrap_dns: Option<crate::doh::BootstrapDns>,
    /// Tunnels provider API calls go through instead.
    api_through: Option<Connector>,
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
            server_cache: crate::provider::cache_dir(),
            bootstrap: None,
            bootstrap_dns: None,
            api_through: None,
            #[cfg(feature = "tor")]
            tor: None,
            settings: Settings {
                handshake_timeout: Duration::from_secs(5),
                connect_timeout: Duration::from_secs(15),
                max_attempts: 5,
                cooldown: Duration::from_secs(300),
                bypass: None,
                quantum: false,
                remember: None,
            },
        }
    }
}

impl ClientBuilder {
    /// Adds a provider. Endpoints from all providers are pooled, in the order
    /// the providers were added.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # async fn run() -> cloak_reqwest::Result<()> {
    /// use cloak_reqwest::Client;
    /// use cloak_reqwest::provider::{Ivpn, Proton};
    ///
    /// let client = Client::builder()
    ///     .provider(Ivpn::new("<private key>", "172.x.y.z")?.preshared_key("<preshared key>")?)
    ///     .provider(Proton::new().key("<private key>", "10.2.0.2")?)
    ///     .build()
    ///     .await?;
    /// # Ok(()) }
    /// ```
    pub fn provider(mut self, provider: impl Provider) -> Self {
        self.providers.push(Box::new(provider));
        self
    }

    /// How each new connection picks its endpoint. Defaults to [`Sticky`]
    /// around [`RoundRobin`]: each site keeps one endpoint while in use
    /// (until idle for [`DEFAULT_STICKY`]), and new sites take the next one.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # async fn run(proton: cloak_reqwest::provider::Proton) -> cloak_reqwest::Result<()> {
    /// use std::time::Duration;
    /// use cloak_reqwest::Client;
    /// use cloak_reqwest::strategy::{Random, Sticky};
    ///
    /// // Each site keeps a random endpoint until it has been unused for an hour.
    /// let client = Client::builder()
    ///     .provider(proton)
    ///     .strategy(Sticky::new(Random, Duration::from_secs(3600)))
    ///     .build()
    ///     .await?;
    /// # Ok(()) }
    /// ```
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
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # async fn run(proton: cloak_reqwest::provider::Proton) -> cloak_reqwest::Result<()> {
    /// use std::time::Duration;
    /// use cloak_reqwest::Client;
    ///
    /// let client = Client::builder()
    ///     .provider(proton)
    ///     .reqwest(|b| b.timeout(Duration::from_secs(30)).user_agent("my-tool/1.0"))
    ///     .build()
    ///     .await?;
    /// # Ok(()) }
    /// ```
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

    /// Only uses endpoints whose traffic leaves the VPN in one of these
    /// countries (ISO 3166 codes, e.g. "US", "ch"; "UK" means "GB"). For
    /// multi-hop routes that is the exit's country. Endpoints of unknown
    /// country (plain WireGuard configs) are left out once this is set.
    /// Calling it again adds countries.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # async fn run(proton: cloak_reqwest::provider::Proton) -> cloak_reqwest::Result<()> {
    /// use cloak_reqwest::Client;
    ///
    /// let client = Client::builder().provider(proton).countries(["ch", "is"]).build().await?;
    /// # Ok(()) }
    /// ```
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
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # async fn run(proton: cloak_reqwest::provider::Proton, ivpn: cloak_reqwest::provider::Ivpn) -> cloak_reqwest::Result<()> {
    /// use cloak_reqwest::Client;
    ///
    /// // Both configured, only Proton used (handy when the list comes from settings).
    /// let client = Client::builder()
    ///     .provider(proton)
    ///     .provider(ivpn)
    ///     .only_providers(["proton"])
    ///     .build()
    ///     .await?;
    /// # Ok(()) }
    /// ```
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
    ///
    /// The exit providers' own API calls (server lists, logins, key
    /// registration) go through an entry tunnel too, so they never see
    /// your address either.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # async fn run(mullvad: cloak_reqwest::provider::Mullvad, proton: cloak_reqwest::provider::Proton) -> cloak_reqwest::Result<()> {
    /// use cloak_reqwest::Client;
    ///
    /// // Into Mullvad in Sweden, out of Proton in Switzerland.
    /// let client = Client::builder()
    ///     .provider(mullvad)
    ///     .provider(proton)
    ///     .entry("mullvad", ["se"])
    ///     .countries(["ch"])
    ///     .build()
    ///     .await?;
    /// # Ok(()) }
    /// ```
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

    /// Where providers' public server lists are cached (see
    /// [`Fetch`]); None: not at all, every list is fetched each time.
    /// Default: [`cache_dir`](crate::provider::cache_dir).
    pub fn server_cache(mut self, dir: Option<std::path::PathBuf>) -> Self {
        self.server_cache = dir;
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

    /// Sends the providers' API calls (logins, server lists) and the
    /// lookups of server names around a system-wide VPN route and its kill
    /// switch, as [`Bootstrap`](crate::Bootstrap) says, instead of out of
    /// the system's default route with the system's resolver.
    pub fn bootstrap(mut self, bootstrap: crate::Bootstrap) -> Self {
        self.bootstrap = Some(bootstrap);
        self
    }

    /// How the names cloak needs before a tunnel exists (providers' API
    /// hosts, servers' names) are looked up. By default over DNS over
    /// HTTPS to well-known resolvers at pinned addresses
    /// ([`DohResolver::defaults`](crate::doh::DohResolver::defaults)), so
    /// your network sees only a TLS connection to the resolver;
    /// [`BootstrapDns::System`](crate::doh::BootstrapDns::System) uses the
    /// system's resolver (or a [`bootstrap`](Self::bootstrap)'s plain DNS
    /// servers) instead, in the clear. Lookups inside the tunnels (the
    /// sites you visit) always go to the VPN's resolver, through the
    /// tunnel.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # async fn run(mullvad: cloak_reqwest::provider::Mullvad) -> cloak_reqwest::Result<()> {
    /// use cloak_reqwest::Client;
    /// use cloak_reqwest::doh::{BootstrapDns, DohResolver};
    ///
    /// let client = Client::builder()
    ///     .provider(mullvad)
    ///     .bootstrap_dns(BootstrapDns::Encrypted(vec![DohResolver::mullvad()]))
    ///     .build()
    ///     .await?;
    /// # Ok(()) }
    /// ```
    pub fn bootstrap_dns(mut self, dns: crate::doh::BootstrapDns) -> Self {
        self.bootstrap_dns = Some(dns);
        self
    }

    /// Asks for a post-quantum key exchange on top of WireGuard's, where
    /// the provider offers one (Mullvad, for now; see
    /// [`Quantum`](crate::Quantum)), and leaves out every server that
    /// doesn't: no connection then relies on Curve25519 alone. A server
    /// whose exchange fails is treated as down; nothing falls back to a
    /// classical handshake. Building fails if no server is left.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # async fn run(mullvad: cloak_reqwest::provider::Mullvad) -> cloak_reqwest::Result<()> {
    /// use cloak_reqwest::Client;
    ///
    /// let client = Client::builder().provider(mullvad).quantum_resistant(true).build().await?;
    /// assert!(client.connector().is_quantum_resistant());
    /// # Ok(()) }
    /// ```
    pub fn quantum_resistant(mut self, on: bool) -> Self {
        self.settings.quantum = on;
        self
    }

    /// Sends the providers' API calls through `connector`'s tunnels (names
    /// resolved there too), so the providers never see your address: for
    /// rebuilding a pool while another one is up.
    pub fn api_through(mut self, connector: Connector) -> Self {
        self.api_through = Some(connector);
        self
    }

    /// Sends connections over Tor instead of out of a VPN endpoint (feature
    /// `tor`). Providers are then only used with [`Tor::over_vpn`], to
    /// reach Tor; without it they are ignored. Strategy settings don't
    /// apply to the Tor side: each site gets its own circuits instead.
    ///
    /// [`Tor::over_vpn`]: crate::tor::Tor::over_vpn
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # async fn run(proton: cloak_reqwest::provider::Proton) -> cloak_reqwest::Result<()> {
    /// use cloak_reqwest::Client;
    /// use cloak_reqwest::tor::Tor;
    ///
    /// // Tor, reached through the VPN: the VPN provider sees Tor traffic, the
    /// // Tor entry sees a VPN server.
    /// let client = Client::builder().provider(proton).tor(Tor::new().over_vpn()).build().await?;
    /// # Ok(()) }
    /// ```
    #[cfg(feature = "tor")]
    #[cfg_attr(docsrs, doc(cfg(feature = "tor")))]
    pub fn tor(mut self, tor: crate::tor::Tor) -> Self {
        self.tor = Some(tor);
        self
    }

    /// Fetches every provider's servers and returns a [`Connector`], for raw
    /// TCP connections without HTTP. Tunnels themselves are brought up
    /// lazily, on first use. Settings made with [`reqwest`](Self::reqwest)
    /// don't apply to a connector.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # async fn run(proton: cloak_reqwest::provider::Proton) -> cloak_reqwest::Result<()> {
    /// use cloak_reqwest::Client;
    ///
    /// let connector = Client::builder().provider(proton).build_connector().await?;
    /// let stream = connector.connect("example.com", 443).await?;
    /// # Ok(()) }
    /// ```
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
    ///
    /// Server lists come from the cache when there is a copy (stale ones
    /// are refreshed through the pool's own tunnels once it exists), else
    /// from the providers' APIs: directly, as you're their customer (with
    /// a [`bootstrap`](Self::bootstrap): around a system-wide VPN), or
    /// through [`api_through`](Self::api_through)'s tunnels; with multihop,
    /// the exit providers' calls (lists, logins, key registration) go
    /// through the entry tunnel, so they never see your address.
    async fn pool(mut self) -> Result<Arc<Pool>> {
        let cache = self.server_cache.clone();
        // Servers that failed, for the next program: with the server lists.
        self.settings.remember = cache.as_ref().map(|d| d.join(crate::unreachable::FILE));
        let dns = self.bootstrap_dns.clone().unwrap_or_default();
        // An explicit choice applies to the bootstrap too.
        let bootstrap = match (&self.bootstrap, &self.bootstrap_dns) {
            (Some(b), Some(dns)) => Some(b.clone().lookups(dns.clone())),
            (b, _) => b.clone(),
        };
        let direct = match (&self.api_through, &bootstrap) {
            (Some(connector), _) => Fetch::through(connector, cache.clone())
                .await?
                .resolving_with(bootstrap.clone(), &dns)?,
            (None, Some(bootstrap)) => Fetch::bootstrapped(bootstrap, cache.clone()).await?,
            (None, None) => Fetch::direct_with(cache.clone(), &dns)?,
        };
        let mut endpoints = Vec::new();
        let mut stale = Vec::new();
        let mut entry_pool = None;
        let is_exit = |p: &dyn Provider| match &self.entry {
            Some((entry, _)) => p.name().is_some_and(|n| !n.eq_ignore_ascii_case(entry)),
            None => false,
        };
        for provider in self.providers.iter().filter(|p| !is_exit(p.as_ref())) {
            endpoints.extend(provider.endpoints(&direct).await?);
        }
        if let Some((provider, countries)) = &self.entry
            && self.providers.iter().any(|p| is_exit(p.as_ref()))
        {
            let mut entries = entries(&endpoints, provider, countries)?;
            for e in &mut entries {
                e.wireguard
                    .keepalive
                    .get_or_insert(crate::pool::MULTIHOP_KEEPALIVE);
            }
            let pool = Pool::new(
                entries,
                Vec::new(),
                Box::new(Sticky::new(Random, DEFAULT_STICKY)),
                self.settings.clone(),
            );
            let connector = Connector {
                route: Route::Vpn(pool.clone()),
            };
            let through = Fetch::through(&connector, cache.clone())
                .await?
                .resolving_with(bootstrap.clone(), &dns)?;
            for exit in self.providers.iter().filter(|p| is_exit(p.as_ref())) {
                let name = exit.name().unwrap_or_default();
                let found = exit.endpoints(&through).await.map_err(|e| {
                    Error::Config(format!("{name}, through the {provider} entry: {e}"))
                })?;
                endpoints.extend(found);
            }
            stale.extend(through.take_stale());
            entry_pool = Some(pool);
        }
        stale.extend(direct.take_stale());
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
        if self.settings.quantum {
            quantum_only(&mut endpoints, &entries)?;
        }
        let pool = Pool::new(endpoints, entries, self.strategy, self.settings);
        if let Some(from) = entry_pool {
            pool.adopt_entry(&from).await;
        }
        if !stale.is_empty() {
            refresh_lists(&pool, cache, stale).await;
        }
        Ok(pool)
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

/// Fetches stale server lists again through `pool`'s tunnels: before going
/// on when one is very old, else in the background.
async fn refresh_lists(
    pool: &Arc<Pool>,
    cache: Option<std::path::PathBuf>,
    stale: Vec<crate::provider::Stale>,
) {
    let urgent = stale.iter().any(|s| s.urgent);
    let connector = Connector {
        route: Route::Vpn(pool.clone()),
    };
    let refresh = async move { crate::provider::refresh_through(&connector, cache, stale).await };
    if urgent {
        let _ = tokio::time::timeout(Duration::from_secs(20), refresh).await;
    } else {
        tokio::spawn(refresh);
    }
}

/// With [`ClientBuilder::quantum_resistant`]: keeps the servers that offer
/// a post-quantum exchange. With multihop, the entries must offer it (the
/// tunnel on the network is theirs) and so must the exits.
fn quantum_only(endpoints: &mut Vec<Endpoint>, entries: &[Endpoint]) -> Result<()> {
    let has = |e: &Endpoint| e.wireguard.quantum != crate::Quantum::None;
    let mut without: Vec<String> = endpoints
        .iter()
        .chain(entries)
        .filter(|e| !has(e))
        .map(|e| e.provider.clone())
        .collect();
    without.sort();
    without.dedup();
    if !entries.is_empty() && !entries.iter().all(has) {
        return Err(Error::Config(format!(
            "--quantum-resistant: the entry servers ({}) offer no post-quantum key exchange;              only Mullvad's do. Enter through Mullvad, or leave --quantum-resistant out",
            without.join(", ")
        )));
    }
    endpoints.retain(has);
    if endpoints.is_empty() {
        return Err(Error::Config(format!(
            "--quantum-resistant: none of these servers offer a post-quantum key exchange              ({}); only Mullvad's do. Add Mullvad, or leave --quantum-resistant out",
            without.join(", ")
        )));
    }
    if !without.is_empty() {
        tracing::info!(
            "--quantum-resistant: left out {}'s servers (no post-quantum key exchange)",
            without.join(", ")
        );
    }
    Ok(())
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    fn endpoint(provider: &str, name: &str) -> Endpoint {
        Endpoint {
            provider: provider.into(),
            name: name.into(),
            country: Some("CH".into()),
            city: None,
            wireguard: crate::WireGuard {
                private_key: crate::Key::from_bytes([1; 32]),
                peer_public_key: crate::Key::from_bytes([2; 32]),
                preshared_key: None,
                server: "127.0.0.1:9".parse().unwrap(),
                addresses: vec!["10.0.0.2".parse().unwrap()],
                dns: vec![],
                mtu: 1420,
                keepalive: None,
                obfuscation: Default::default(),
                quantum: Default::default(),
            },
        }
    }

    /// A provider that notes whether its API calls would go through a
    /// tunnel.
    struct Probe {
        name: &'static str,
        tunnelled: Arc<Mutex<Option<bool>>>,
    }

    impl Provider for Probe {
        fn name(&self) -> Option<&str> {
            Some(self.name)
        }

        fn endpoints<'a>(
            &'a self,
            fetch: &'a Fetch,
        ) -> crate::provider::BoxFuture<'a, Result<Vec<Endpoint>>> {
            *self.tunnelled.lock().unwrap() = Some(fetch.is_tunnelled());
            Box::pin(async move { Ok(vec![endpoint(self.name, "x")]) })
        }
    }

    fn probe(name: &'static str) -> (Probe, Arc<Mutex<Option<bool>>>) {
        let seen = Arc::new(Mutex::new(None));
        let p = Probe {
            name,
            tunnelled: seen.clone(),
        };
        (p, seen)
    }

    /// With multihop, the exit provider's API calls go through the entry
    /// tunnel, and the entry provider's go directly; without it, all go
    /// directly (tunnels are only started on use, so no network here).
    #[tokio::test]
    async fn exit_providers_are_reached_through_the_entry() {
        let (entry, entry_seen) = probe("ivpn");
        let (exit, exit_seen) = probe("mullvad");
        let connector = Client::builder()
            .server_cache(None)
            .provider(entry)
            .provider(exit)
            .entry("ivpn", Vec::<String>::new())
            .build_connector()
            .await
            .unwrap();
        assert_eq!(*entry_seen.lock().unwrap(), Some(false));
        assert_eq!(*exit_seen.lock().unwrap(), Some(true));
        assert!(
            connector
                .endpoints()
                .iter()
                .all(|e| e.provider == "mullvad")
        );

        let (a, a_seen) = probe("ivpn");
        let (b, b_seen) = probe("mullvad");
        Client::builder()
            .server_cache(None)
            .provider(a)
            .provider(b)
            .build_connector()
            .await
            .unwrap();
        assert_eq!(*a_seen.lock().unwrap(), Some(false));
        assert_eq!(*b_seen.lock().unwrap(), Some(false));

        // Given a pool that's up, every provider is reached through it.
        let (c, c_seen) = probe("ivpn");
        Client::builder()
            .server_cache(None)
            .provider(c)
            .api_through(connector)
            .build_connector()
            .await
            .unwrap();
        assert_eq!(*c_seen.lock().unwrap(), Some(true));
        // A bootstrap is still direct (around the VPN), not a tunnel.
        let (d, d_seen) = probe("ivpn");
        Client::builder()
            .server_cache(None)
            .provider(d)
            .bootstrap(crate::Bootstrap::new(None, vec![]))
            .build_connector()
            .await
            .unwrap();
        assert_eq!(*d_seen.lock().unwrap(), Some(false));
    }
}
