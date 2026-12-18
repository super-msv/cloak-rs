//! Tor as a route (feature `tor`), through Arti, the Rust Tor client.
//!
//! Connections leave from a Tor exit relay instead of a VPN server. Names
//! are resolved by the exit: nothing is looked up on this machine. Each site
//! gets its own circuits, as each site gets its own VPN endpoint otherwise.
//!
//! Over a VPN ([`Tor::over_vpn`]), Arti's own connections to the Tor network
//! go through cloak's VPN tunnels, so the Tor entry relay sees a VPN address
//! instead of yours, and your network sees only WireGuard.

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
#[derive(Clone, Debug)]
pub struct Tor {
    dir: Option<PathBuf>,
    over_vpn: bool,
    isolation: Duration,
}

impl Default for Tor {
    fn default() -> Self {
        Tor {
            dir: None,
            over_vpn: false,
            isolation: DEFAULT_STICKY,
        }
    }
}

impl Tor {
    /// Tor reached straight from this machine, with its state in
    /// `tor/` under the cloak settings directory.
    pub fn new() -> Self {
        Self::default()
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
}

impl TorRoute {
    /// Sets up Arti without contacting the network: it connects to Tor on
    /// first use. With `vpn`, its connections go through those tunnels.
    pub fn new(tor: Tor, vpn: Option<Arc<Pool>>) -> Result<TorRoute> {
        let transport = match &vpn {
            Some(pool) => Transport::Vpn(pool.clone()),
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

        let config = TorClientConfigBuilder::from_directories(&dir, &cache)
            .build()
            .map_err(|e| Error::Tor(e.to_string()))?;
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
        })
    }

    /// The VPN endpoints Tor is reached through; empty without a VPN.
    pub fn endpoints(&self) -> &[Endpoint] {
        self.vpn.as_deref().map_or(&[], Pool::endpoints)
    }

    /// Opens a connection to `host:port` through a Tor exit, which resolves
    /// the name.
    pub async fn connect(&self, host: Host, port: u16) -> io::Result<Stream> {
        let host = match host {
            Host::Ip(ip) => ip.to_string(),
            Host::Name(name) => name,
        };
        let mut prefs = StreamPrefs::new();
        prefs.set_isolation(self.isolation.token(&host));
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

/// One isolation token per site, kept while the site is in use: a site's
/// connections share circuits, different sites never do.
struct Isolation {
    ttl: Duration,
    sites: Mutex<HashMap<String, (IsolationToken, Instant)>>,
}

impl Isolation {
    fn new(ttl: Duration) -> Self {
        Isolation {
            ttl,
            sites: Mutex::new(HashMap::new()),
        }
    }

    fn token(&self, host: &str) -> IsolationToken {
        if self.ttl.is_zero() {
            return IsolationToken::new();
        }
        let now = Instant::now();
        let mut sites = self.sites.lock().unwrap();
        if sites.len() >= 10_000 {
            sites.retain(|_, (_, t)| now.duration_since(*t) < self.ttl);
        }
        let entry = sites
            .entry(site(host))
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
                Transport::Vpn(pool) => {
                    let stream = pool.connect(Host::Ip(addr.ip()), addr.port()).await?;
                    Ok(RelayStream::Vpn(bridge_vpn(stream)))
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

/// A VPN tunnel stream as a byte stream Arti can use.
fn bridge_vpn(stream: Stream) -> tokio::io::DuplexStream {
    let (ours, theirs) = tokio::io::duplex(256 * 1024);
    let (mut read, mut write) = tokio::io::split(theirs);
    let Stream { tx, mut rx } = stream;
    tokio::spawn(async move {
        let mut buf = vec![0u8; 32 * 1024];
        loop {
            match read.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if tx.send(Bytes::copy_from_slice(&buf[..n])).await.is_err() {
                        break;
                    }
                }
            }
        }
    });
    tokio::spawn(async move {
        while let Some(data) = rx.recv().await {
            if write.write_all(&data).await.is_err() {
                break;
            }
        }
        let _ = write.shutdown().await;
    });
    ours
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
    use super::*;

    #[test]
    fn isolation_is_per_site() {
        let iso = Isolation::new(Duration::from_secs(60));
        let a = iso.token("www.example.com");
        assert_eq!(iso.token("api.example.com"), a);
        assert_eq!(iso.token("EXAMPLE.com."), a);
        assert_ne!(iso.token("example.org"), a);
        assert_ne!(iso.token("alice.github.io"), iso.token("bob.github.io"));
    }

    #[test]
    fn isolation_renews_idle_sites_and_zero_isolates_every_connection() {
        let iso = Isolation::new(Duration::ZERO);
        assert_ne!(iso.token("example.com"), iso.token("example.com"));

        let iso = Isolation::new(Duration::from_millis(20));
        let a = iso.token("example.com");
        std::thread::sleep(Duration::from_millis(40));
        assert_ne!(iso.token("example.com"), a);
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
                    .connect(Host::parse("name-that-must-not-resolve.invalid"), 443)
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
        let mut relay = RelayStream::Vpn(bridge_vpn(stream));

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
