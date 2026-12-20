//! One userspace WireGuard tunnel: boringtun for the crypto, smoltcp for the
//! TCP/IP stack that runs inside it. A single task owns all of the state and is
//! driven by UDP datagrams, timers, and wake-ups from the streams it serves.

use std::collections::VecDeque;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use boringtun::noise::errors::WireGuardError;
use boringtun::noise::{Tunn, TunnResult};
use boringtun::x25519::{PublicKey, StaticSecret};
use bytes::Bytes;
use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{self, DeviceCapabilities, Medium};
use smoltcp::socket::tcp::{self, State};
use smoltcp::socket::udp;
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr};
use tokio::net::UdpSocket;
use tokio::sync::{Notify, mpsc, oneshot};

use crate::dns;
use crate::{Obfuscation, WireGuard};

/// A tunnel with no connections for this long shuts down; it is re-established
/// on next use.
const IDLE_TIMEOUT: Duration = Duration::from_secs(120);
const TCP_RX_BUFFER: usize = 256 * 1024;
const TCP_TX_BUFFER: usize = 64 * 1024;
/// The IP TTL (IPv6 hop limit) of what goes into a tunnel: Windows' 128,
/// as the browsers cloak impersonates claim Windows. smoltcp's 64 is
/// Linux's and macOS's, a mismatch a site can see. (The TCP options, in
/// smoltcp's order and without timestamps, match no system exactly.)
const HOP_LIMIT: u8 = 128;
const CHUNK: usize = 16 * 1024;
const CHANNEL_DEPTH: usize = 16;
/// Datagrams queued between a tunnel and the entry tunnel it runs over.
const RELAY_DEPTH: usize = 256;

#[derive(Clone, Debug)]
pub(crate) enum Host {
    Ip(IpAddr),
    Name(String),
    /// A name that must resolve to public addresses only: one the VPN's
    /// resolver answers with this machine's or a private network's
    /// address is refused (a website's name can't lead into the VPN
    /// provider's network, or a rebinding attack anywhere private).
    PublicName(String),
}

impl Host {
    /// An IP literal (IPv6 may be bracketed) or a host name.
    pub fn parse(host: &str) -> Host {
        let bare = host.trim_start_matches('[').trim_end_matches(']');
        match bare.parse::<IpAddr>() {
            Ok(ip) => Host::Ip(ip),
            Err(_) => Host::Name(host.to_string()),
        }
    }
}

pub(crate) enum ConnectError {
    /// The tunnel is not usable; trying another endpoint may help.
    Tunnel(String),
    /// The tunnel works but the destination did not.
    Target(io::Error),
    /// The VPN's resolver answered with an error (e.g. SERVFAIL): either its
    /// problem or the name's own DNS servers', which one isn't known.
    Resolver(String),
}

/// Lookups are retried after 1 and 2 more seconds, then given up on.
const DNS_RETRY: Duration = Duration::from_secs(1);
const DNS_TIMEOUT: Duration = Duration::from_secs(5);

type Reply = oneshot::Sender<Result<Stream, ConnectError>>;
/// The other tunnel's ends of a relay: datagrams to send, datagrams received.
type RelayEnds = (mpsc::Sender<Bytes>, mpsc::Receiver<Bytes>);

enum Cmd {
    Connect {
        host: Host,
        port: u16,
        reply: Reply,
    },
    /// Is the tunnel passing traffic right now?
    Probe(oneshot::Sender<bool>),
    /// A UDP flow to `peer` through this tunnel, for another tunnel to run
    /// over (multihop).
    Relay {
        peer: SocketAddr,
        reply: oneshot::Sender<Result<RelayEnds, String>>,
    },
    /// Switch to this private key and preshared key (same server), with a
    /// new handshake: after a post-quantum exchange.
    Rekey {
        private_key: crate::Key,
        psk: crate::Key,
        reply: oneshot::Sender<Result<(), String>>,
    },
}

/// Handle to a running tunnel task.
#[derive(Clone)]
pub(crate) struct Tunnel {
    cmd: mpsc::UnboundedSender<Cmd>,
    wake: Arc<Notify>,
}

/// A TCP connection through a VPN tunnel, as a writer and a reader half.
/// Dropping the writer half-closes the connection; dropping the reader
/// closes it.
pub struct Stream {
    /// The writing half.
    pub tx: StreamTx,
    /// The reading half.
    pub rx: StreamRx,
}

/// The sending half of a [`Stream`].
pub struct StreamTx {
    tx: mpsc::Sender<Bytes>,
    wake: Arc<Notify>,
}

/// The receiving half of a [`Stream`].
pub struct StreamRx {
    rx: mpsc::Receiver<Bytes>,
    wake: Arc<Notify>,
}

impl Stream {
    /// The stream as a byte stream (for code that wants `AsyncRead` and
    /// `AsyncWrite`), pumped by two tasks.
    pub(crate) fn into_io(self) -> tokio::io::DuplexStream {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (ours, theirs) = tokio::io::duplex(256 * 1024);
        let (mut read, mut write) = tokio::io::split(theirs);
        let Stream { tx, mut rx } = self;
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

    /// A stream fed by something other than a tunnel: what is sent on it
    /// comes out of the receiver, and what goes into the sender is received.
    #[cfg(feature = "tor")]
    pub(crate) fn channel() -> (Stream, mpsc::Receiver<Bytes>, mpsc::Sender<Bytes>) {
        let (tx, outgoing) = mpsc::channel(CHANNEL_DEPTH);
        let (incoming, rx) = mpsc::channel(CHANNEL_DEPTH);
        let wake = Arc::new(Notify::new());
        let stream = Stream {
            tx: StreamTx {
                tx,
                wake: wake.clone(),
            },
            rx: StreamRx { rx, wake },
        };
        (stream, outgoing, incoming)
    }
}

impl StreamTx {
    /// Fails once the connection can no longer accept data.
    pub async fn send(&self, data: Bytes) -> io::Result<()> {
        self.tx
            .send(data)
            .await
            .map_err(|_| io::Error::from(io::ErrorKind::BrokenPipe))?;
        self.wake.notify_one();
        Ok(())
    }
}

impl StreamRx {
    /// `None` when the remote side has finished sending or the connection died.
    pub async fn recv(&mut self) -> Option<Bytes> {
        let data = self.rx.recv().await;
        self.wake.notify_one();
        data
    }
}

// Dropping either half must wake the tunnel so it notices and closes the socket.
impl Drop for StreamTx {
    fn drop(&mut self) {
        self.wake.notify_one();
    }
}

impl Drop for StreamRx {
    fn drop(&mut self) {
        self.rx.close();
        self.wake.notify_one();
    }
}

impl Tunnel {
    /// Brings the tunnel up and waits for the WireGuard handshake to
    /// complete; with `quantum`, also for the post-quantum exchange the
    /// server offers ([`crate::quantum`]), and fails if it does.
    pub async fn start(
        wg: &WireGuard,
        handshake_timeout: Duration,
        bypass: Option<&crate::Bypass>,
        quantum: bool,
    ) -> Result<Tunnel, String> {
        if let Obfuscation::UdpOverTcp(addr) = wg.obfuscation {
            let (tx, rx) = crate::udp_over_tcp::connect(addr, handshake_timeout, bypass).await?;
            let tcp = Channel {
                tx,
                rx,
                wake: None,
                _entry: None,
            };
            return Tunnel::launch(wg, Transport::Channel(tcp), handshake_timeout, quantum).await;
        }
        let bind: IpAddr = match wg.server {
            SocketAddr::V4(_) => Ipv4Addr::UNSPECIFIED.into(),
            SocketAddr::V6(_) => Ipv6Addr::UNSPECIFIED.into(),
        };
        let udp = UdpSocket::bind((bind, 0))
            .await
            .map_err(|e| e.to_string())?;
        // Loopback never takes the VPN route (and can't be pinned to a
        // network card).
        if let Some(bypass) = bypass.filter(|_| !wg.server.ip().is_loopback()) {
            bypass
                .apply(&udp, bind.is_ipv6())
                .map_err(|e| format!("keeping the tunnel off the VPN route: {e}"))?;
        }
        udp.connect(wg.server).await.map_err(|e| e.to_string())?;
        Tunnel::launch(wg, Transport::Udp(udp), handshake_timeout, quantum).await
    }

    /// Like [`Tunnel::start`], with this tunnel's UDP datagrams carried
    /// inside `entry` instead of sent from this machine: WireGuard in
    /// WireGuard, so the entry server sees our address but not where we go,
    /// and this server sees where we go but only the entry server's address.
    pub async fn start_via(
        wg: &WireGuard,
        handshake_timeout: Duration,
        entry: &Tunnel,
        quantum: bool,
    ) -> Result<Tunnel, String> {
        let closed = || "the entry tunnel closed".to_string();
        let (reply, result) = oneshot::channel();
        entry
            .cmd
            .send(Cmd::Relay {
                peer: wg.server,
                reply,
            })
            .map_err(|_| closed())?;
        entry.wake.notify_one();
        let (tx, rx) = result.await.map_err(|_| closed())??;
        let relay = Channel {
            tx,
            rx,
            wake: Some(entry.wake.clone()),
            _entry: Some(entry.clone()),
        };
        // Only the entry tunnel is on the network; this one's own
        // obfuscation doesn't apply.
        let wg = WireGuard {
            obfuscation: Obfuscation::None,
            ..wg.clone()
        };
        Tunnel::launch(&wg, Transport::Channel(relay), handshake_timeout, quantum).await
    }

    async fn launch(
        wg: &WireGuard,
        transport: Transport,
        handshake_timeout: Duration,
        quantum: bool,
    ) -> Result<Tunnel, String> {
        let (cmd, cmd_rx) = mpsc::unbounded_channel();
        let (ready_tx, ready_rx) = oneshot::channel();
        let wake = Arc::new(Notify::new());
        let actor = Actor::new(wg, transport, wake.clone());
        tokio::spawn(actor.run(cmd_rx, ready_tx));

        // On any error, dropping `cmd` stops the task.
        let tunnel = match tokio::time::timeout(handshake_timeout, ready_rx).await {
            Ok(Ok(Ok(()))) => Ok(Tunnel { cmd, wake }),
            Ok(Ok(Err(e))) => Err(format!("{}: {e}", wg.remote_label())),
            _ => Err(match wg.obfuscation {
                Obfuscation::None => format!(
                    "no WireGuard handshake reply from {} (key not accepted, or UDP blocked)",
                    wg.server
                ),
                Obfuscation::UdpOverTcp(addr) => format!(
                    "no WireGuard handshake reply over TCP from {addr} (key not accepted, \
                     or the connection was cut)"
                ),
            }),
        }?;
        match (quantum, wg.quantum) {
            (false, _) => {}
            (true, crate::Quantum::EphemeralPeer(service)) => {
                // The exchange's own messages need time beyond the handshake.
                let timeout = handshake_timeout.max(Duration::from_secs(10));
                crate::quantum::upgrade(&tunnel, wg, service, timeout)
                    .await
                    .map_err(|e| {
                        format!(
                            "{}: post-quantum key exchange failed: {e}",
                            wg.remote_label()
                        )
                    })?;
                tracing::debug!(server = %wg.remote_label(), "post-quantum (ML-KEM-1024) tunnel up");
            }
            (true, crate::Quantum::None) => {
                return Err(format!(
                    "{}: the server offers no post-quantum key exchange",
                    wg.remote_label()
                ));
            }
        }
        Ok(tunnel)
    }

    /// Switches to `private_key` and `psk` and waits for the new
    /// handshake.
    pub(crate) async fn rekey(
        &self,
        private_key: crate::Key,
        psk: crate::Key,
        timeout: Duration,
    ) -> Result<(), String> {
        let closed = || "the tunnel closed".to_string();
        let (reply, result) = oneshot::channel();
        self.cmd
            .send(Cmd::Rekey {
                private_key,
                psk,
                reply,
            })
            .map_err(|_| closed())?;
        self.wake.notify_one();
        match tokio::time::timeout(timeout, result).await {
            Ok(Ok(r)) => r,
            Ok(Err(_)) => Err(closed()),
            Err(_) => {
                Err("no handshake reply with the new keys (the server didn't take them)".into())
            }
        }
    }

    pub fn is_closed(&self) -> bool {
        self.cmd.is_closed()
    }

    pub async fn connect(&self, host: Host, port: u16) -> Result<Stream, ConnectError> {
        let closed = || ConnectError::Tunnel("tunnel closed".into());
        let (reply, result) = oneshot::channel();
        self.cmd
            .send(Cmd::Connect { host, port, reply })
            .map_err(|_| closed())?;
        self.wake.notify_one();
        result.await.map_err(|_| closed())?
    }

    /// Checks that traffic gets through the tunnel and back, by asking the
    /// VPN's resolver something (any answer will do). Without a resolver,
    /// falls back to whether the server sent anything recently.
    pub async fn probe(&self) -> bool {
        let (reply, result) = oneshot::channel();
        if self.cmd.send(Cmd::Probe(reply)).is_err() {
            return false;
        }
        self.wake.notify_one();
        result.await.unwrap_or(false)
    }
}

/// Where a tunnel's WireGuard datagrams go: a UDP socket of this machine,
/// or channels to whatever carries them on (another tunnel, or a TCP
/// connection).
enum Transport {
    Udp(UdpSocket),
    Channel(Channel),
}

/// Our ends of a UDP flow inside another (entry) tunnel, or of a
/// udp-over-tcp connection.
struct Channel {
    tx: mpsc::Sender<Bytes>,
    rx: mpsc::Receiver<Bytes>,
    /// Wakes the entry tunnel to send what we queued.
    wake: Option<Arc<Notify>>,
    /// Keeps the entry tunnel up while this one uses it.
    _entry: Option<Tunnel>,
}

impl Transport {
    async fn send(&self, datagram: &[u8]) {
        match self {
            Transport::Udp(udp) => {
                let _ = udp.send(datagram).await;
            }
            Transport::Channel(channel) => {
                // A full queue drops the datagram, as a busy network would.
                let _ = channel.tx.try_send(Bytes::copy_from_slice(datagram));
                if let Some(wake) = &channel.wake {
                    wake.notify_one();
                }
            }
        }
    }

    async fn recv(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Transport::Udp(udp) => udp.recv(buf).await,
            Transport::Channel(channel) => match channel.rx.recv().await {
                Some(data) => Ok(copy(&data, buf)),
                None => Err(io::ErrorKind::NotConnected.into()),
            },
        }
    }

    fn try_recv(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Transport::Udp(udp) => udp.try_recv(buf),
            Transport::Channel(channel) => match channel.rx.try_recv() {
                Ok(data) => Ok(copy(&data, buf)),
                Err(_) => Err(io::ErrorKind::WouldBlock.into()),
            },
        }
    }

    /// The entry tunnel or TCP connection this one ran over is gone.
    fn is_closed(&self) -> bool {
        match self {
            Transport::Udp(_) => false,
            Transport::Channel(channel) => channel.rx.is_closed() && channel.rx.is_empty(),
        }
    }
}

fn copy(data: &[u8], buf: &mut [u8]) -> usize {
    let n = data.len().min(buf.len());
    buf[..n].copy_from_slice(&data[..n]);
    n
}

/// A UDP flow through this tunnel that another tunnel runs over.
struct RelaySocket {
    handle: SocketHandle,
    peer: (IpAddress, u16),
    to_inner: mpsc::Sender<Bytes>,
    from_inner: mpsc::Receiver<Bytes>,
}

/// The smoltcp "network card": packets queue here on their way to and from
/// WireGuard.
struct Device {
    rx: VecDeque<Vec<u8>>,
    tx: VecDeque<Vec<u8>>,
    mtu: usize,
}

struct RxToken(Vec<u8>);
struct TxToken<'a>(&'a mut VecDeque<Vec<u8>>);

impl phy::RxToken for RxToken {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(&self.0)
    }
}

impl phy::TxToken for TxToken<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let mut packet = vec![0; len];
        let result = f(&mut packet);
        self.0.push_back(packet);
        result
    }
}

impl phy::Device for Device {
    type RxToken<'a> = RxToken;
    type TxToken<'a> = TxToken<'a>;

    fn receive(&mut self, _: SmolInstant) -> Option<(RxToken, TxToken<'_>)> {
        let packet = self.rx.pop_front()?;
        Some((RxToken(packet), TxToken(&mut self.tx)))
    }

    fn transmit(&mut self, _: SmolInstant) -> Option<TxToken<'_>> {
        Some(TxToken(&mut self.tx))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        caps
    }
}

struct Conn {
    handle: SocketHandle,
    /// Present until the TCP handshake finishes.
    reply: Option<Reply>,
    /// The name's other addresses, tried in turn if this one refuses, and
    /// the port.
    rest: Vec<IpAddr>,
    port: u16,
    from_app: Option<mpsc::Receiver<Bytes>>,
    /// Data taken from `from_app` that the socket had no room for yet.
    pending: Option<Bytes>,
    to_app: Option<mpsc::Sender<Bytes>>,
}

enum Purpose {
    Connect {
        name: String,
        port: u16,
        /// Only to public addresses (see [`Host::PublicName`]).
        public: bool,
        reply: Reply,
    },
    Probe(oneshot::Sender<bool>),
}

/// A DNS lookup in flight through the tunnel.
struct Query {
    id: u16,
    packet: Vec<u8>,
    purpose: Purpose,
    started: Instant,
    last_sent: Instant,
}

impl Query {
    fn abandoned(&self) -> bool {
        match &self.purpose {
            Purpose::Connect { reply, .. } => reply.is_closed(),
            Purpose::Probe(reply) => reply.is_closed(),
        }
    }
}

struct Actor {
    transport: Transport,
    tunn: Tunn,
    /// The server's key, and the keepalive, for a new `tunn` on rekeying.
    peer: PublicKey,
    keepalive: Option<u16>,
    /// A rekey waiting for its handshake.
    rekeyed: Option<oneshot::Sender<Result<(), String>>>,
    /// A handshake to start (after a rekey).
    initiate: bool,
    iface: Interface,
    device: Device,
    sockets: SocketSet<'static>,
    /// The VPN's resolver and our UDP socket for talking to it.
    dns: Option<(IpAddress, SocketHandle)>,
    /// A for IPv4 tunnels, AAAA for IPv6-only ones.
    dns_type: u16,
    queries: Vec<Query>,
    /// When the server last sent us anything that decrypted.
    last_rx: Instant,
    conns: Vec<Conn>,
    /// UDP flows other tunnels run over.
    relays: Vec<RelaySocket>,
    next_port: u16,
    wake: Arc<Notify>,
    /// Scratch space for WireGuard to write datagrams into.
    buf: Vec<u8>,
}

impl Actor {
    fn new(wg: &WireGuard, transport: Transport, wake: Arc<Notify>) -> Actor {
        let tunn = Tunn::new(
            StaticSecret::from(wg.private_key.0),
            PublicKey::from(wg.peer_public_key.0),
            wg.preshared_key.as_ref().map(|k| k.0),
            wg.keepalive,
            rand::random(),
            None,
        );

        let mut device = Device {
            rx: VecDeque::new(),
            tx: VecDeque::new(),
            mtu: wg.mtu,
        };
        let mut config = Config::new(HardwareAddress::Ip);
        config.random_seed = rand::random();
        let mut iface = Interface::new(config, &mut device, SmolInstant::now());

        // smoltcp holds two interface addresses by default: one per family.
        let v4 = wg.addresses.iter().find(|a| a.is_ipv4()).copied();
        let v6 = wg.addresses.iter().find(|a| a.is_ipv6()).copied();
        iface.update_ip_addrs(|addrs| {
            for addr in [v4, v6].into_iter().flatten() {
                let prefix = if addr.is_ipv4() { 32 } else { 128 };
                let _ = addrs.push(IpCidr::new(addr.into(), prefix));
            }
        });
        // Everything is "on-link": the WireGuard peer routes it for us.
        let _ = iface
            .routes_mut()
            .add_default_ipv4_route(Ipv4Addr::UNSPECIFIED);
        let _ = iface
            .routes_mut()
            .add_default_ipv6_route(Ipv6Addr::UNSPECIFIED);

        let mut sockets = SocketSet::new(Vec::new());
        let dns = wg.dns.first().and_then(|server| {
            let mut socket = udp::Socket::new(
                udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 32], vec![0; 16 * 1024]),
                udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 32], vec![0; 16 * 1024]),
            );
            socket.set_hop_limit(Some(HOP_LIMIT));
            socket.bind(rand::random_range(49152..=65535u16)).ok()?;
            Some((IpAddress::from(*server), sockets.add(socket)))
        });

        Actor {
            transport,
            tunn,
            peer: PublicKey::from(wg.peer_public_key.0),
            keepalive: wg.keepalive,
            rekeyed: None,
            initiate: false,
            iface,
            device,
            sockets,
            dns,
            dns_type: if v4.is_some() {
                dns::TYPE_A
            } else {
                dns::TYPE_AAAA
            },
            queries: Vec::new(),
            last_rx: Instant::now(),
            conns: Vec::new(),
            relays: Vec::new(),
            next_port: rand::random_range(49152..=65535),
            wake,
            buf: vec![0; 65535],
        }
    }

    async fn run(
        mut self,
        mut cmds: mpsc::UnboundedReceiver<Cmd>,
        ready: oneshot::Sender<Result<(), String>>,
    ) {
        let mut ready = Some(ready);
        let mut datagram = vec![0u8; 65535];
        let mut timers = tokio::time::interval(Duration::from_millis(250));
        let mut cmds_open = true;
        let mut idle_since = Instant::now();
        let wake = self.wake.clone();

        if let TunnResult::WriteToNetwork(packet) =
            self.tunn.format_handshake_initiation(&mut self.buf, false)
        {
            let _ = self.transport.send(packet).await;
        }

        loop {
            self.service().await;

            if !self.conns.is_empty() || !self.queries.is_empty() || !self.relays.is_empty() {
                idle_since = Instant::now();
            } else if !cmds_open || idle_since.elapsed() > IDLE_TIMEOUT {
                return;
            }

            let poll_delay = self
                .iface
                .poll_delay(SmolInstant::now(), &self.sockets)
                .map(|d| Duration::from_micros(d.total_micros()));

            tokio::select! {
                received = self.transport.recv(&mut datagram) => {
                    let Ok(mut len) = received else {
                        if self.transport.is_closed() {
                            return;
                        }
                        continue;
                    };
                    // Take whatever else has already arrived before polling the stack.
                    for _ in 0..64 {
                        let error = self.ingest(&datagram[..len]).await;
                        // A handshake response (message type 2) that fails to
                        // verify won't succeed on retry: report it now.
                        if let (Some(e), Some(_)) = (&error, &ready)
                            && datagram[0] == 2
                        {
                            let _ = ready.take().unwrap().send(Err(format!(
                                "the server answered the handshake but its reply did not \
                                 verify ({e:?}): it probably expects a preshared key, or \
                                 the configured one is wrong"
                            )));
                        }
                        if let (Some(e), Some(_)) = (&error, &self.rekeyed)
                            && datagram[0] == 2
                        {
                            let _ = self.rekeyed.take().unwrap().send(Err(format!(
                                "the server's handshake reply with the new keys did not \
                                 verify ({e:?})"
                            )));
                        }
                        match self.transport.try_recv(&mut datagram) {
                            Ok(n) => len = n,
                            Err(_) => break,
                        }
                    }
                    if ready.is_some() && self.tunn.stats().0.is_some() {
                        let _ = ready.take().unwrap().send(Ok(()));
                    }
                    if self.rekeyed.is_some() && self.tunn.stats().0.is_some() {
                        let _ = self.rekeyed.take().unwrap().send(Ok(()));
                    }
                }
                _ = wake.notified() => {}
                cmd = cmds.recv(), if cmds_open => match cmd {
                    Some(cmd) => {
                        self.accept(cmd);
                        if std::mem::take(&mut self.initiate)
                            && let TunnResult::WriteToNetwork(packet) =
                                self.tunn.format_handshake_initiation(&mut self.buf, false)
                        {
                            let _ = self.transport.send(packet).await;
                        }
                    }
                    None => cmds_open = false,
                },
                _ = timers.tick() => {
                    match self.tunn.update_timers(&mut self.buf) {
                        TunnResult::WriteToNetwork(packet) => {
                            let _ = self.transport.send(packet).await;
                        }
                        // The server stopped answering handshakes. Shut down so
                        // the next use reports this endpoint as failed.
                        TunnResult::Err(WireGuardError::ConnectionExpired) => return,
                        _ => {}
                    }
                }
                _ = tokio::time::sleep(poll_delay.unwrap_or(Duration::from_secs(3600))), if poll_delay.is_some() => {}
            }
        }
    }

    /// Runs the TCP/IP stack until it has nothing more to do right now.
    async fn service(&mut self) {
        loop {
            self.iface
                .poll(SmolInstant::now(), &mut self.device, &mut self.sockets);
            while let Some(packet) = self.device.tx.pop_front() {
                if let TunnResult::WriteToNetwork(datagram) =
                    self.tunn.encapsulate(&packet, &mut self.buf)
                {
                    let _ = self.transport.send(datagram).await;
                }
            }
            if !self.pump() {
                break;
            }
        }
    }

    /// Feeds one UDP datagram from the server through WireGuard.
    async fn ingest(&mut self, datagram: &[u8]) -> Option<WireGuardError> {
        match self.tunn.decapsulate(None, datagram, &mut self.buf) {
            TunnResult::WriteToNetwork(packet) => {
                let _ = self.transport.send(packet).await;
                // A completed handshake releases packets that were queued behind it.
                while let TunnResult::WriteToNetwork(packet) =
                    self.tunn.decapsulate(None, &[], &mut self.buf)
                {
                    let _ = self.transport.send(packet).await;
                }
            }
            TunnResult::WriteToTunnelV4(packet, _) | TunnResult::WriteToTunnelV6(packet, _) => {
                self.last_rx = Instant::now();
                self.device.rx.push_back(packet.to_vec());
            }
            TunnResult::Err(e) => return Some(e),
            TunnResult::Done => {}
        }
        None
    }

    fn accept(&mut self, cmd: Cmd) {
        match cmd {
            Cmd::Rekey {
                private_key,
                psk,
                reply,
            } => {
                // A new session from scratch: nothing of the old keys' is
                // used again, and no packet goes out before the handshake.
                self.tunn = Tunn::new(
                    StaticSecret::from(private_key.0),
                    self.peer,
                    Some(psk.0),
                    self.keepalive,
                    rand::random(),
                    None,
                );
                self.rekeyed = Some(reply);
                self.initiate = true;
            }
            Cmd::Connect {
                host: Host::Ip(addr),
                port,
                reply,
            } => self.open(addr, port, reply),
            Cmd::Connect {
                host: host @ (Host::Name(_) | Host::PublicName(_)),
                port,
                reply,
            } => {
                let (name, public) = match host {
                    Host::PublicName(name) => (name, true),
                    Host::Name(name) => (name, false),
                    Host::Ip(_) => unreachable!("matched above"),
                };
                if self.dns.is_none() {
                    // A configuration problem of this endpoint, not the name's.
                    let _ = reply.send(Err(ConnectError::Tunnel(
                        "no DNS server is configured for this endpoint".into(),
                    )));
                    return;
                }
                let qtype = self.dns_type;
                let purpose = Purpose::Connect {
                    name: name.clone(),
                    port,
                    public,
                    reply,
                };
                if let Err(Purpose::Connect { reply, .. }) = self.lookup(&name, qtype, purpose) {
                    let e = io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("{name}: invalid host name"),
                    );
                    let _ = reply.send(Err(ConnectError::Target(e)));
                }
            }
            Cmd::Probe(reply) => {
                if self.dns.is_none() {
                    // A server that's still talking to us is the best sign left.
                    let _ = reply.send(self.last_rx.elapsed() < Duration::from_secs(15));
                    return;
                }
                // Any answer at all, even an error, proves the round trip.
                let _ = self.lookup("", dns::TYPE_NS, Purpose::Probe(reply));
            }
            Cmd::Relay { peer, reply } => {
                let _ = reply.send(self.relay(peer));
            }
        }
    }

    /// Opens a UDP socket inside the tunnel for datagrams to and from `peer`.
    fn relay(&mut self, peer: SocketAddr) -> Result<RelayEnds, String> {
        let has_family = self.iface.ip_addrs().iter().any(|a| match a.address() {
            IpAddress::Ipv4(_) => peer.is_ipv4(),
            IpAddress::Ipv6(_) => peer.is_ipv6(),
        });
        if !has_family {
            return Err(format!(
                "the entry tunnel has no IPv{} address to reach {peer}",
                if peer.is_ipv4() { 4 } else { 6 }
            ));
        }
        let mut socket = udp::Socket::new(
            udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 64], vec![0; 256 * 1024]),
            udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 64], vec![0; 256 * 1024]),
        );
        let port = loop {
            let port = rand::random_range(49152..=65535u16);
            let used = self
                .relays
                .iter()
                .map(|r| r.handle)
                .chain(self.dns.map(|(_, h)| h))
                .any(|h| self.sockets.get::<udp::Socket>(h).endpoint().port == port);
            if !used {
                break port;
            }
        };
        socket.bind(port).map_err(|e| e.to_string())?;
        let (to_inner, inner_rx) = mpsc::channel(RELAY_DEPTH);
        let (inner_tx, from_inner) = mpsc::channel(RELAY_DEPTH);
        self.relays.push(RelaySocket {
            handle: self.sockets.add(socket),
            peer: (peer.ip().into(), peer.port()),
            to_inner,
            from_inner,
        });
        Ok((inner_tx, inner_rx))
    }

    /// Moves datagrams between relay sockets and the tunnels that run over
    /// them, and closes the ones no longer used.
    fn pump_relays(&mut self) -> bool {
        let mut progress = false;
        let sockets = &mut self.sockets;
        self.relays.retain_mut(|relay| {
            let socket = sockets.get_mut::<udp::Socket>(relay.handle);
            while let Ok((data, meta)) = socket.recv() {
                if (meta.endpoint.addr, meta.endpoint.port) == relay.peer {
                    // A full queue drops the datagram; WireGuard copes.
                    let _ = relay.to_inner.try_send(Bytes::copy_from_slice(data));
                }
            }
            let mut closed = relay.to_inner.is_closed();
            while socket.can_send() {
                match relay.from_inner.try_recv() {
                    Ok(data) => {
                        let _ = socket.send_slice(&data, relay.peer);
                        progress = true;
                    }
                    Err(mpsc::error::TryRecvError::Empty) => break,
                    Err(mpsc::error::TryRecvError::Disconnected) => {
                        closed = true;
                        break;
                    }
                }
            }
            if closed {
                sockets.remove(relay.handle);
            }
            !closed
        });
        progress
    }

    /// Sends a lookup to the VPN's resolver. Gives `purpose` back if the name
    /// can't be put in a query.
    fn lookup(&mut self, name: &str, qtype: u16, purpose: Purpose) -> Result<(), Purpose> {
        let id: u16 = rand::random();
        let Some(packet) = dns::query(id, name, qtype) else {
            return Err(purpose);
        };
        let now = Instant::now();
        let query = Query {
            id,
            packet,
            purpose,
            started: now,
            last_sent: now,
        };
        self.send_query(&query);
        self.queries.push(query);
        Ok(())
    }

    fn send_query(&mut self, query: &Query) {
        if let Some((server, handle)) = self.dns {
            let socket = self.sockets.get_mut::<udp::Socket>(handle);
            let _ = socket.send_slice(&query.packet, (server, 53));
        }
    }

    /// Reads resolver answers, retries and times out lookups.
    fn pump_dns(&mut self) -> bool {
        let Some((server, handle)) = self.dns else {
            return false;
        };
        let mut progress = false;

        let mut answers = Vec::new();
        let socket = self.sockets.get_mut::<udp::Socket>(handle);
        while let Ok((data, meta)) = socket.recv() {
            if meta.endpoint.addr == server && meta.endpoint.port == 53 {
                answers.push(data.to_vec());
            }
        }
        for answer in answers {
            let Some(at) = self
                .queries
                .iter()
                .position(|q| answer.get(..2) == Some(&q.id.to_be_bytes()[..]))
            else {
                continue;
            };
            let query = self.queries.swap_remove(at);
            let qtype = match &query.purpose {
                Purpose::Connect { .. } => self.dns_type,
                Purpose::Probe(_) => dns::TYPE_NS,
            };
            let Some((_, result)) = dns::parse_response(&answer, qtype) else {
                self.queries.push(query); // not a usable response; keep waiting
                continue;
            };
            self.finish(query.purpose, Some(result));
            progress = true;
        }

        let now = Instant::now();
        let mut i = 0;
        while i < self.queries.len() {
            let q = &self.queries[i];
            if q.abandoned() {
                self.queries.swap_remove(i);
            } else if now.duration_since(q.started) >= DNS_TIMEOUT {
                let query = self.queries.swap_remove(i);
                self.finish(query.purpose, None);
                progress = true;
            } else if now.duration_since(q.last_sent) >= DNS_RETRY {
                let mut query = self.queries.swap_remove(i);
                query.last_sent = now;
                self.send_query(&query);
                self.queries.push(query);
                progress = true;
                // The re-pushed query is at the end; `i` now holds another one.
            } else {
                i += 1;
            }
        }
        progress
    }

    /// Acts on a lookup's outcome; `None` means the resolver never answered.
    fn finish(&mut self, purpose: Purpose, result: Option<dns::Answer>) {
        let (name, port, public, reply) = match purpose {
            Purpose::Probe(reply) => {
                let _ = reply.send(result.is_some());
                return;
            }
            Purpose::Connect {
                name,
                port,
                public,
                reply,
            } => (name, port, public, reply),
        };
        let not_found = |why: &str| {
            ConnectError::Target(io::Error::new(
                io::ErrorKind::NotFound,
                format!("{name}: {why}"),
            ))
        };
        let error = match result {
            Some(dns::Answer::Addresses(addrs))
                if public && addrs.iter().any(|ip| !crate::address::is_public(*ip)) =>
            {
                let ip = addrs.iter().find(|ip| !crate::address::is_public(**ip));
                ConnectError::Target(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!(
                        "{name} resolves to {}, which is on this machine or a private network, \
                         so it isn't connected to",
                        ip.map(|i| i.to_string()).unwrap_or_default()
                    ),
                ))
            }
            Some(dns::Answer::Addresses(addrs)) if !addrs.is_empty() => {
                // Every address in turn: a server that refuses on one may
                // listen on another.
                self.open_then(addrs[0], addrs[1..].to_vec(), port, reply);
                return;
            }
            Some(dns::Answer::Addresses(_)) => not_found("no addresses"),
            Some(dns::Answer::NoSuchName) => not_found("no such host (NXDOMAIN)"),
            Some(dns::Answer::NoData) => not_found(if self.dns_type == dns::TYPE_A {
                "the name has no IPv4 address"
            } else {
                "the name has no IPv6 address"
            }),
            Some(dns::Answer::ServerError(code)) => ConnectError::Resolver(format!(
                "{name}: the VPN's DNS resolver answered {}",
                match code {
                    2 => "SERVFAIL".to_string(),
                    5 => "REFUSED".to_string(),
                    c => format!("error code {c}"),
                }
            )),
            None => ConnectError::Tunnel(format!(
                "the VPN's DNS resolver didn't answer in {}s: the tunnel isn't passing traffic",
                DNS_TIMEOUT.as_secs()
            )),
        };
        let _ = reply.send(Err(error));
    }

    /// Starts a TCP connection to `addr:port`.
    fn open(&mut self, addr: IpAddr, port: u16, reply: Reply) {
        self.open_then(addr, Vec::new(), port, reply)
    }

    /// Starts a TCP connection to `addr:port`, then to each of `rest` in
    /// turn while they refuse.
    fn open_then(&mut self, addr: IpAddr, mut rest: Vec<IpAddr>, port: u16, reply: Reply) {
        let mut socket = tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0; TCP_RX_BUFFER]),
            tcp::SocketBuffer::new(vec![0; TCP_TX_BUFFER]),
        );
        // Give up on a peer that stops acknowledging data.
        socket.set_timeout(Some(smoltcp::time::Duration::from_secs(60)));
        socket.set_nagle_enabled(false);
        socket.set_hop_limit(Some(HOP_LIMIT));

        self.next_port = self.next_port.checked_add(1).unwrap_or(49152);
        let remote = (IpAddress::from(addr), port);
        if let Err(e) = socket.connect(self.iface.context(), remote, self.next_port) {
            if !rest.is_empty() {
                let next = rest.remove(0);
                return self.open_then(next, rest, port, reply);
            }
            let e = io::Error::new(io::ErrorKind::AddrNotAvailable, format!("{addr}: {e}"));
            let _ = reply.send(Err(ConnectError::Target(e)));
            return;
        }
        self.conns.push(Conn {
            handle: self.sockets.add(socket),
            reply: Some(reply),
            rest,
            port,
            from_app: None,
            pending: None,
            to_app: None,
        });
    }

    /// Moves data between sockets and their streams. Returns whether anything
    /// changed that the stack needs to be polled for.
    fn pump(&mut self) -> bool {
        let mut progress = false;

        if self.pump_dns() {
            progress = true;
        }
        if self.pump_relays() {
            progress = true;
        }

        let mut retry: Vec<(IpAddr, Vec<IpAddr>, u16, Reply)> = Vec::new();
        let mut i = 0;
        while i < self.conns.len() {
            let conn = &mut self.conns[i];
            let socket = self.sockets.get_mut::<tcp::Socket>(conn.handle);

            if let Some(reply) = conn.reply.take() {
                match socket.state() {
                    State::SynSent | State::SynReceived if !reply.is_closed() => {
                        conn.reply = Some(reply);
                        i += 1;
                        continue;
                    }
                    State::SynSent | State::SynReceived => socket.abort(),
                    State::Closed | State::TimeWait if !conn.rest.is_empty() => {
                        // Refused here: the name's next address.
                        let mut rest = std::mem::take(&mut conn.rest);
                        let next = rest.remove(0);
                        retry.push((next, rest, conn.port, reply));
                    }
                    State::Closed | State::TimeWait => {
                        // Our socket gives up long after the pool's connect timeout,
                        // so closing here means the destination reset us.
                        let e = io::Error::new(
                            io::ErrorKind::ConnectionRefused,
                            "connection refused by the destination",
                        );
                        let _ = reply.send(Err(ConnectError::Target(e)));
                    }
                    _ => {
                        let (app_tx, from_app) = mpsc::channel(CHANNEL_DEPTH);
                        let (to_app, app_rx) = mpsc::channel(CHANNEL_DEPTH);
                        let stream = Stream {
                            tx: StreamTx {
                                tx: app_tx,
                                wake: self.wake.clone(),
                            },
                            rx: StreamRx {
                                rx: app_rx,
                                wake: self.wake.clone(),
                            },
                        };
                        if reply.send(Ok(stream)).is_ok() {
                            conn.from_app = Some(from_app);
                            conn.to_app = Some(to_app);
                        } else {
                            socket.abort();
                        }
                    }
                }
                progress = true;
            }

            // Socket -> app.
            if let Some(to_app) = &conn.to_app {
                if to_app.is_closed() {
                    // The app is done with this connection.
                    socket.abort();
                    conn.to_app = None;
                    conn.from_app = None;
                    conn.pending = None;
                    progress = true;
                } else {
                    while socket.can_recv() {
                        let Ok(permit) = to_app.try_reserve() else {
                            break;
                        };
                        let Ok(data) = socket.recv(|buf| {
                            let n = buf.len().min(CHUNK);
                            (n, Bytes::copy_from_slice(&buf[..n]))
                        }) else {
                            break;
                        };
                        permit.send(data);
                        // Reading opened the receive window; tell the peer.
                        progress = true;
                    }
                    if !socket.may_recv() {
                        // Remote finished sending and everything was delivered.
                        conn.to_app = None;
                    }
                }
            }

            // App -> socket.
            loop {
                if conn.pending.is_none() {
                    let Some(from_app) = &mut conn.from_app else {
                        break;
                    };
                    match from_app.try_recv() {
                        Ok(data) => conn.pending = Some(data),
                        Err(mpsc::error::TryRecvError::Empty) => break,
                        Err(mpsc::error::TryRecvError::Disconnected) => {
                            // The app shut down its write half.
                            conn.from_app = None;
                            socket.close();
                            progress = true;
                            break;
                        }
                    }
                }
                let data = conn.pending.as_mut().unwrap();
                match socket.send_slice(data) {
                    Ok(n) if n > 0 => {
                        let _ = data.split_to(n);
                        if data.is_empty() {
                            conn.pending = None;
                        }
                        progress = true;
                    }
                    Ok(_) => break,
                    Err(_) => {
                        // The connection can no longer send.
                        conn.pending = None;
                        conn.from_app = None;
                        break;
                    }
                }
            }

            let finished = conn.reply.is_none()
                && conn.to_app.is_none()
                && matches!(socket.state(), State::Closed | State::TimeWait);
            if finished {
                let conn = self.conns.swap_remove(i);
                self.sockets.remove(conn.handle);
            } else {
                i += 1;
            }
        }
        for (addr, rest, port, reply) in retry {
            self.open_then(addr, rest, port, reply);
            progress = true;
        }

        progress
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// On Mullvad's relays a handshake with the parent key unloads the
    /// ephemeral peer. After a post-quantum rekey, every handshake the
    /// tunnel makes, the first and any resend, is the ephemeral key's: the
    /// relay's parent peer can't take one, its ephemeral peer can.
    #[tokio::test]
    async fn after_a_rekey_no_handshake_uses_the_parent_key() {
        let relay = StaticSecret::from([1u8; 32]);
        let parent = [2u8; 32];
        let ephemeral = [3u8; 32];
        let psk = [4u8; 32];
        let wg = WireGuard {
            private_key: crate::Key(parent),
            peer_public_key: crate::Key(PublicKey::from(&relay).to_bytes()),
            preshared_key: None,
            server: "192.0.2.1:51820".parse().unwrap(),
            addresses: vec!["10.64.0.2".parse().unwrap()],
            dns: vec![],
            mtu: 1420,
            keepalive: Some(25),
            obfuscation: Obfuscation::None,
            quantum: crate::Quantum::None,
        };
        let (tx, _sent) = mpsc::channel(16);
        let (_incoming, rx) = mpsc::channel(16);
        let channel = Channel {
            tx,
            rx,
            wake: None,
            _entry: None,
        };
        let mut actor = Actor::new(&wg, Transport::Channel(channel), Arc::new(Notify::new()));

        fn initiation(actor: &mut Actor, force: bool) -> Vec<u8> {
            match actor
                .tunn
                .format_handshake_initiation(&mut actor.buf, force)
            {
                TunnResult::WriteToNetwork(p) => p.to_vec(),
                _ => panic!("no handshake initiation"),
            }
        }
        // Whether the relay's peer for `key` (with `psk`) answers `packet`.
        let takes = |key: [u8; 32], psk: Option<[u8; 32]>, packet: &[u8]| {
            let peer = PublicKey::from(&StaticSecret::from(key));
            let mut side = Tunn::new(relay.clone(), peer, psk, None, 9, None);
            let mut buf = vec![0u8; 2048];
            matches!(
                side.decapsulate(None, packet, &mut buf),
                TunnResult::WriteToNetwork(_)
            )
        };

        let before = initiation(&mut actor, false);
        assert!(takes(parent, None, &before), "before: the parent's");

        let (reply, _result) = oneshot::channel();
        actor.accept(Cmd::Rekey {
            private_key: crate::Key(ephemeral),
            psk: crate::Key(psk),
            reply,
        });
        assert!(actor.initiate, "the rekey starts a handshake");
        for force in [false, true, true] {
            let packet = initiation(&mut actor, force);
            assert!(
                !takes(parent, None, &packet),
                "a handshake with the parent key"
            );
            assert!(takes(ephemeral, Some(psk), &packet));
        }
    }
}
