//! The program's side of the tunnel: a TCP/IP stack (smoltcp) on the TUN
//! device that accepts every TCP connection the program makes, whatever the
//! destination, and bridges each one to a new connection through the VPN pool.
//! DNS queries are answered by [`FakeDns`]; other UDP and all ICMP are dropped.

use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::Ipv4Addr;
use std::os::fd::{AsRawFd, OwnedFd};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use cloak_reqwest::{Connector, Stream};
use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{self, ChecksumCapabilities, DeviceCapabilities, Medium};
use smoltcp::socket::tcp::{self, State};
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{
    HardwareAddress, IpAddress, IpCidr, IpListenEndpoint, IpProtocol, Ipv4Packet, Ipv4Repr,
    TcpPacket, UdpPacket, UdpRepr,
};
use tokio::io::unix::AsyncFd;
use tokio::sync::{Notify, mpsc, oneshot};

use crate::dns::FakeDns;
use crate::netns::{GATEWAY, MTU};

const TCP_RX_BUFFER: usize = 256 * 1024;
const TCP_TX_BUFFER: usize = 256 * 1024;
const CHUNK: usize = 16 * 1024;
const CHANNEL_DEPTH: usize = 16;
/// A connection that never finishes its handshake is dropped after this.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(30);

/// What the program did, for a summary at the end.
#[derive(Debug, Default, Clone, Copy)]
pub struct Stats {
    /// TCP connections the program opened.
    pub connections: usize,
    /// DNS queries it sent.
    pub dns_queries: usize,
}

/// Runs until `stop` resolves (the program exited).
pub async fn run(
    connector: Connector,
    tun: OwnedFd,
    stop: impl Future<Output = ()>,
) -> io::Result<Stats> {
    set_nonblocking(&tun)?;
    let tun = AsyncFd::new(tun)?;
    let mut stack = Stack::new(connector);
    let wake = stack.wake.clone();
    let mut packet = vec![0u8; 65536];
    tokio::pin!(stop);

    loop {
        stack.service(&tun);
        let delay = stack
            .iface
            .poll_delay(SmolInstant::now(), &stack.sockets)
            .map(|d| Duration::from_micros(d.total_micros()))
            .unwrap_or(Duration::from_secs(60));

        tokio::select! {
            guard = tun.readable() => {
                let mut guard = guard?;
                // Take everything that's queued before running the stack.
                loop {
                    match guard.try_io(|fd| read(fd.get_ref(), &mut packet)) {
                        Ok(Ok(n)) => stack.receive(&packet[..n], &tun),
                        Ok(Err(e)) => return Err(e),
                        Err(_would_block) => break,
                    }
                }
            }
            _ = wake.notified() => {}
            _ = tokio::time::sleep(delay) => {}
            _ = &mut stop => return Ok(stack.stats),
        }
    }
}

/// The smoltcp "network card": packets to and from the TUN device.
struct Device {
    rx: VecDeque<Vec<u8>>,
    tx: VecDeque<Vec<u8>>,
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
        caps.max_transmission_unit = MTU;
        caps
    }
}

/// A TCP connection from the program, identified by its 4-tuple.
type Flow = (Ipv4Addr, u16, Ipv4Addr, u16);

struct Conn {
    handle: SocketHandle,
    flow: Flow,
    created: Instant,
    /// Set once the program's handshake completed and the VPN side was asked
    /// to connect; resolves to whether that worked.
    ready: Option<oneshot::Receiver<bool>>,
    started: bool,
    /// Program -> VPN.
    up: Option<mpsc::Sender<Bytes>>,
    /// VPN -> program, plus data taken from it that the socket had no room for.
    down: Option<mpsc::Receiver<Bytes>>,
    pending: Option<Bytes>,
}

struct Stack {
    connector: Connector,
    iface: Interface,
    device: Device,
    sockets: SocketSet<'static>,
    conns: Vec<Conn>,
    flows: HashMap<Flow, ()>,
    dns: FakeDns,
    wake: Arc<Notify>,
    stats: Stats,
}

impl Stack {
    fn new(connector: Connector) -> Stack {
        let mut device = Device {
            rx: VecDeque::new(),
            tx: VecDeque::new(),
        };
        let mut config = Config::new(HardwareAddress::Ip);
        config.random_seed = rand_seed();
        let mut iface = Interface::new(config, &mut device, SmolInstant::now());
        iface.update_ip_addrs(|addrs| {
            let _ = addrs.push(IpCidr::new(IpAddress::Ipv4(GATEWAY), 24));
        });
        // Accept traffic for any destination: smoltcp does that for addresses
        // routed via one of our own.
        iface.set_any_ip(true);
        let _ = iface.routes_mut().add_default_ipv4_route(GATEWAY);

        Stack {
            connector,
            iface,
            device,
            sockets: SocketSet::new(Vec::new()),
            conns: Vec::new(),
            flows: HashMap::new(),
            dns: FakeDns::default(),
            wake: Arc::new(Notify::new()),
            stats: Stats::default(),
        }
    }

    /// One packet from the program.
    fn receive(&mut self, packet: &[u8], tun: &AsyncFd<OwnedFd>) {
        let Ok(ip) = Ipv4Packet::new_checked(packet) else {
            return; // IPv6 or garbage: the namespace has no IPv6 route anyway
        };
        let (src, dst) = (ip.src_addr(), ip.dst_addr());
        match ip.next_header() {
            IpProtocol::Udp => {
                let Ok(udp) = UdpPacket::new_checked(ip.payload()) else {
                    return;
                };
                if udp.dst_port() == 53
                    && let Some(answer) = self.dns.answer(udp.payload())
                {
                    self.stats.dns_queries += 1;
                    let reply = udp_packet(dst, 53, src, udp.src_port(), &answer);
                    let _ = write(tun.get_ref(), &reply);
                }
                // Other UDP (QUIC, WebRTC…) is not supported: dropped, and
                // programs fall back to TCP.
            }
            IpProtocol::Tcp => {
                let Ok(tcp) = TcpPacket::new_checked(ip.payload()) else {
                    return;
                };
                let flow = (src, tcp.src_port(), dst, tcp.dst_port());
                if tcp.syn() && !tcp.ack() && !self.flows.contains_key(&flow) {
                    self.listen(flow);
                }
                self.device.rx.push_back(packet.to_vec());
            }
            _ => {}
        }
    }

    /// A socket ready to accept this one new connection.
    fn listen(&mut self, flow: Flow) {
        let mut socket = tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0; TCP_RX_BUFFER]),
            tcp::SocketBuffer::new(vec![0; TCP_TX_BUFFER]),
        );
        socket.set_nagle_enabled(false);
        socket.set_timeout(Some(smoltcp::time::Duration::from_secs(120)));
        let endpoint = IpListenEndpoint {
            addr: Some(IpAddress::Ipv4(flow.2)),
            port: flow.3,
        };
        if socket.listen(endpoint).is_err() {
            return;
        }
        self.flows.insert(flow, ());
        self.stats.connections += 1;
        self.conns.push(Conn {
            handle: self.sockets.add(socket),
            flow,
            created: Instant::now(),
            ready: None,
            started: false,
            up: None,
            down: None,
            pending: None,
        });
    }

    /// Runs the stack and moves data until nothing more can happen right now.
    fn service(&mut self, tun: &AsyncFd<OwnedFd>) {
        loop {
            self.iface
                .poll(SmolInstant::now(), &mut self.device, &mut self.sockets);
            while let Some(packet) = self.device.tx.pop_front() {
                // A full TUN queue drops the packet; TCP retransmits it.
                let _ = write(tun.get_ref(), &packet);
            }
            if !self.pump() {
                break;
            }
        }
    }

    fn pump(&mut self) -> bool {
        let mut progress = false;
        let mut i = 0;
        while i < self.conns.len() {
            let conn = &mut self.conns[i];
            let socket = self.sockets.get_mut::<tcp::Socket>(conn.handle);
            let state = socket.state();

            if !conn.started {
                match state {
                    State::Listen | State::SynReceived => {
                        if conn.created.elapsed() > HANDSHAKE_TIMEOUT {
                            socket.abort();
                        }
                    }
                    State::Closed | State::TimeWait => {}
                    _ => {
                        start(conn, &self.connector, &self.dns, self.wake.clone());
                        progress = true;
                    }
                }
            }

            if let Some(ready) = &mut conn.ready {
                match ready.try_recv() {
                    Ok(true) => {
                        conn.ready = None;
                        progress = true;
                    }
                    Err(oneshot::error::TryRecvError::Empty) => {}
                    Ok(false) | Err(oneshot::error::TryRecvError::Closed) => {
                        // The VPN side could not connect: refuse the program's
                        // connection.
                        conn.ready = None;
                        conn.up = None;
                        conn.down = None;
                        socket.abort();
                        progress = true;
                    }
                }
            }

            if conn.started && conn.ready.is_none() {
                // Program -> VPN.
                if let Some(up) = &conn.up {
                    while socket.can_recv() {
                        let permit = match up.try_reserve() {
                            Ok(permit) => permit,
                            Err(mpsc::error::TrySendError::Full(_)) => break,
                            Err(mpsc::error::TrySendError::Closed(_)) => {
                                socket.abort();
                                break;
                            }
                        };
                        let Ok(data) = socket.recv(|buf| {
                            let n = buf.len().min(CHUNK);
                            (n, Bytes::copy_from_slice(&buf[..n]))
                        }) else {
                            break;
                        };
                        permit.send(data);
                        progress = true;
                    }
                    if !socket.may_recv() && !socket.can_recv() {
                        // The program finished sending.
                        conn.up = None;
                        progress = true;
                    }
                }

                // VPN -> program.
                loop {
                    if conn.pending.is_none() {
                        let Some(down) = &mut conn.down else { break };
                        match down.try_recv() {
                            Ok(data) => conn.pending = Some(data),
                            Err(mpsc::error::TryRecvError::Empty) => break,
                            Err(mpsc::error::TryRecvError::Disconnected) => {
                                conn.down = None;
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
                            conn.pending = None;
                            conn.down = None;
                            break;
                        }
                    }
                }
            }

            if matches!(socket.state(), State::Closed | State::TimeWait) {
                let conn = self.conns.swap_remove(i);
                self.sockets.remove(conn.handle);
                self.flows.remove(&conn.flow);
                progress = true;
            } else {
                i += 1;
            }
        }
        progress
    }
}

/// The program finished its handshake: open the VPN side.
fn start(conn: &mut Conn, connector: &Connector, dns: &FakeDns, wake: Arc<Notify>) {
    conn.started = true;
    let (dst, port) = (conn.flow.2, conn.flow.3);
    let host = if FakeDns::is_fake(dst) {
        dns.name(dst).map(str::to_string)
    } else {
        Some(dst.to_string())
    };
    let (ready_tx, ready_rx) = oneshot::channel();
    let (up_tx, up_rx) = mpsc::channel(CHANNEL_DEPTH);
    let (down_tx, down_rx) = mpsc::channel(CHANNEL_DEPTH);
    conn.ready = Some(ready_rx);
    conn.up = Some(up_tx);
    conn.down = Some(down_rx);

    let connector = connector.clone();
    tokio::spawn(async move {
        let Some(host) = host else {
            // A placeholder address we no longer (or never) handed out.
            let _ = ready_tx.send(false);
            wake.notify_one();
            return;
        };
        match connector.connect(&host, port).await {
            Ok(stream) => {
                let _ = ready_tx.send(true);
                wake.notify_one();
                bridge(stream, up_rx, down_tx, wake).await;
            }
            Err(e) => {
                tracing::info!("{host}:{port}: {e}");
                let _ = ready_tx.send(false);
                wake.notify_one();
            }
        }
    });
}

/// Moves data between the stack's channels and the VPN connection.
async fn bridge(
    stream: Stream,
    mut up: mpsc::Receiver<Bytes>,
    down: mpsc::Sender<Bytes>,
    wake: Arc<Notify>,
) {
    let Stream { tx, mut rx } = stream;
    let upload = async {
        while let Some(data) = up.recv().await {
            // Room freed up in the channel: the stack may have more to send.
            wake.notify_one();
            if tx.send(data).await.is_err() {
                break;
            }
        }
        // Dropping `tx` half-closes the VPN connection.
        drop(tx);
    };
    let download = async {
        loop {
            tokio::select! {
                data = rx.recv() => match data {
                    Some(data) => {
                        if down.send(data).await.is_err() {
                            break;
                        }
                        wake.notify_one();
                    }
                    None => break,
                },
                // The program's connection is gone.
                _ = down.closed() => break,
            }
        }
        drop(down);
        wake.notify_one();
    };
    tokio::join!(upload, download);
}

fn udp_packet(
    src: Ipv4Addr,
    src_port: u16,
    dst: Ipv4Addr,
    dst_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    let udp = UdpRepr { src_port, dst_port };
    let ip = Ipv4Repr {
        src_addr: src,
        dst_addr: dst,
        next_header: IpProtocol::Udp,
        payload_len: udp.header_len() + payload.len(),
        hop_limit: 64,
    };
    let mut buf = vec![0u8; ip.buffer_len() + ip.payload_len];
    let caps = ChecksumCapabilities::default();
    let mut packet = Ipv4Packet::new_unchecked(&mut buf);
    ip.emit(&mut packet, &caps);
    udp.emit(
        &mut UdpPacket::new_unchecked(packet.payload_mut()),
        &IpAddress::Ipv4(src),
        &IpAddress::Ipv4(dst),
        payload.len(),
        |b| b.copy_from_slice(payload),
        &caps,
    );
    buf
}

fn rand_seed() -> u64 {
    let mut seed = [0u8; 8];
    let _ = getrandom(&mut seed);
    u64::from_ne_bytes(seed)
}

fn getrandom(buf: &mut [u8]) -> io::Result<()> {
    let n = unsafe { libc::getrandom(buf.as_mut_ptr().cast(), buf.len(), 0) };
    if n < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn set_nonblocking(fd: &OwnedFd) -> io::Result<()> {
    let raw = fd.as_raw_fd();
    let flags = unsafe { libc::fcntl(raw, libc::F_GETFL) };
    if flags < 0 || unsafe { libc::fcntl(raw, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn read(fd: &OwnedFd, buf: &mut [u8]) -> io::Result<usize> {
    let n = unsafe { libc::read(fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
    if n < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(n as usize)
    }
}

fn write(fd: &OwnedFd, buf: &[u8]) -> io::Result<usize> {
    let n = unsafe { libc::write(fd.as_raw_fd(), buf.as_ptr().cast(), buf.len()) };
    if n < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(n as usize)
    }
}
