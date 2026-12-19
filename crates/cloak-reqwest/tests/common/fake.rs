//! A fake WireGuard VPN server on localhost that serves HTTP from inside its
//! tunnel. Shared by the integration tests of both crates.
#![allow(dead_code)]

use std::collections::VecDeque;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use boringtun::noise::{Tunn, TunnResult};
use boringtun::x25519::{PublicKey, StaticSecret};
use cloak_reqwest::{Endpoint, Key, WireGuard};
use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::phy::ChecksumCapabilities;
use smoltcp::phy::{self, DeviceCapabilities, Medium};
use smoltcp::socket::{tcp, udp};
use smoltcp::time::Instant;
use smoltcp::wire::{
    HardwareAddress, IpAddress, IpCidr, IpProtocol, Ipv4Packet, Ipv4Repr, UdpPacket, UdpRepr,
};
use tokio::net::UdpSocket;

pub const SERVER_IP: &str = "10.0.0.1";
pub const BIG: usize = 2 * 1024 * 1024;
const MTU: usize = 1420;

/// The TLS ClientHello records the fake servers received, with the name of
/// the server: a TLS connection is closed once its first record is in.
pub static CLIENT_HELLOS: Mutex<Vec<(&str, Vec<u8>)>> = Mutex::new(Vec::new());

/// Every name the fake servers' resolvers were asked for (lowercase, no
/// trailing dot), in order: what the VPN's resolver would learn.
pub static DNS_NAMES: Mutex<Vec<String>> = Mutex::new(Vec::new());

/// The IP TTL of each TCP packet the fake servers received through the
/// tunnel, with the name of the server.
pub static TCP_TTLS: Mutex<Vec<(&str, u8)>> = Mutex::new(Vec::new());

struct Device(VecDeque<Vec<u8>>, VecDeque<Vec<u8>>);
struct Rx(Vec<u8>);
struct Tx<'a>(&'a mut VecDeque<Vec<u8>>);

impl phy::RxToken for Rx {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(&self.0)
    }
}
impl phy::TxToken for Tx<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let mut p = vec![0; len];
        let r = f(&mut p);
        self.0.push_back(p);
        r
    }
}
impl phy::Device for Device {
    type RxToken<'a> = Rx;
    type TxToken<'a> = Tx<'a>;
    fn receive(&mut self, _: Instant) -> Option<(Rx, Tx<'_>)> {
        Some((Rx(self.0.pop_front()?), Tx(&mut self.1)))
    }
    fn transmit(&mut self, _: Instant) -> Option<Tx<'_>> {
        Some(Tx(&mut self.1))
    }
    fn capabilities(&self) -> DeviceCapabilities {
        let mut c = DeviceCapabilities::default();
        c.medium = Medium::Ip;
        c.max_transmission_unit = MTU;
        c
    }
}

struct Conn {
    handle: SocketHandle,
    request: Vec<u8>,
    response: Option<(Vec<u8>, usize)>,
}

/// Starts a fake VPN server whose HTTP server answers `/` with `name` and
/// `/big` with BIG bytes. Returns its endpoint.
pub async fn fake_server(name: &'static str) -> Endpoint {
    fake_server_psk(name, None).await
}

/// Like [`fake_server`], with a WireGuard preshared key on the server side.
/// The returned endpoint carries the same key.
pub async fn fake_server_psk(name: &'static str, psk: Option<[u8; 32]>) -> Endpoint {
    start(name, psk, None).await
}

/// Like [`fake_server`], that also forwards UDP sent through its tunnel to
/// other addresses out of its own socket, like a VPN server would: an entry
/// for multihop. Counts the datagrams it forwarded.
pub async fn fake_entry(name: &'static str) -> (Endpoint, Arc<AtomicUsize>) {
    let forwarded = Arc::new(AtomicUsize::new(0));
    (start(name, None, Some(forwarded.clone())).await, forwarded)
}

/// A udp-over-tcp server in front of `endpoint`'s fake server, as Mullvad
/// runs on its relays: takes TCP connections, unwraps each length-prefixed
/// datagram and sends it on over UDP, and wraps the replies. Points the
/// endpoint at it, and counts the datagrams that came in over TCP.
pub async fn behind_udp_over_tcp(endpoint: &mut Endpoint) -> Arc<AtomicUsize> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let wireguard = endpoint.wireguard.server;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    endpoint.wireguard.obfuscation =
        cloak_reqwest::Obfuscation::UdpOverTcp(listener.local_addr().unwrap());
    let unwrapped = Arc::new(AtomicUsize::new(0));
    let count = unwrapped.clone();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let count = count.clone();
            tokio::spawn(async move {
                let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
                udp.connect(wireguard).await.unwrap();
                let (mut rx, mut tx) = tcp.into_split();
                let udp = Arc::new(udp);
                let replies = udp.clone();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 65535];
                    while let Ok(n) = replies.recv(&mut buf[2..]).await {
                        buf[..2].copy_from_slice(&(n as u16).to_be_bytes());
                        if tx.write_all(&buf[..2 + n]).await.is_err() {
                            return;
                        }
                    }
                });
                let mut buf = vec![0u8; 65535];
                loop {
                    let mut len = [0u8; 2];
                    if rx.read_exact(&mut len).await.is_err() {
                        return;
                    }
                    let len = u16::from_be_bytes(len) as usize;
                    if rx.read_exact(&mut buf[..len]).await.is_err() {
                        return;
                    }
                    count.fetch_add(1, Ordering::Relaxed);
                    let _ = udp.send(&buf[..len]).await;
                }
            });
        }
    });
    unwrapped
}

/// A service inside the fake server's tunnel: called with each TCP
/// connection to its port, as a byte stream.
pub type Service = Arc<dyn Fn(tokio::io::DuplexStream) + Send + Sync>;

/// (Ephemeral key, PSK) pairs the config service registered.
pub type Rekeys = std::sync::mpsc::Receiver<([u8; 32], [u8; 32])>;

/// What a fake server with a tunnel config service saw.
#[derive(Default)]
pub struct Quantum {
    /// New peers registered: (WireGuard public key, preshared key). The
    /// server takes each as a second peer, as Mullvad's relays do.
    pub rekeys: Mutex<Option<Rekeys>>,
    /// TCP packets to the web server (port 80) that came in under the
    /// account's own key, and under a registered key with its PSK.
    pub web_parent: AtomicUsize,
    pub web_psk: AtomicUsize,
    /// The preshared keys sessions were made with (none: the parent's).
    pub sessions: Mutex<Vec<Option<[u8; 32]>>>,
}

/// Like [`fake_server`], with `service` listening on `port` inside the
/// tunnel, and new peers taken from `quantum.rekeys`. The endpoint offers
/// Mullvad's ephemeral-peer exchange at that port.
pub async fn fake_server_quantum(
    name: &'static str,
    port: u16,
    service: Service,
    quantum: Arc<Quantum>,
) -> Endpoint {
    let mut e = start_with(name, None, None, Some((port, service, quantum))).await;
    e.wireguard.quantum =
        cloak_reqwest::Quantum::EphemeralPeer(SocketAddr::new(SERVER_IP.parse().unwrap(), port));
    e
}

type Extra = Option<(u16, Service, Arc<Quantum>)>;

async fn start(
    name: &'static str,
    psk: Option<[u8; 32]>,
    forwarded: Option<Arc<AtomicUsize>>,
) -> Endpoint {
    start_with(name, psk, forwarded, None).await
}

async fn start_with(
    name: &'static str,
    psk: Option<[u8; 32]>,
    forwarded: Option<Arc<AtomicUsize>>,
    extra: Extra,
) -> Endpoint {
    let server_secret = StaticSecret::from(rand::random::<[u8; 32]>());
    let client_secret: [u8; 32] = rand::random();
    let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let endpoint = Endpoint {
        provider: "fake".into(),
        name: name.into(),
        country: None,
        city: None,
        wireguard: WireGuard {
            private_key: Key::from_bytes(client_secret),
            peer_public_key: Key::from_bytes(PublicKey::from(&server_secret).to_bytes()),
            preshared_key: psk.map(Key::from_bytes),
            server: udp.local_addr().unwrap(),
            addresses: vec!["10.0.0.2".parse().unwrap()],
            dns: vec![SERVER_IP.parse().unwrap()],
            mtu: MTU,
            keepalive: None,
            obfuscation: Default::default(),
            quantum: Default::default(),
        },
    };
    let client_public = PublicKey::from(&StaticSecret::from(client_secret));
    tokio::spawn(serve(
        name,
        udp,
        server_secret,
        client_public,
        psk,
        forwarded,
        extra,
    ));
    endpoint
}

/// A TCP connection to the in-tunnel service, pumped to and from it.
struct SvcConn {
    handle: SocketHandle,
    to: Option<tokio::sync::mpsc::UnboundedSender<Vec<u8>>>,
    from: Option<tokio::sync::mpsc::UnboundedReceiver<Vec<u8>>>,
    pending: Vec<u8>,
}

/// Starts `service` on a byte stream whose other end is two channels.
fn spawn_service(
    service: &Service,
) -> (
    tokio::sync::mpsc::UnboundedSender<Vec<u8>>,
    tokio::sync::mpsc::UnboundedReceiver<Vec<u8>>,
) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let (ours, theirs) = tokio::io::duplex(256 * 1024);
    let (to_tx, mut to_rx) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
    let (from_tx, from_rx) = tokio::sync::mpsc::unbounded_channel();
    let (mut read, mut write) = tokio::io::split(ours);
    tokio::spawn(async move {
        while let Some(data) = to_rx.recv().await {
            if write.write_all(&data).await.is_err() {
                break;
            }
        }
        let _ = write.shutdown().await;
    });
    tokio::spawn(async move {
        let mut buf = vec![0u8; 16 * 1024];
        while let Ok(n) = read.read(&mut buf).await {
            if n == 0 || from_tx.send(buf[..n].to_vec()).is_err() {
                break;
            }
        }
    });
    service(theirs);
    (to_tx, from_rx)
}

async fn serve(
    name: &'static str,
    udp: UdpSocket,
    secret: StaticSecret,
    peer: PublicKey,
    psk: Option<[u8; 32]>,
    forwarded: Option<Arc<AtomicUsize>>,
    extra: Extra,
) {
    // Forwarding: one outside socket, and the tunnel side of the flow that
    // last used it.
    let nat = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut nat_client: Option<SocketAddrV4> = None;
    let server_secret = secret.clone();
    let mut tunn = Tunn::new(secret, peer, psk, None, 1, None);
    // Peers registered through the service, newest last, with their PSK.
    let mut extra_tunns: Vec<(Tunn, [u8; 32])> = Vec::new();
    let mut svc_conns: Vec<SvcConn> = Vec::new();
    let rekeys = extra
        .as_ref()
        .and_then(|(_, _, q)| q.rekeys.lock().unwrap().take());
    let mut dev = Device(VecDeque::new(), VecDeque::new());
    let mut iface = Interface::new(Config::new(HardwareAddress::Ip), &mut dev, Instant::now());
    iface.update_ip_addrs(|a| {
        a.push(IpCidr::new(SERVER_IP.parse::<IpAddr>().unwrap().into(), 24))
            .unwrap();
    });
    let mut sockets = SocketSet::new(vec![]);
    let mut dns_socket = udp::Socket::new(
        udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 16], vec![0; 8192]),
        udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 16], vec![0; 8192]),
    );
    dns_socket.bind(53).unwrap();
    let dns = sockets.add(dns_socket);
    let mut conns: Vec<Conn> = vec![];
    // "blackhole.test" makes the server stop forwarding anything: the tunnel
    // stays up (handshakes, keepalives) but carries no traffic.
    let mut blackhole = false;
    let mut peer_addr: Option<SocketAddr> = None;
    let mut buf = vec![0u8; 65535];
    let mut datagram = vec![0u8; 65535];

    loop {
        if let Some(rx) = &rekeys {
            while let Ok((public, psk)) = rx.try_recv() {
                let index = 2 + extra_tunns.len() as u32;
                extra_tunns.push((
                    Tunn::new(
                        server_secret.clone(),
                        PublicKey::from(public),
                        Some(psk),
                        None,
                        index,
                        None,
                    ),
                    psk,
                ));
            }
        }
        if let Some((port, service, _)) = &extra {
            if !svc_conns
                .iter()
                .any(|c| sockets.get::<tcp::Socket>(c.handle).state() == tcp::State::Listen)
            {
                let mut s = tcp::Socket::new(
                    tcp::SocketBuffer::new(vec![0; 65536]),
                    tcp::SocketBuffer::new(vec![0; 65536]),
                );
                s.listen(*port).unwrap();
                svc_conns.push(SvcConn {
                    handle: sockets.add(s),
                    to: None,
                    from: None,
                    pending: Vec::new(),
                });
            }
            svc_conns.retain_mut(|c| {
                let s = sockets.get_mut::<tcp::Socket>(c.handle);
                if c.to.is_none() && s.state() == tcp::State::Established {
                    let (to, from) = spawn_service(service);
                    c.to = Some(to);
                    c.from = Some(from);
                }
                if let Some(to) = &c.to {
                    while s.can_recv() {
                        let mut data = Vec::new();
                        s.recv(|b| {
                            data.extend_from_slice(b);
                            (b.len(), ())
                        })
                        .unwrap();
                        let _ = to.send(data);
                    }
                    if !s.may_recv() {
                        c.to = None; // the client is done sending
                    }
                }
                let mut closed = false;
                if let Some(from) = &mut c.from {
                    loop {
                        match from.try_recv() {
                            Ok(data) => c.pending.extend(data),
                            Err(tokio::sync::mpsc::error::TryRecvError::Empty) => break,
                            Err(_) => {
                                closed = true;
                                break;
                            }
                        }
                    }
                }
                if !c.pending.is_empty() && s.can_send() {
                    let n = s.send_slice(&c.pending).unwrap();
                    c.pending.drain(..n);
                }
                if closed && c.pending.is_empty() {
                    s.close();
                }
                let done = c.from.is_some() && s.state() == tcp::State::Closed;
                if done {
                    sockets.remove(c.handle);
                }
                !done
            });
        }
        // Keep one socket listening at all times.
        if !conns
            .iter()
            .any(|c| sockets.get::<tcp::Socket>(c.handle).state() == tcp::State::Listen)
        {
            let mut s = tcp::Socket::new(
                tcp::SocketBuffer::new(vec![0; 65536]),
                tcp::SocketBuffer::new(vec![0; 65536]),
            );
            s.listen(80).unwrap();
            conns.push(Conn {
                handle: sockets.add(s),
                request: vec![],
                response: None,
            });
        }

        iface.poll(Instant::now(), &mut dev, &mut sockets);
        let socket = sockets.get_mut::<udp::Socket>(dns);
        while let Ok((query, meta)) = socket.recv() {
            let query = query.to_vec();
            if query.ends_with(b"\x09blackhole\x04test\x00\x00\x01\x00\x01") {
                blackhole = true;
                continue;
            }
            if let Some(answer) = dns_answer(&query) {
                socket.send_slice(&answer, meta.endpoint).unwrap();
            }
        }
        iface.poll(Instant::now(), &mut dev, &mut sockets);
        while let (Some(client), Ok((n, SocketAddr::V4(from)))) =
            (nat_client, nat.try_recv_from(&mut datagram))
        {
            let packet = udp_packet(from, client, &datagram[..n]);
            // Too big for the tunnel: a real path would drop it too.
            if packet.len() <= MTU {
                dev.1.push_back(packet);
            }
        }
        if blackhole {
            dev.1.clear();
        }
        while let Some(p) = dev.1.pop_front() {
            // To the newest peer with a session, else the account's.
            let out = match extra_tunns
                .iter_mut()
                .rev()
                .find(|(t, _)| t.stats().0.is_some())
            {
                Some((t, _)) => t,
                None => &mut tunn,
            };
            if let (TunnResult::WriteToNetwork(d), Some(to)) =
                (out.encapsulate(&p, &mut buf), peer_addr)
            {
                udp.send_to(d, to).await.unwrap();
            }
        }

        conns.retain_mut(|c| {
            let s = sockets.get_mut::<tcp::Socket>(c.handle);
            if s.can_recv() {
                s.recv(|b| {
                    c.request.extend_from_slice(b);
                    (b.len(), ())
                })
                .unwrap();
            }
            // A TLS handshake: keep its first record and hang up.
            if c.response.is_none()
                && c.request.first() == Some(&0x16)
                && c.request.len() >= 5
                && c.request.len() >= 5 + u16::from_be_bytes([c.request[3], c.request[4]]) as usize
            {
                CLIENT_HELLOS
                    .lock()
                    .unwrap()
                    .push((name, std::mem::take(&mut c.request)));
                c.response = Some((Vec::new(), 0));
            }
            if c.response.is_none()
                && c.request.first() != Some(&0x16)
                && let Some((status, body)) = respond(name, &c.request)
            {
                let mut r = format!(
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                )
                .into_bytes();
                r.extend(body);
                c.response = Some((r, 0));
            }
            if let Some((r, sent)) = &mut c.response {
                if *sent < r.len() && s.can_send() {
                    *sent += s.send_slice(&r[*sent..]).unwrap();
                }
                if *sent == r.len() {
                    s.close();
                }
            }
            let done = c.response.is_some() && s.state() == tcp::State::Closed;
            if done {
                sockets.remove(c.handle);
            }
            !done
        });

        let delay = iface
            .poll_delay(Instant::now(), &sockets)
            .map(|d| Duration::from_micros(d.total_micros()))
            .unwrap_or(Duration::from_millis(5))
            .min(Duration::from_millis(5));
        let Ok(Ok((n, from))) = tokio::time::timeout(delay, udp.recv_from(&mut datagram)).await
        else {
            continue;
        };
        peer_addr = Some(from);
        // A registered peer's (newest first), if one takes it.
        let mut taken = false;
        for i in (0..extra_tunns.len()).rev() {
            let psk = extra_tunns[i].1;
            let t = &mut extra_tunns[i].0;
            match t.decapsulate(Some(from.ip()), &datagram[..n], &mut buf) {
                TunnResult::Err(_) => continue,
                TunnResult::WriteToNetwork(d) => {
                    udp.send_to(d, from).await.unwrap();
                    while let TunnResult::WriteToNetwork(d) = t.decapsulate(None, &[], &mut buf) {
                        udp.send_to(d, from).await.unwrap();
                    }
                    if datagram[0] == 1
                        && let Some((_, _, q)) = &extra
                    {
                        q.sessions.lock().unwrap().push(Some(psk));
                    }
                }
                TunnResult::WriteToTunnelV4(p, _) | TunnResult::WriteToTunnelV6(p, _) => {
                    if let Some((_, _, q)) = &extra
                        && is_web(p)
                    {
                        q.web_psk.fetch_add(1, Ordering::Relaxed);
                    }
                    dev.0.push_back(p.to_vec());
                }
                TunnResult::Done => {}
            }
            taken = true;
            break;
        }
        if taken {
            continue;
        }
        let result = tunn.decapsulate(Some(from.ip()), &datagram[..n], &mut buf);
        if let Some((_, _, q)) = &extra {
            match &result {
                TunnResult::WriteToNetwork(_) if datagram[0] == 1 => {
                    q.sessions.lock().unwrap().push(None);
                    // As on Mullvad's relays: a handshake from the parent
                    // key unloads the ephemeral peers registered for it.
                    extra_tunns.clear();
                }
                TunnResult::WriteToTunnelV4(p, _) if is_web(p) => {
                    q.web_parent.fetch_add(1, Ordering::Relaxed);
                }
                _ => {}
            }
        }
        match result {
            TunnResult::WriteToNetwork(d) => {
                udp.send_to(d, from).await.unwrap();
                while let TunnResult::WriteToNetwork(d) = tunn.decapsulate(None, &[], &mut buf) {
                    udp.send_to(d, from).await.unwrap();
                }
            }
            TunnResult::WriteToTunnelV4(p, _)
                if forwarded.is_some() && outside_udp(p).is_some() =>
            {
                let (client, to, payload) = outside_udp(p).unwrap();
                nat_client = Some(client);
                let _ = nat.send_to(payload, to).await;
                forwarded.as_ref().unwrap().fetch_add(1, Ordering::Relaxed);
            }
            TunnResult::WriteToTunnelV4(p, _) | TunnResult::WriteToTunnelV6(p, _) if !blackhole => {
                if let Ok(ip) = Ipv4Packet::new_checked(&*p)
                    && ip.next_header() == IpProtocol::Tcp
                {
                    TCP_TTLS.lock().unwrap().push((name, ip.hop_limit()));
                }
                dev.0.push_back(p.to_vec());
            }
            _ => {}
        }
    }
}

/// Whether `packet` is IPv4 TCP to port 80 (the web server).
fn is_web(packet: &[u8]) -> bool {
    Ipv4Packet::new_checked(packet).is_ok_and(|ip| {
        ip.next_header() == IpProtocol::Tcp
            && ip.payload().get(2..4) == Some(&80u16.to_be_bytes()[..])
    })
}

/// Routes: `/big` sends BIG bytes, `/missing` is a 404, `/echo` returns the
/// whole request, anything else returns the server's name. `None` until the
/// request (including any Content-Length body) has fully arrived.
fn respond(name: &str, request: &[u8]) -> Option<(&'static str, Vec<u8>)> {
    let end = request.windows(4).position(|w| w == b"\r\n\r\n")? + 4;
    let head = String::from_utf8_lossy(&request[..end]).to_ascii_lowercase();
    let length = head
        .lines()
        .find_map(|l| l.strip_prefix("content-length:"))
        .and_then(|v| v.trim().parse::<usize>().ok())
        .unwrap_or(0);
    if request.len() < end + length {
        return None;
    }
    let path = head.split_whitespace().nth(1).unwrap_or("/");
    Some(match path {
        "/big" => ("200 OK", vec![b'x'; BIG]),
        "/missing" => ("404 Not Found", b"nope".to_vec()),
        "/echo" => ("200 OK", request.to_vec()),
        _ => ("200 OK", name.as_bytes().to_vec()),
    })
}

/// A query's name in wire form as text: `www.example.com`.
fn dns_name(mut wire: &[u8]) -> String {
    let mut labels = Vec::new();
    while let Some((&len, rest)) = wire.split_first() {
        if len == 0 || rest.len() < len as usize {
            break;
        }
        labels.push(String::from_utf8_lossy(&rest[..len as usize]).to_ascii_lowercase());
        wire = &rest[len as usize..];
    }
    labels.join(".")
}

/// The fake resolver: `nxdomain.test` doesn't exist, `servfail.test` fails,
/// `noaddr.test` has no address, everything else is the server itself.
fn dns_answer(query: &[u8]) -> Option<Vec<u8>> {
    if query.len() < 17 {
        return None;
    }
    let qname_end = 12 + query[12..].iter().position(|&b| b == 0)? + 1;
    let qname = &query[12..qname_end];
    DNS_NAMES.lock().unwrap().push(dns_name(qname));
    let question = &query[12..qname_end + 4];
    let qtype = u16::from_be_bytes([query[qname_end], query[qname_end + 1]]);
    let has = |label: &[u8]| qname.windows(label.len()).any(|w| w == label);
    let rcode = if has(b"\x08nxdomain") {
        3
    } else if has(b"\x08servfail") {
        2
    } else {
        0
    };
    let answer_a = rcode == 0 && qtype == 1 && !has(b"\x06noaddr");
    let mut r = vec![
        query[0],
        query[1],
        0x81,
        0x80 | rcode,
        0,
        1,
        0,
        answer_a as u8,
        0,
        0,
        0,
        0,
    ];
    r.extend_from_slice(question);
    if answer_a {
        r.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
        r.extend_from_slice(&SERVER_IP.parse::<std::net::Ipv4Addr>().unwrap().octets());
    }
    Some(r)
}

/// A UDP packet from the tunnel to somewhere other than the server itself:
/// its source, destination and payload.
fn outside_udp(packet: &[u8]) -> Option<(SocketAddrV4, SocketAddrV4, &[u8])> {
    let ip = Ipv4Packet::new_checked(packet).ok()?;
    if ip.next_header() != IpProtocol::Udp || ip.dst_addr() == SERVER_IP.parse::<Ipv4Addr>().ok()? {
        return None;
    }
    let header = ip.header_len() as usize;
    let udp = UdpPacket::new_checked(&packet[header..]).ok()?;
    let payload = &packet[header + 8..header + udp.len() as usize];
    Some((
        SocketAddrV4::new(ip.src_addr(), udp.src_port()),
        SocketAddrV4::new(ip.dst_addr(), udp.dst_port()),
        payload,
    ))
}

fn udp_packet(src: SocketAddrV4, dst: SocketAddrV4, payload: &[u8]) -> Vec<u8> {
    let udp = UdpRepr {
        src_port: src.port(),
        dst_port: dst.port(),
    };
    let ip = Ipv4Repr {
        src_addr: *src.ip(),
        dst_addr: *dst.ip(),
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
        &IpAddress::Ipv4(*src.ip()),
        &IpAddress::Ipv4(*dst.ip()),
        payload.len(),
        |b| b.copy_from_slice(payload),
        &caps,
    );
    buf
}
