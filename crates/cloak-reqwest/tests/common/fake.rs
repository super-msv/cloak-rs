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

async fn start(
    name: &'static str,
    psk: Option<[u8; 32]>,
    forwarded: Option<Arc<AtomicUsize>>,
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
    ));
    endpoint
}

async fn serve(
    name: &'static str,
    udp: UdpSocket,
    secret: StaticSecret,
    peer: PublicKey,
    psk: Option<[u8; 32]>,
    forwarded: Option<Arc<AtomicUsize>>,
) {
    // Forwarding: one outside socket, and the tunnel side of the flow that
    // last used it.
    let nat = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut nat_client: Option<SocketAddrV4> = None;
    let mut tunn = Tunn::new(secret, peer, psk, None, 1, None);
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
            if let (TunnResult::WriteToNetwork(d), Some(to)) =
                (tunn.encapsulate(&p, &mut buf), peer_addr)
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
        match tunn.decapsulate(Some(from.ip()), &datagram[..n], &mut buf) {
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
                dev.0.push_back(p.to_vec());
            }
            _ => {}
        }
    }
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

/// The fake resolver: `nxdomain.test` doesn't exist, `servfail.test` fails,
/// `noaddr.test` has no address, everything else is the server itself.
fn dns_answer(query: &[u8]) -> Option<Vec<u8>> {
    if query.len() < 17 {
        return None;
    }
    let qname_end = 12 + query[12..].iter().position(|&b| b == 0)? + 1;
    let qname = &query[12..qname_end];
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
