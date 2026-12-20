//! The local SOCKS5 proxy every request goes through (HTTP clients and
//! browsers alike): it applies the isolation key the client logs in with,
//! checks each destination again (page scripts in a browser make requests
//! of their own), and connects through the VPN or Tor, or directly when
//! asked to, to the very address it checked (so a name can't resolve to a
//! public address for the check and a private one for the connection).
//! It also notes which VPN server each isolation key left from.

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;

use crate::Exit;
use crate::network::Network;
use crate::ssrf;

/// Where a request may go, and how: shared by the proxy and the URL checks.
#[derive(Clone)]
pub(crate) struct Policy {
    pub network: Network,
    pub allow_local: bool,
    /// Hosts let through the address checks (tests: their own server).
    pub exempt: Vec<String>,
}

impl Policy {
    /// Why a destination is refused, if it is.
    pub fn is_exempt(&self, host: &str) -> bool {
        let bare = host.trim_start_matches('[').trim_end_matches(']');
        self.exempt.iter().any(|e| e.eq_ignore_ascii_case(bare))
    }

    pub fn refuse(&self, host: &str) -> Option<String> {
        let bare = host.trim_start_matches('[').trim_end_matches(']');
        let ip = bare.parse::<IpAddr>().ok();
        if matches!(self.network, Network::LocalOnly) {
            let local =
                ip.is_some_and(|ip| ip.is_loopback()) || bare.eq_ignore_ascii_case("localhost");
            return (!local)
                .then(|| format!("{host}: this test network only reaches this machine"));
        }
        if cloak_reqwest::onion::is_onion(bare) {
            return (self.network.name() != "tor").then(|| cloak_reqwest::onion::message(host));
        }
        if self.allow_local || self.is_exempt(host) {
            return None;
        }
        match ip {
            Some(ip) if ssrf::is_blocked_ip(ip) => Some(format!(
                "{ip} is on this machine or a private network, so it isn't fetched"
            )),
            Some(_) => None,
            None if ssrf::is_local_name(bare) => {
                Some(format!("{host} is a local name, so it isn't fetched"))
            }
            None => None,
        }
    }
}

/// What the proxy learned about each isolation key's connections.
#[derive(Default)]
pub(crate) struct Notes {
    exits: Mutex<HashMap<String, Exit>>,
    refusals: Mutex<HashMap<String, String>>,
    /// Keys whose last connection couldn't be made (the way out failed).
    unreached: Mutex<std::collections::HashSet<String>>,
}

impl Notes {
    /// Where `key`'s last connection left from (forgotten once read).
    pub fn take_exit(&self, key: &str) -> Option<Exit> {
        self.exits.lock().unwrap().remove(key)
    }

    /// Why `key`'s last connection was refused (forgotten once read).
    pub fn take_refusal(&self, key: &str) -> Option<String> {
        self.refusals.lock().unwrap().remove(key)
    }

    /// Whether `key`'s last connection couldn't be made (forgotten once
    /// read). Clients don't all say so in their errors: a browser-like
    /// one may only see the proxy's refusal.
    pub fn take_unreached(&self, key: &str) -> bool {
        self.unreached.lock().unwrap().remove(key)
    }
}

/// A running proxy; stops when dropped.
pub(crate) struct Proxy {
    pub addr: SocketAddr,
    /// The user name and password clients log in with (`user+KEY`).
    pub login: Option<(String, String)>,
    pub notes: Arc<Notes>,
    task: JoinHandle<()>,
}

impl Drop for Proxy {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Proxy {
    /// Starts a proxy on 127.0.0.1. With `fixed_key`, no login: every
    /// connection uses that key (browsers can't log in to SOCKS); else
    /// clients must log in with random credentials, the user name followed
    /// by `+` and their isolation key.
    pub async fn start(policy: Policy, fixed_key: Option<String>) -> io::Result<Proxy> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let addr = listener.local_addr()?;
        let login = fixed_key.is_none().then(|| {
            (
                format!("{:032x}", crate::random::<u128>()),
                format!("{:032x}", crate::random::<u128>()),
            )
        });
        let notes = Arc::new(Notes::default());
        let shared = Arc::new((policy, fixed_key, login.clone(), notes.clone()));
        let task = tokio::spawn(async move {
            loop {
                let Ok((socket, _)) = listener.accept().await else {
                    continue;
                };
                let shared = shared.clone();
                tokio::spawn(async move {
                    let (policy, fixed, login, notes) = &*shared;
                    if let Err(e) =
                        serve(socket, policy, fixed.as_deref(), login.as_ref(), notes).await
                    {
                        tracing::debug!(error = %e, "proxied connection ended");
                    }
                });
            }
        });
        Ok(Proxy {
            addr,
            login,
            notes,
            task,
        })
    }

    /// The proxy URL for `key` (`socks5h://`, so names are looked up at
    /// the far end), and the login.
    pub fn url(&self) -> String {
        format!("socks5h://{}", self.addr)
    }

    pub fn login_for(&self, key: &str) -> Option<(String, String)> {
        let key: String = key.chars().filter(|c| !c.is_control()).take(150).collect();
        self.login
            .as_ref()
            .map(|(user, pass)| (format!("{user}+{key}"), pass.clone()))
    }
}

const REPLY_OK: u8 = 0x00;
const REPLY_FAILURE: u8 = 0x01;
const REPLY_NOT_ALLOWED: u8 = 0x02;
const REPLY_NETWORK_UNREACHABLE: u8 = 0x03;
const REPLY_HOST_UNREACHABLE: u8 = 0x04;
const REPLY_REFUSED: u8 = 0x05;
const REPLY_TTL_EXPIRED: u8 = 0x06;
const REPLY_UNSUPPORTED: u8 = 0x07;

fn bad(msg: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.to_string())
}

async fn reply(socket: &mut TcpStream, code: u8) -> io::Result<()> {
    socket.write_all(&[5, code, 0, 1, 0, 0, 0, 0, 0, 0]).await
}

fn reply_code(e: &io::Error) -> u8 {
    match e.kind() {
        io::ErrorKind::NotConnected => REPLY_NETWORK_UNREACHABLE,
        io::ErrorKind::NotFound => REPLY_HOST_UNREACHABLE,
        io::ErrorKind::ConnectionRefused => REPLY_REFUSED,
        io::ErrorKind::TimedOut => REPLY_TTL_EXPIRED,
        io::ErrorKind::PermissionDenied => REPLY_NOT_ALLOWED,
        _ => REPLY_FAILURE,
    }
}

async fn serve(
    mut socket: TcpStream,
    policy: &Policy,
    fixed: Option<&str>,
    login: Option<&(String, String)>,
    notes: &Notes,
) -> io::Result<()> {
    socket.set_nodelay(true)?;
    let mut head = [0u8; 2];
    socket.read_exact(&mut head).await?;
    if head[0] != 5 {
        return Err(bad("not SOCKS5"));
    }
    let mut methods = vec![0u8; head[1] as usize];
    socket.read_exact(&mut methods).await?;
    let key = match login {
        Some((user, pass)) => {
            if !methods.contains(&2) {
                socket.write_all(&[5, 0xff]).await?;
                return Err(bad("the client didn't offer to log in"));
            }
            socket.write_all(&[5, 2]).await?;
            let mut ver = [0u8; 2];
            socket.read_exact(&mut ver).await?;
            let mut name = vec![0u8; ver[1] as usize];
            socket.read_exact(&mut name).await?;
            let mut len = [0u8; 1];
            socket.read_exact(&mut len).await?;
            let mut password = vec![0u8; len[0] as usize];
            socket.read_exact(&mut password).await?;
            let name = String::from_utf8_lossy(&name).into_owned();
            let (given, key) = name.split_once('+').unwrap_or((&name, ""));
            if given != user || password != pass.as_bytes() {
                socket.write_all(&[1, 1]).await?;
                return Err(bad("wrong login"));
            }
            socket.write_all(&[1, 0]).await?;
            key.to_string()
        }
        None => {
            if !methods.contains(&0) {
                socket.write_all(&[5, 0xff]).await?;
                return Err(bad("no usable method"));
            }
            socket.write_all(&[5, 0]).await?;
            fixed.unwrap_or("").to_string()
        }
    };

    let mut req = [0u8; 4];
    socket.read_exact(&mut req).await?;
    if req[0] != 5 {
        return Err(bad("not SOCKS5"));
    }
    let host = match req[3] {
        1 => {
            let mut b = [0u8; 4];
            socket.read_exact(&mut b).await?;
            Ipv4Addr::from(b).to_string()
        }
        3 => {
            let mut len = [0u8; 1];
            socket.read_exact(&mut len).await?;
            let mut name = vec![0u8; len[0] as usize];
            socket.read_exact(&mut name).await?;
            String::from_utf8(name).map_err(|_| bad("bad host name"))?
        }
        4 => {
            let mut b = [0u8; 16];
            socket.read_exact(&mut b).await?;
            Ipv6Addr::from(b).to_string()
        }
        _ => return Err(bad("bad address type")),
    };
    let mut port = [0u8; 2];
    socket.read_exact(&mut port).await?;
    let port = u16::from_be_bytes(port);
    if req[1] != 1 {
        reply(&mut socket, REPLY_UNSUPPORTED).await?;
        return Err(bad("only CONNECT"));
    }
    if let Some(why) = policy.refuse(&host) {
        notes.refusals.lock().unwrap().insert(key.clone(), why);
        reply(&mut socket, REPLY_NOT_ALLOWED).await?;
        return Ok(());
    }

    // Through a tunnel the name is looked up at the far end: only public
    // addresses may come of it (a rebinding name, or one pointing into the
    // VPN's own network, is refused there).
    let public_only = !(policy.allow_local || policy.is_exempt(&host));
    match &policy.network {
        Network::Cloak(connector) => {
            let started = std::time::Instant::now();
            let connecting = unless_gone(&socket, async {
                if public_only {
                    connector.connect_public_via(&host, port, &key).await
                } else {
                    connector.connect_isolated_via(&host, port, &key).await
                }
            })
            .await;
            let Some(connecting) = connecting else {
                tracing::debug!(%host, ms = started.elapsed().as_millis() as u64, "connecting abandoned: the client gave up");
                return Ok(());
            };
            tracing::debug!(
                %host,
                ms = started.elapsed().as_millis() as u64,
                ok = connecting.is_ok(),
                "connected through the exit"
            );
            let stream = match connecting {
                Ok((stream, endpoint)) => {
                    let exit = match endpoint {
                        Some(e) => Exit::Vpn {
                            provider: e.provider.clone(),
                            country: e.country.clone(),
                            city: e.city.clone(),
                        },
                        None => Exit::Tor,
                    };
                    notes.exits.lock().unwrap().insert(key, exit);
                    stream
                }
                Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
                    notes.refusals.lock().unwrap().insert(key, e.to_string());
                    reply(&mut socket, REPLY_NOT_ALLOWED).await?;
                    return Ok(());
                }
                Err(e) => {
                    notes.unreached.lock().unwrap().insert(key);
                    reply(&mut socket, reply_code(&e)).await?;
                    return Err(e);
                }
            };
            reply(&mut socket, REPLY_OK).await?;
            let (mut local_rx, mut local_tx) = socket.into_split();
            let (tunnel_tx, mut tunnel_rx) = (stream.tx, stream.rx);
            let upload = async move {
                let mut buf = vec![0u8; 16 * 1024];
                loop {
                    let n = local_rx.read(&mut buf).await?;
                    if n == 0
                        || tunnel_tx
                            .send(Bytes::copy_from_slice(&buf[..n]))
                            .await
                            .is_err()
                    {
                        return io::Result::Ok(());
                    }
                }
            };
            let download = async move {
                while let Some(data) = tunnel_rx.recv().await {
                    local_tx.write_all(&data).await?;
                }
                local_tx.shutdown().await
            };
            let (up, down) = tokio::join!(upload, download);
            up.and(down)
        }
        #[cfg(feature = "sim")]
        Network::Sim(net) if net.name() != "direct" => {
            let Some(tunnel) =
                unless_gone(&socket, net.tunnel(&host, port, &key, public_only)).await
            else {
                return Ok(());
            };
            let (mut upstream, exit) = match tunnel {
                Ok(s) => s,
                Err(e) => {
                    if e.kind() == io::ErrorKind::PermissionDenied {
                        notes.refusals.lock().unwrap().insert(key, e.to_string());
                        reply(&mut socket, REPLY_NOT_ALLOWED).await?;
                        return Ok(());
                    }
                    notes.unreached.lock().unwrap().insert(key);
                    reply(&mut socket, reply_code(&e)).await?;
                    return Err(e);
                }
            };
            notes.exits.lock().unwrap().insert(key, exit);
            reply(&mut socket, REPLY_OK).await?;
            tokio::io::copy_bidirectional(&mut socket, &mut upstream)
                .await
                .map(|_| ())
        }
        _ => {
            // Look the name up once, check every address, and connect to
            // those addresses only.
            let Some(found) = unless_gone(&socket, lookup(&policy.network, &host, port)).await
            else {
                return Ok(());
            };
            let addrs: Vec<SocketAddr> = match found {
                Ok(a) => a,
                Err(e) => {
                    reply(&mut socket, REPLY_HOST_UNREACHABLE).await?;
                    return Err(e);
                }
            };
            let ips: Vec<IpAddr> = addrs.iter().map(|a| a.ip()).collect();
            let refused = if matches!(policy.network, Network::LocalOnly) {
                ips.iter()
                    .any(|ip| !ip.is_loopback())
                    .then(|| format!("{host}: this test network only reaches this machine"))
            } else {
                ssrf::check_resolved(&host, &ips, policy.allow_local || policy.is_exempt(&host))
                    .err()
                    .map(|e| e.to_string())
            };
            if let Some(why) = refused {
                notes.refusals.lock().unwrap().insert(key, why);
                reply(&mut socket, REPLY_NOT_ALLOWED).await?;
                return Ok(());
            }
            let Some(connected) = unless_gone(&socket, connect(&policy.network, addrs)).await
            else {
                return Ok(());
            };
            let mut upstream = match connected {
                Ok(s) => s,
                Err(e) => {
                    notes.unreached.lock().unwrap().insert(key);
                    reply(&mut socket, reply_code(&e)).await?;
                    return Err(e);
                }
            };
            notes.exits.lock().unwrap().insert(key, Exit::Direct);
            reply(&mut socket, REPLY_OK).await?;
            tokio::io::copy_bidirectional(&mut socket, &mut upstream)
                .await
                .map(|_| ())
        }
    }
}

/// Runs `work` (looking a name up, connecting) unless the client hangs up
/// first: then `None`, and the work is dropped with whatever it held (a
/// connection through a tunnel being set up, say). A client sends nothing
/// until it has the reply, so anything to read means it's gone.
async fn unless_gone<T>(
    socket: &TcpStream,
    work: impl std::future::Future<Output = T>,
) -> Option<T> {
    let gone = async {
        let mut b = [0u8; 1];
        match socket.peek(&mut b).await {
            Ok(0) | Err(_) => {}
            // Sent early: not ours to judge here; keep waiting for the work.
            Ok(_) => std::future::pending::<()>().await,
        }
    };
    tokio::select! {
        biased;
        done = work => Some(done),
        () = gone => None,
    }
}

/// A direct connection's name lookup: the system's (or the simulation's).
async fn lookup(network: &Network, host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
    // Never asked of any resolver, whatever got this far.
    cloak_reqwest::onion::check(host)?;
    #[cfg(feature = "sim")]
    if let Network::Sim(net) = network {
        return net.lookup(host, port).await;
    }
    let _ = network;
    Ok(tokio::net::lookup_host((host, port)).await?.collect())
}

/// A direct connection to the addresses that were checked.
#[cfg(feature = "sim")]
async fn connect(network: &Network, addrs: Vec<SocketAddr>) -> io::Result<Box<dyn crate::sim::Io>> {
    if let Network::Sim(net) = network {
        return net.connect(addrs).await;
    }
    let s = TcpStream::connect(&addrs[..]).await?;
    let _ = s.set_nodelay(true);
    Ok(Box::new(s))
}

#[cfg(not(feature = "sim"))]
async fn connect(_: &Network, addrs: Vec<SocketAddr>) -> io::Result<TcpStream> {
    let s = TcpStream::connect(&addrs[..]).await?;
    let _ = s.set_nodelay(true);
    Ok(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy(network: Network, allow_local: bool) -> Policy {
        Policy {
            network,
            allow_local,
            exempt: Vec::new(),
        }
    }

    #[test]
    fn refusals() {
        let direct = policy(Network::Direct, false);
        assert!(direct.refuse("127.0.0.1").is_some());
        assert!(direct.refuse("[::ffff:127.0.0.1]").is_some());
        assert!(direct.refuse("169.254.169.254").is_some());
        assert!(direct.refuse("printer.local").is_some());
        assert!(direct.refuse("example.com").is_none());
        assert!(direct.refuse("abcdef.onion").unwrap().contains("Tor"));
        let open = policy(Network::Direct, true);
        assert!(open.refuse("127.0.0.1").is_none());
        assert!(open.refuse("abcdef.onion").is_some());
        let local = policy(Network::LocalOnly, true);
        assert!(local.refuse("127.0.0.1").is_none());
        assert!(local.refuse("example.com").is_some());
    }

    /// A SOCKS client's view: logs in, asks for a refused address, gets
    /// "not allowed" and the reason is noted under its key.
    #[tokio::test]
    async fn refuses_and_notes_why() {
        let proxy = Proxy::start(policy(Network::Direct, false), None)
            .await
            .unwrap();
        let (user, pass) = proxy.login_for("k1").unwrap();
        let mut s = TcpStream::connect(proxy.addr).await.unwrap();
        s.write_all(&[5, 1, 2]).await.unwrap();
        let mut b = [0u8; 2];
        s.read_exact(&mut b).await.unwrap();
        assert_eq!(b, [5, 2]);
        let mut auth = vec![1, user.len() as u8];
        auth.extend_from_slice(user.as_bytes());
        auth.push(pass.len() as u8);
        auth.extend_from_slice(pass.as_bytes());
        s.write_all(&auth).await.unwrap();
        s.read_exact(&mut b).await.unwrap();
        assert_eq!(b, [1, 0]);
        s.write_all(&[5, 1, 0, 1, 10, 0, 0, 1, 0, 80])
            .await
            .unwrap();
        let mut r = [0u8; 10];
        s.read_exact(&mut r).await.unwrap();
        assert_eq!(r[1], REPLY_NOT_ALLOWED);
        assert!(proxy.notes.take_refusal("k1").unwrap().contains("10.0.0.1"));
    }

    /// A connection being made for a client that hangs up is dropped then
    /// (a search that stopped waiting for an engine, say), not finished
    /// for no one; while the client waits, the work goes on.
    #[tokio::test]
    async fn work_stops_when_the_client_goes() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (ours, _) = listener.accept().await.unwrap();
        let dropped = Arc::new(std::sync::atomic::AtomicBool::new(false));
        struct Flag(Arc<std::sync::atomic::AtomicBool>);
        impl Drop for Flag {
            fn drop(&mut self) {
                self.0.store(true, std::sync::atomic::Ordering::SeqCst);
            }
        }
        let flag = Flag(dropped.clone());
        let quick = unless_gone(&ours, async { 7 }).await;
        assert_eq!(quick, Some(7));
        let hang = async move {
            let _flag = flag;
            std::future::pending::<()>().await
        };
        let closing = async {
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            drop(client);
        };
        let (gone, ()) = tokio::join!(unless_gone(&ours, hang), closing);
        assert!(gone.is_none());
        assert!(dropped.load(std::sync::atomic::Ordering::SeqCst));
    }

    /// Without the password, no way in.
    #[tokio::test]
    async fn wrong_login() {
        let proxy = Proxy::start(policy(Network::LocalOnly, true), None)
            .await
            .unwrap();
        let mut s = TcpStream::connect(proxy.addr).await.unwrap();
        s.write_all(&[5, 1, 0]).await.unwrap();
        let mut b = [0u8; 2];
        s.read_exact(&mut b).await.unwrap();
        assert_eq!(b, [5, 0xff]);
    }
}
