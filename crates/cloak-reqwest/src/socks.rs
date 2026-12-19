//! A local SOCKS5 server (RFC 1928, with RFC 1929 username/password auth) that
//! reqwest uses as its proxy. Every accepted connection is a new HTTP
//! connection, and is handed to the pool to be tunnelled.
//!
//! Like Tor's `IsolateSOCKSAuth`, the login a client gives is an isolation
//! key (see [`Connector::connect_isolated`]): connections under different
//! logins never share an endpoint or Tor circuits for a site. A browser
//! that logs in with, say, the first-party site of each tab then gets
//! separate exits for the same third-party host under different sites.
//! Without required credentials any login is accepted (or none); with
//! them, the password must match and the username is the required one,
//! optionally followed by `+` and the isolation key (`user+example.com`).

use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;

use bytes::Bytes;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;

use crate::Connector;
use crate::tunnel::Host;

/// A local SOCKS5 proxy whose connections go out through VPN tunnels; see
/// [`Connector::serve_socks`](crate::Connector::serve_socks). Stops when
/// dropped.
pub struct SocksServer {
    addr: SocketAddr,
    task: JoinHandle<()>,
}

/// Username and password a SOCKS client must present (RFC 1929).
#[derive(Clone, Debug)]
pub struct SocksAuth {
    /// User name.
    pub username: String,
    /// Password.
    pub password: String,
}

impl SocksAuth {
    /// Random credentials.
    ///
    /// # Examples
    ///
    /// ```
    /// use cloak_reqwest::SocksAuth;
    ///
    /// let auth = SocksAuth::random();
    /// assert_ne!(auth.username, SocksAuth::random().username);
    /// ```
    pub fn random() -> Self {
        SocksAuth {
            username: format!("{:032x}", rand::random::<u128>()),
            password: format!("{:032x}", rand::random::<u128>()),
        }
    }
}

impl Drop for SocksServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl SocksServer {
    /// The address the server listens on.
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    pub(crate) async fn start(
        connector: Connector,
        addr: SocketAddr,
        auth: Option<SocksAuth>,
    ) -> io::Result<SocksServer> {
        let auth = Arc::new(auth);
        SocksServer::spawn(addr, move |socket| {
            let connector = connector.clone();
            let auth = auth.clone();
            async move { serve(socket, &connector, auth.as_ref().as_ref()).await }
        })
        .await
    }

    /// Listens on `addr` and hands each accepted connection to `handle`.
    pub(crate) async fn spawn<F, Fut>(addr: SocketAddr, handle: F) -> io::Result<SocksServer>
    where
        F: Fn(TcpStream) -> Fut + Send + Sync + 'static,
        Fut: std::future::Future<Output = io::Result<()>> + Send + 'static,
    {
        let listener = TcpListener::bind(addr).await?;
        let addr = listener.local_addr()?;
        let task = tokio::spawn(async move {
            loop {
                let Ok((socket, _)) = listener.accept().await else {
                    continue;
                };
                let served = handle(socket);
                tokio::spawn(async move {
                    if let Err(e) = served.await {
                        tracing::debug!(error = %e, "proxied connection ended");
                    }
                });
            }
        });
        Ok(SocksServer { addr, task })
    }
}

// Reply codes (RFC 1928 §6). Clients see which side failed:
// "network unreachable" = no working VPN tunnel; "host unreachable" = the
// name doesn't exist; "connection refused" / "TTL expired" = the destination
// refused / didn't answer while the VPN was fine.
pub(crate) const REPLY_OK: u8 = 0x00;
const REPLY_FAILURE: u8 = 0x01;
/// "Not allowed by ruleset": e.g. an onion address off Tor.
const REPLY_NOT_ALLOWED: u8 = 0x02;
const REPLY_NETWORK_UNREACHABLE: u8 = 0x03;
const REPLY_HOST_UNREACHABLE: u8 = 0x04;
const REPLY_REFUSED: u8 = 0x05;
const REPLY_TTL_EXPIRED: u8 = 0x06;
const REPLY_UNSUPPORTED: u8 = 0x07;

fn protocol_error(msg: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.to_string())
}

async fn serve(
    mut socket: TcpStream,
    connector: &Connector,
    auth: Option<&SocksAuth>,
) -> io::Result<()> {
    let (host, port, isolation) = handshake(&mut socket, auth).await?;
    let stream = match connector.connect_host(host, port, &isolation).await {
        Ok(stream) => stream,
        Err(e) => {
            reply(&mut socket, reply_code(&e)).await?;
            return Err(e);
        }
    };
    reply(&mut socket, REPLY_OK).await?;

    // Shuttle bytes both ways until either side is done.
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
                // Dropping `tunnel_tx` half-closes the tunnelled connection.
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
    // The connection lives until the download side finishes: a client that
    // half-closes its write side may still be reading the response.
    let (up, down) = tokio::join!(upload, download);
    up.and(down)
}

/// The reply for a connection that failed with `e`.
pub(crate) fn reply_code(e: &io::Error) -> u8 {
    match e.kind() {
        io::ErrorKind::NotConnected => REPLY_NETWORK_UNREACHABLE,
        io::ErrorKind::NotFound => REPLY_HOST_UNREACHABLE,
        io::ErrorKind::ConnectionRefused => REPLY_REFUSED,
        io::ErrorKind::TimedOut => REPLY_TTL_EXPIRED,
        io::ErrorKind::PermissionDenied => REPLY_NOT_ALLOWED,
        _ => REPLY_FAILURE,
    }
}

/// Greeting, login and request: where the client wants to go, and the
/// isolation key its login stands for. Only CONNECT is supported.
pub(crate) async fn handshake(
    socket: &mut TcpStream,
    auth: Option<&SocksAuth>,
) -> io::Result<(Host, u16, String)> {
    socket.set_nodelay(true)?;

    // Greeting: username/password (method 2) when auth is set, else none (0).
    let mut head = [0u8; 2];
    socket.read_exact(&mut head).await?;
    if head[0] != 5 {
        return Err(protocol_error("not SOCKS5"));
    }
    let mut methods = vec![0u8; head[1] as usize];
    socket.read_exact(&mut methods).await?;
    // Username/password whenever the client offers it: without required
    // credentials, the login is only an isolation key.
    let method = if auth.is_some() || methods.contains(&2) {
        2
    } else {
        0
    };
    if !methods.contains(&method) {
        socket.write_all(&[5, 0xff]).await?;
        return Err(protocol_error("client did not offer a usable auth method"));
    }
    socket.write_all(&[5, method]).await?;

    let mut isolation = String::new();
    if method == 2 {
        // RFC 1929 sub-negotiation.
        let mut version = [0u8; 1];
        socket.read_exact(&mut version).await?;
        let given_user = read_string(socket).await?;
        let given_pass = read_string(socket).await?;
        match isolation_key(auth, &given_user, &given_pass) {
            Some(key) => isolation = key,
            None => {
                socket.write_all(&[1, 1]).await?;
                return Err(protocol_error("bad proxy credentials"));
            }
        }
        socket.write_all(&[1, 0]).await?;
    }

    // Request.
    let mut req = [0u8; 4];
    socket.read_exact(&mut req).await?;
    let host = match req[3] {
        1 => {
            let mut b = [0u8; 4];
            socket.read_exact(&mut b).await?;
            Host::Ip(Ipv4Addr::from(b).into())
        }
        3 => {
            let name = read_string(socket).await?;
            let name = String::from_utf8(name).map_err(|_| protocol_error("bad host name"))?;
            // reqwest passes IP literals as names too.
            Host::parse(&name)
        }
        4 => {
            let mut b = [0u8; 16];
            socket.read_exact(&mut b).await?;
            Host::Ip(Ipv6Addr::from(b).into())
        }
        _ => {
            reply(socket, REPLY_UNSUPPORTED).await?;
            return Err(protocol_error("bad address type"));
        }
    };
    let port = socket.read_u16().await?;
    if req[1] != 1 {
        reply(socket, REPLY_UNSUPPORTED).await?;
        return Err(protocol_error("only CONNECT is supported"));
    }
    Ok((host, port, isolation))
}

/// The isolation key a SOCKS login stands for, or None if it's refused.
/// Without required credentials, the whole login is the key; with them,
/// the password must match and the username is the required one, alone
/// or followed by `+KEY`.
fn isolation_key(auth: Option<&SocksAuth>, user: &[u8], pass: &[u8]) -> Option<String> {
    let user = String::from_utf8_lossy(user);
    let Some(auth) = auth else {
        if user.is_empty() && pass.is_empty() {
            return Some(String::new());
        }
        return Some(format!(
            "socks:{}:{user}\0{}",
            user.len(),
            String::from_utf8_lossy(pass)
        ));
    };
    if pass != auth.password.as_bytes() {
        return None;
    }
    if *user == auth.username {
        return Some(String::new());
    }
    let key = user
        .strip_prefix(auth.username.as_str())?
        .strip_prefix('+')?;
    Some(format!("socks:{key}"))
}

async fn read_string(socket: &mut TcpStream) -> io::Result<Vec<u8>> {
    let len = socket.read_u8().await?;
    let mut buf = vec![0u8; len as usize];
    socket.read_exact(&mut buf).await?;
    Ok(buf)
}

pub(crate) async fn reply(socket: &mut TcpStream, code: u8) -> io::Result<()> {
    socket.write_all(&[5, code, 0, 1, 0, 0, 0, 0, 0, 0]).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn logins_are_isolation_keys() {
        // Open proxy: any login, each its own key; none is no key.
        assert_eq!(isolation_key(None, b"", b""), Some(String::new()));
        let a = isolation_key(None, b"a.com", b"x").unwrap();
        let b = isolation_key(None, b"b.com", b"x").unwrap();
        assert_ne!(a, b);
        assert_ne!(a, isolation_key(None, b"a.com", b"y").unwrap());
        assert_eq!(a, isolation_key(None, b"a.com", b"x").unwrap());
        // Required credentials: the password must match, the username may
        // carry a key after `+`.
        let auth = SocksAuth {
            username: "me".into(),
            password: "pw".into(),
        };
        assert_eq!(
            isolation_key(Some(&auth), b"me", b"pw"),
            Some(String::new())
        );
        assert_eq!(isolation_key(Some(&auth), b"me", b"no"), None);
        assert_eq!(isolation_key(Some(&auth), b"you", b"pw"), None);
        assert_eq!(isolation_key(Some(&auth), b"meh", b"pw"), None);
        let a = isolation_key(Some(&auth), b"me+a.com", b"pw").unwrap();
        let b = isolation_key(Some(&auth), b"me+b.com", b"pw").unwrap();
        assert!(!a.is_empty() && a != b);
        assert_eq!(isolation_key(Some(&auth), b"me+a.com", b"no"), None);
    }

    /// Through a real proxy: the strategy is asked with each login's own
    /// isolation key (here every tunnel fails, to localhost, so no network
    /// is touched).
    #[tokio::test]
    async fn socks_logins_reach_the_strategy() {
        use std::sync::Mutex;
        let seen: Arc<Mutex<Vec<String>>> = Arc::default();
        let record = seen.clone();
        let endpoint = crate::Endpoint {
            provider: "test".into(),
            name: "local".into(),
            country: None,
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
        };
        let connector = crate::Client::builder()
            .provider(vec![endpoint])
            .strategy(move |s: &crate::strategy::Selection<'_>| {
                record.lock().unwrap().push(s.isolation.to_string());
                0
            })
            .handshake_timeout(std::time::Duration::from_millis(50))
            .max_attempts(1)
            .build_connector()
            .await
            .unwrap();
        let server = connector
            .serve_socks((Ipv4Addr::LOCALHOST, 0).into(), None)
            .await
            .unwrap();
        for login in [Some(("a.com", "x")), Some(("b.com", "x")), None] {
            let mut s = TcpStream::connect(server.addr()).await.unwrap();
            let mut r = [0u8; 2];
            match login {
                Some((user, pass)) => {
                    s.write_all(&[5, 2, 0, 2]).await.unwrap();
                    s.read_exact(&mut r).await.unwrap();
                    assert_eq!(r, [5, 2]);
                    let mut m = vec![1, user.len() as u8];
                    m.extend_from_slice(user.as_bytes());
                    m.push(pass.len() as u8);
                    m.extend_from_slice(pass.as_bytes());
                    s.write_all(&m).await.unwrap();
                    s.read_exact(&mut r).await.unwrap();
                    assert_eq!(r, [1, 0]);
                }
                None => {
                    s.write_all(&[5, 1, 0]).await.unwrap();
                    s.read_exact(&mut r).await.unwrap();
                    assert_eq!(r, [5, 0]);
                }
            }
            let host = b"tracker.example";
            let mut req = vec![5, 1, 0, 3, host.len() as u8];
            req.extend_from_slice(host);
            req.extend_from_slice(&443u16.to_be_bytes());
            s.write_all(&req).await.unwrap();
            let mut reply = [0u8; 10];
            s.read_exact(&mut reply).await.unwrap();
            assert_eq!(reply[1], REPLY_NETWORK_UNREACHABLE);
        }
        // The pool asks again while an endpoint cools down after failing.
        let mut seen = seen.lock().unwrap().clone();
        seen.dedup();
        assert_eq!(seen.len(), 3, "{seen:?}");
        assert!(!seen[0].is_empty() && !seen[1].is_empty());
        assert_ne!(seen[0], seen[1]);
        assert_eq!(seen[2], "");
    }
}
