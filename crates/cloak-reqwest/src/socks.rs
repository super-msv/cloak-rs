//! A local SOCKS5 server (RFC 1928, with RFC 1929 username/password auth) that
//! reqwest uses as its proxy. Every accepted connection is a new HTTP
//! connection, and is handed to the pool to be tunnelled.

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
    pub username: String,
    pub password: String,
}

impl SocksAuth {
    /// Random credentials.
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
        let listener = TcpListener::bind(addr).await?;
        let addr = listener.local_addr()?;
        let auth = Arc::new(auth);

        let task = tokio::spawn(async move {
            loop {
                let Ok((socket, _)) = listener.accept().await else {
                    continue;
                };
                let connector = connector.clone();
                let auth = auth.clone();
                tokio::spawn(async move {
                    if let Err(e) = serve(socket, &connector, auth.as_ref().as_ref()).await {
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
const REPLY_OK: u8 = 0x00;
const REPLY_FAILURE: u8 = 0x01;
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
    socket.set_nodelay(true)?;

    // Greeting: username/password (method 2) when auth is set, else none (0).
    let mut head = [0u8; 2];
    socket.read_exact(&mut head).await?;
    if head[0] != 5 {
        return Err(protocol_error("not SOCKS5"));
    }
    let mut methods = vec![0u8; head[1] as usize];
    socket.read_exact(&mut methods).await?;
    let method = if auth.is_some() { 2 } else { 0 };
    if !methods.contains(&method) {
        socket.write_all(&[5, 0xff]).await?;
        return Err(protocol_error("client did not offer a usable auth method"));
    }
    socket.write_all(&[5, method]).await?;

    if let Some(auth) = auth {
        // RFC 1929 sub-negotiation.
        let mut version = [0u8; 1];
        socket.read_exact(&mut version).await?;
        let given_user = read_string(&mut socket).await?;
        let given_pass = read_string(&mut socket).await?;
        if given_user != auth.username.as_bytes() || given_pass != auth.password.as_bytes() {
            socket.write_all(&[1, 1]).await?;
            return Err(protocol_error("bad proxy credentials"));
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
            let name = read_string(&mut socket).await?;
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
            reply(&mut socket, REPLY_UNSUPPORTED).await?;
            return Err(protocol_error("bad address type"));
        }
    };
    let port = socket.read_u16().await?;
    if req[1] != 1 {
        reply(&mut socket, REPLY_UNSUPPORTED).await?;
        return Err(protocol_error("only CONNECT is supported"));
    }

    let stream = match connector.connect_host(host, port).await {
        Ok(stream) => stream,
        Err(e) => {
            let code = match e.kind() {
                io::ErrorKind::NotConnected => REPLY_NETWORK_UNREACHABLE,
                io::ErrorKind::NotFound => REPLY_HOST_UNREACHABLE,
                io::ErrorKind::ConnectionRefused => REPLY_REFUSED,
                io::ErrorKind::TimedOut => REPLY_TTL_EXPIRED,
                _ => REPLY_FAILURE,
            };
            reply(&mut socket, code).await?;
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

async fn read_string(socket: &mut TcpStream) -> io::Result<Vec<u8>> {
    let len = socket.read_u8().await?;
    let mut buf = vec![0u8; len as usize];
    socket.read_exact(&mut buf).await?;
    Ok(buf)
}

async fn reply(socket: &mut TcpStream, code: u8) -> io::Result<()> {
    socket.write_all(&[5, code, 0, 1, 0, 0, 0, 0, 0, 0]).await
}
