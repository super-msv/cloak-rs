//! Connecting to the relay: through a VPN tunnel when there is one,
//! directly otherwise, with TLS for `wss://`.

use std::io;
use std::pin::Pin;
use std::sync::Arc;

use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite;

use crate::relay::{MAX_MESSAGE, Role};

/// The relay used when none is given.
pub const DEFAULT_RELAY: &str = "wss://relay.cloak-rs.com";

pub trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}

pub type Ws = WebSocketStream<Pin<Box<dyn Io>>>;

/// A relay address: `wss://host[:port][/prefix]` or `ws://…`.
#[derive(Debug, Clone)]
pub struct RelayUrl {
    pub tls: bool,
    pub host: String,
    pub port: u16,
    pub prefix: String,
}

impl RelayUrl {
    pub fn parse(text: &str) -> Result<RelayUrl, String> {
        let bad = || format!("`{text}` isn't a relay address: use wss://host or ws://host:port");
        let (tls, rest) = if let Some(r) = text.strip_prefix("wss://") {
            (true, r)
        } else if let Some(r) = text.strip_prefix("ws://") {
            (false, r)
        } else {
            return Err(bad());
        };
        let (authority, prefix) = match rest.find('/') {
            Some(i) => (&rest[..i], rest[i..].trim_end_matches('/')),
            None => (rest, ""),
        };
        let (host, port) = match authority.rsplit_once(':') {
            Some((h, p)) if !h.ends_with(']') || h.starts_with('[') => {
                (h, p.parse::<u16>().map_err(|_| bad())?)
            }
            _ => (authority, if tls { 443 } else { 80 }),
        };
        let host = host.trim_start_matches('[').trim_end_matches(']');
        if host.is_empty() {
            return Err(bad());
        }
        Ok(RelayUrl {
            tls,
            host: host.to_string(),
            port,
            prefix: prefix.to_string(),
        })
    }

    fn url(&self, channel: u32, role: Role) -> String {
        let role = match role {
            Role::Send => "send",
            Role::Receive => "receive",
        };
        self.url_for(&format!("{channel}/{role}"))
    }

    fn url_for(&self, rest: &str) -> String {
        let scheme = if self.tls { "wss" } else { "ws" };
        let host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        format!("{scheme}://{host}:{}{}/v1/{rest}", self.port, self.prefix)
    }
}

/// Why the relay refused a connection.
#[derive(Debug)]
pub enum ConnectError {
    /// 409: the channel is taken.
    Taken,
    /// 404: nobody is sending on that channel.
    NotFound,
    Other(String),
}

impl std::fmt::Display for ConnectError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ConnectError::Taken => write!(f, "that code is already in use"),
            ConnectError::NotFound => write!(
                f,
                "nobody is waiting with that code: check it, or ask for a new one (codes expire after 10 minutes)"
            ),
            ConnectError::Other(e) => write!(f, "{e}"),
        }
    }
}

/// How to reach the relay.
#[derive(Clone)]
pub enum Route {
    /// Through cloak's VPN tunnels (or over Tor, if the connector does).
    Vpn(Arc<cloak_reqwest::Connector>),
    Direct,
}

async fn tcp(route: &Route, host: &str, port: u16) -> io::Result<Pin<Box<dyn Io>>> {
    match route {
        Route::Direct => {
            let s = tokio::net::TcpStream::connect((host, port)).await?;
            let _ = s.set_nodelay(true);
            Ok(Box::pin(s))
        }
        Route::Vpn(connector) => {
            let stream = connector.connect(host, port).await?;
            Ok(Box::pin(bridge(stream)))
        }
    }
}

/// A tunnel stream as an ordinary byte stream.
fn bridge(stream: cloak_reqwest::Stream) -> tokio::io::DuplexStream {
    let (ours, theirs) = tokio::io::duplex(256 * 1024);
    let (mut read, mut write) = tokio::io::split(theirs);
    let cloak_reqwest::Stream { tx, mut rx } = stream;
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
        // Dropping tx half-closes the tunnel connection.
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

fn tls_config() -> Result<Arc<rustls::ClientConfig>, String> {
    use rustls_platform_verifier::BuilderVerifierExt;
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .and_then(|b| b.with_platform_verifier())
        .map_err(|e| format!("TLS setup: {e}"))?
        .with_no_client_auth();
    Ok(Arc::new(config))
}

/// Opens (`Send`) or joins (`Receive`) a channel on the relay.
pub async fn connect(
    relay: &RelayUrl,
    route: &Route,
    channel: u32,
    role: Role,
) -> Result<Ws, ConnectError> {
    connect_url(relay, route, relay.url(channel, role)).await
}

/// Opens a mailbox on the relay.
pub async fn connect_mailbox(
    relay: &RelayUrl,
    route: &Route,
    id: &str,
) -> Result<Ws, ConnectError> {
    connect_url(relay, route, relay.url_for(&format!("box/{id}"))).await
}

/// Connects to mailbox `id` to be told when items arrive.
pub async fn watch_mailbox(relay: &RelayUrl, route: &Route, id: &str) -> Result<Ws, ConnectError> {
    connect_url(relay, route, relay.url_for(&format!("box/{id}?watch"))).await
}

async fn connect_url(relay: &RelayUrl, route: &Route, url: String) -> Result<Ws, ConnectError> {
    let other = |e: &dyn std::fmt::Display| {
        ConnectError::Other(format!("couldn't reach the relay {}: {e}", relay.host))
    };
    let tcp = tcp(route, &relay.host, relay.port)
        .await
        .map_err(|e| other(&e))?;
    let io: Pin<Box<dyn Io>> = if relay.tls {
        let name =
            rustls::pki_types::ServerName::try_from(relay.host.clone()).map_err(|e| other(&e))?;
        let config = tls_config().map_err(|e| other(&e))?;
        let tls = tokio_rustls::TlsConnector::from(config)
            .connect(name, tcp)
            .await
            .map_err(|e| other(&e))?;
        Box::pin(tls)
    } else {
        tcp
    };
    let config = tungstenite::protocol::WebSocketConfig::default()
        .max_message_size(Some(MAX_MESSAGE))
        .max_frame_size(Some(MAX_MESSAGE));
    match tokio_tungstenite::client_async_with_config(url, io, Some(config)).await {
        Ok((ws, _)) => Ok(ws),
        Err(tungstenite::Error::Http(resp)) => match resp.status().as_u16() {
            409 => Err(ConnectError::Taken),
            404 => Err(ConnectError::NotFound),
            // Cloudflare's answer once a free plan's daily limit is used up.
            429 | 503 => Err(other(
                &"the relay is over its daily limit: try again later, or run your own (`cloak relay`)",
            )),
            s => Err(other(&format!("HTTP {s}"))),
        },
        Err(e) => Err(other(&e)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relay_urls() {
        let r = RelayUrl::parse("wss://relay.cloak-rs.com").unwrap();
        assert_eq!(
            r.url(7, Role::Send),
            "wss://relay.cloak-rs.com:443/v1/7/send"
        );
        let r = RelayUrl::parse("ws://127.0.0.1:4000/x/").unwrap();
        assert_eq!(
            r.url(7, Role::Receive),
            "ws://127.0.0.1:4000/x/v1/7/receive"
        );
        let r = RelayUrl::parse("ws://[::1]:9").unwrap();
        assert_eq!(r.url(1, Role::Send), "ws://[::1]:9/v1/1/send");
        assert!(RelayUrl::parse("http://x").is_err());
        assert!(RelayUrl::parse("ws://:80").is_err());
    }
}
