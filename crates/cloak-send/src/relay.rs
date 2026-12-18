//! The relay: pairs the two sides of a transfer and passes their
//! (encrypted) messages between them. It never sees a key.
//!
//! The protocol, shared with the hosted relay (`relay-worker/`):
//!
//! - A WebSocket at `/v1/<channel>/send` opens a channel; `409` if it's
//!   taken, so the sender picks another number.
//! - A WebSocket at `/v1/<channel>/receive` joins it; `404` if nobody is
//!   sending on it, `409` if someone already joined.
//! - Once both are there, the relay sends each a text message `paired`,
//!   then passes binary messages from one to the other, unchanged.
//! - When one side leaves, the relay closes the other. A channel nobody
//!   joins closes after [`WAIT`].

use std::collections::HashMap;
use std::io;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::handshake::server::{ErrorResponse, Request, Response};
use tokio_tungstenite::tungstenite::http::StatusCode;

/// How long a channel waits for the receiver.
pub const WAIT: Duration = Duration::from_secs(10 * 60);

/// The text message both sides get when the other one is there.
pub const PAIRED: &str = "paired";

/// Largest message the relay passes on (a Noise message is at most 64 KiB).
pub const MAX_MESSAGE: usize = 65_535 + 1024;

type Ws = WebSocketStream<TcpStream>;

/// Where a WebSocket request wants to go.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Send,
    Receive,
}

/// `/v1/<channel>/<send|receive>`, after an optional prefix.
pub fn parse_path(path: &str) -> Option<(u32, Role)> {
    let path = path.split('?').next()?;
    let mut parts = path.trim_end_matches('/').rsplit('/');
    let role = match parts.next()? {
        "send" => Role::Send,
        "receive" => Role::Receive,
        _ => return None,
    };
    let channel: u32 = parts.next()?.parse().ok().filter(|&c| c > 0)?;
    (parts.next()? == "v1").then_some((channel, role))
}

struct Waiting {
    id: u64,
    receiver: oneshot::Sender<Ws>,
}

#[derive(Default)]
struct Hub {
    channels: Mutex<HashMap<u32, Waiting>>,
    next_id: AtomicU64,
    tap: Option<Tap>,
}

/// For tests: a copy of every message the relay passes on.
#[doc(hidden)]
pub type Tap = Arc<Mutex<Vec<u8>>>;

/// Runs a relay on `listener` (plain WebSockets: put a TLS proxy in front
/// of it for `wss://`).
pub async fn serve(listener: TcpListener) -> io::Result<()> {
    serve_tapped(listener, None).await
}

#[doc(hidden)]
pub async fn serve_tapped(listener: TcpListener, tap: Option<Tap>) -> io::Result<()> {
    let hub = Arc::new(Hub {
        tap,
        ..Hub::default()
    });
    loop {
        let (stream, peer) = listener.accept().await?;
        let hub = hub.clone();
        tokio::spawn(async move {
            if let Err(e) = connection(hub, stream).await {
                tracing::debug!("{peer}: {e}");
            }
        });
    }
}

fn refuse(status: StatusCode, text: &str) -> ErrorResponse {
    let mut r = ErrorResponse::new(Some(text.to_string()));
    *r.status_mut() = status;
    r
}

async fn connection(hub: Arc<Hub>, stream: TcpStream) -> io::Result<()> {
    let _ = stream.set_nodelay(true);
    // What the handshake decided: a new channel waiting for its receiver,
    // or the sender this receiver joins.
    enum Plan {
        Open(u32, u64, oneshot::Receiver<Ws>),
        Join(oneshot::Sender<Ws>),
    }
    let mut plan = None;
    let callback = |req: &Request, resp: Response| -> Result<Response, ErrorResponse> {
        let (channel, role) = parse_path(req.uri().path()).ok_or_else(|| {
            refuse(
                StatusCode::BAD_REQUEST,
                "use /v1/<channel>/send or /receive",
            )
        })?;
        let mut channels = hub.channels.lock().unwrap();
        match role {
            Role::Send => {
                if channels.contains_key(&channel) {
                    return Err(refuse(StatusCode::CONFLICT, "channel in use"));
                }
                let (tx, rx) = oneshot::channel();
                let id = hub.next_id.fetch_add(1, Ordering::Relaxed);
                channels.insert(channel, Waiting { id, receiver: tx });
                plan = Some(Plan::Open(channel, id, rx));
            }
            Role::Receive => {
                let waiting = channels.remove(&channel).ok_or_else(|| {
                    refuse(StatusCode::NOT_FOUND, "nobody is sending with that code")
                })?;
                plan = Some(Plan::Join(waiting.receiver));
            }
        }
        Ok(resp)
    };
    let config = tokio_tungstenite::tungstenite::protocol::WebSocketConfig::default()
        .max_message_size(Some(MAX_MESSAGE))
        .max_frame_size(Some(MAX_MESSAGE));
    let ws = tokio_tungstenite::accept_hdr_async_with_config(stream, callback, Some(config)).await;
    let plan = plan;
    let mut ws = match ws {
        Ok(ws) => ws,
        Err(e) => {
            // The handshake failed after the channel was opened.
            if let Some(Plan::Open(channel, id, _)) = plan {
                forget(&hub, channel, id);
            }
            return Err(io::Error::other(e));
        }
    };
    match plan {
        Some(Plan::Join(sender)) => {
            if let Err(mut ws) = sender.send(ws) {
                let _ = ws.close(None).await;
            }
            Ok(())
        }
        Some(Plan::Open(channel, id, receiver)) => {
            // Wait for the receiver, while noticing if the sender leaves.
            let joined = tokio::select! {
                r = receiver => r.ok(),
                () = tokio::time::sleep(WAIT) => None,
                () = left(&mut ws) => None,
            };
            forget(&hub, channel, id);
            match joined {
                Some(other) => pair(&hub, ws, other).await,
                None => {
                    let _ = ws.close(None).await;
                    Ok(())
                }
            }
        }
        None => Ok(()),
    }
}

/// Resolves when the peer closes its side (anything it sends before being
/// paired is dropped).
async fn left(ws: &mut Ws) {
    while let Some(Ok(m)) = ws.next().await {
        if m.is_close() {
            break;
        }
    }
}

fn forget(hub: &Hub, channel: u32, id: u64) {
    let mut channels = hub.channels.lock().unwrap();
    if channels.get(&channel).is_some_and(|w| w.id == id) {
        channels.remove(&channel);
    }
}

async fn pair(hub: &Hub, mut a: Ws, mut b: Ws) -> io::Result<()> {
    let paired = || Message::text(PAIRED);
    if a.send(paired()).await.is_err() || b.send(paired()).await.is_err() {
        let _ = a.close(None).await;
        let _ = b.close(None).await;
        return Ok(());
    }
    let (mut a_tx, mut a_rx) = a.split();
    let (mut b_tx, mut b_rx) = b.split();
    loop {
        let (msg, to) = tokio::select! {
            m = a_rx.next() => (m, &mut b_tx),
            m = b_rx.next() => (m, &mut a_tx),
        };
        match msg {
            Some(Ok(Message::Binary(data))) => {
                if let Some(tap) = &hub.tap {
                    tap.lock().unwrap().extend_from_slice(&data);
                }
                if to.send(Message::Binary(data)).await.is_err() {
                    break;
                }
            }
            Some(Ok(Message::Close(_))) | Some(Err(_)) | None => break,
            Some(Ok(_)) => {}
        }
    }
    let _ = a_tx.close().await;
    let _ = b_tx.close().await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths() {
        assert_eq!(parse_path("/v1/7/send"), Some((7, Role::Send)));
        assert_eq!(parse_path("/v1/123/receive/"), Some((123, Role::Receive)));
        assert_eq!(parse_path("/relay/v1/7/send?x=1"), Some((7, Role::Send)));
        assert_eq!(parse_path("/v1/0/send"), None);
        assert_eq!(parse_path("/v1/x/send"), None);
        assert_eq!(parse_path("/v2/7/send"), None);
        assert_eq!(parse_path("/v1/7/other"), None);
    }
}
