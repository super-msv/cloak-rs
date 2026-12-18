//! The hosted cloak relay on Cloudflare Workers, speaking the protocol in
//! `crates/cloak-send/src/relay.rs`: each channel is a Durable Object that
//! pairs a sender and a receiver and passes their (end-to-end encrypted)
//! messages between them. It stores nothing, and hibernates while idle.
//! Each mailbox (offline delivery) is a Durable Object too, keeping
//! encrypted items in its own SQLite database for at most 7 days.
//! Each client (by a hash of its address) has limits on how often it
//! connects and how much it puts into and fetches from mailboxes.

use std::time::Duration;

use worker::*;

mod limit;
mod mailbox;
pub use limit::Limiter;
pub use mailbox::{Mailbox, Quota};

const PAIRED: &str = "paired";
/// How long a channel waits for the receiver.
const WAIT: Duration = Duration::from_secs(10 * 60);
const SEND: &str = "send";
const RECEIVE: &str = "receive";

/// `/v1/<channel>/<send|receive>`: the channel and the role's tag.
fn parse_path(path: &str) -> Option<(u32, &'static str)> {
    let path = path.split('?').next()?;
    let mut parts = path.trim_end_matches('/').rsplit('/');
    let role = match parts.next()? {
        "send" => SEND,
        "receive" => RECEIVE,
        _ => return None,
    };
    let channel: u32 = parts.next()?.parse().ok().filter(|&c| c > 0)?;
    (parts.next()? == "v1").then_some((channel, role))
}

#[event(fetch)]
async fn fetch(req: Request, env: Env, _ctx: Context) -> Result<Response> {
    let path = req.path();
    if path == "/" {
        return Response::ok("cloak relay: https://cloak-rs.com\n");
    }
    let mailbox = mailbox::parse_path(&path);
    let channel = parse_path(&path);
    if mailbox.is_none() && channel.is_none() {
        return Response::error(
            "use /v1/<channel>/send, /v1/<channel>/receive or /v1/box/<id>",
            400,
        );
    }
    let upgrade = req.headers().get("Upgrade")?.unwrap_or_default();
    if !upgrade.eq_ignore_ascii_case("websocket") {
        return Response::error("this is a WebSocket endpoint", 426);
    }
    let ip = req.headers().get("CF-Connecting-IP")?.unwrap_or_default();
    // Set at deploy (`CLIENT_SALT`, see relay.yml); empty without it.
    let salt = env
        .secret("CLIENT_SALT")
        .map(|s| s.to_string())
        .unwrap_or_default();
    let client = limit::client_key(&ip, &salt);
    if !limit::open(&env, &client).await? {
        return Response::error(
            "too many connections from your address; try again in a minute",
            429,
        );
    }
    if let Some(id) = mailbox {
        return env
            .durable_object("MAILBOXES")?
            .get_by_name(&mailbox::box_name(&id))?
            .fetch_with_request(without_address(&req, &client)?)
            .await;
    }
    let (channel, _) = channel.expect("checked above");
    env.durable_object("CHANNELS")?
        .get_by_name(&channel.to_string())?
        .fetch_with_request(req)
        .await
}

/// `req` as passed on to a mailbox: the client's key in place of its
/// address, which mailboxes never see.
fn without_address(req: &Request, client: &str) -> Result<Request> {
    let headers = Headers::new();
    for (name, value) in req.headers().entries() {
        let name = name.to_ascii_lowercase();
        if !limit::ADDRESS_HEADERS.contains(&name.as_str()) && name != limit::CLIENT_HEADER {
            headers.set(&name, &value)?;
        }
    }
    headers.set(limit::CLIENT_HEADER, client)?;
    let mut init = RequestInit::new();
    init.with_headers(headers);
    Request::new_with_init(req.url()?.as_str(), &init)
}

/// One channel.
#[durable_object]
pub struct Channel {
    state: State,
}

impl Channel {
    fn sockets(&self, tag: &str) -> Vec<WebSocket> {
        self.state.get_websockets_with_tag(tag)
    }

    fn close_all(&self, reason: &str) {
        for ws in self.state.get_websockets() {
            let _ = ws.close(Some(1000), Some(reason));
        }
    }
}

impl DurableObject for Channel {
    fn new(state: State, _env: Env) -> Self {
        Self { state }
    }

    async fn fetch(&self, req: Request) -> Result<Response> {
        let Some((_, role)) = parse_path(&req.path()) else {
            return Response::error("bad path", 400);
        };
        let senders = self.sockets(SEND);
        let receivers = self.sockets(RECEIVE);
        if role == SEND && !(senders.is_empty() && receivers.is_empty()) {
            return Response::error("channel in use", 409);
        }
        if role == RECEIVE {
            if senders.is_empty() {
                return Response::error("nobody is sending with that code", 404);
            }
            if !receivers.is_empty() {
                return Response::error("channel in use", 409);
            }
        }
        let pair = WebSocketPair::new()?;
        self.state.accept_websocket_with_tags(&pair.server, &[role]);
        pair.server.serialize_attachment(role)?;
        if role == SEND {
            self.state.storage().set_alarm(WAIT).await?;
        } else {
            self.state.storage().delete_alarm().await?;
            for ws in &senders {
                ws.send_with_str(PAIRED)?;
            }
            pair.server.send_with_str(PAIRED)?;
        }
        Response::from_websocket(pair.client)
    }

    async fn websocket_message(
        &self,
        ws: WebSocket,
        message: WebSocketIncomingMessage,
    ) -> Result<()> {
        let WebSocketIncomingMessage::Binary(data) = message else {
            return Ok(());
        };
        let role: Option<String> = ws.deserialize_attachment()?;
        let other = if role.as_deref() == Some(SEND) {
            RECEIVE
        } else {
            SEND
        };
        // Before the receiver joins there's nobody to pass it to: dropped,
        // as by the Rust relay.
        for peer in self.sockets(other) {
            peer.send_with_bytes(&data)?;
        }
        Ok(())
    }

    async fn websocket_close(
        &self,
        _ws: WebSocket,
        _code: usize,
        _reason: String,
        _clean: bool,
    ) -> Result<()> {
        self.close_all("the other side left");
        Ok(())
    }

    async fn websocket_error(&self, _ws: WebSocket, _error: Error) -> Result<()> {
        self.close_all("the other side left");
        Ok(())
    }

    async fn alarm(&self) -> Result<Response> {
        if self.sockets(RECEIVE).is_empty() {
            self.close_all("nobody joined in time");
        }
        Response::ok("")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths() {
        assert_eq!(parse_path("/v1/7/send"), Some((7, SEND)));
        assert_eq!(parse_path("/v1/123/receive/"), Some((123, RECEIVE)));
        assert_eq!(parse_path("/v1/0/send"), None);
        assert_eq!(parse_path("/v2/7/send"), None);
    }
}
