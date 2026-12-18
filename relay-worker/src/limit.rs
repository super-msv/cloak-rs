//! Per-client limits, so that one client can't use up the relay: how often
//! it may connect, and how much it may put into and fetch from mailboxes a
//! day. A client is known only by a hash of its address (of its /64 for
//! IPv6), never by the address itself. Each client's counts live in its own
//! Durable Object: connections in memory, bytes in storage that is deleted
//! a day after the first one.
//!
//! This is done in a Durable Object rather than with a Workers Rate
//! Limiting binding, which only counts requests (not bytes) over at most a
//! minute.

use std::cell::Cell;
use std::net::IpAddr;

use sha2::{Digest, Sha256};
use worker::*;

/// WebSockets a client may open a minute.
const OPENS_PER_MINUTE: u32 = 60;
/// Bytes a client may put into mailboxes, and fetch from them, a day.
const UP_PER_DAY: i64 = 512 << 20;
const DOWN_PER_DAY: i64 = 2 << 30;
const DAY: i64 = 24 * 3600 * 1000;

/// The header the front Worker passes a client's key on in, in place of
/// its address.
pub const CLIENT_HEADER: &str = "x-cloak-client";

/// Headers that carry the client's address: not passed on to mailboxes.
pub const ADDRESS_HEADERS: [&str; 5] = [
    "cf-connecting-ip",
    "cf-connecting-ipv6",
    "true-client-ip",
    "x-forwarded-for",
    "x-real-ip",
];

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// SHA-256 of `data`, under a fixed `domain` so hashes made for different
/// purposes don't match.
pub fn hash(domain: &str, data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(domain.as_bytes());
    h.update([0]);
    h.update(data);
    hex(&h.finalize())
}

/// The key for a client at address `ip` (from `CF-Connecting-IP`): a hash
/// of the address, or of its /64 for IPv6, which is usually one user's.
/// With the relay's secret `salt`: there are few enough IPv4 addresses to
/// try them all, so an unsalted hash would hide nothing.
pub fn client_key(ip: &str, salt: &str) -> String {
    let ip = ip.trim();
    let addr = match ip.parse::<IpAddr>() {
        Ok(IpAddr::V6(v6)) => match v6.to_ipv4_mapped() {
            Some(v4) => v4.to_string(),
            None => {
                let s = v6.segments();
                format!("{:x}:{:x}:{:x}:{:x}::/64", s[0], s[1], s[2], s[3])
            }
        },
        Ok(IpAddr::V4(v4)) => v4.to_string(),
        Err(_) => ip.to_string(),
    };
    hash(
        "cloak relay client v1",
        format!("{salt}\n{addr}").as_bytes(),
    )
}

fn now() -> i64 {
    Date::now().as_millis() as i64
}

async fn ask(env: &Env, client: &str, url: &str) -> Result<bool> {
    let stub = env.durable_object("LIMITER")?.get_by_name(client)?;
    let res = stub.fetch_with_str(url).await?;
    match res.status_code() {
        200 => Ok(true),
        429 => Ok(false),
        n => Err(Error::RustError(format!("limiter: {n}"))),
    }
}

/// Counts a new connection; whether the client may open it.
pub async fn open(env: &Env, client: &str) -> Result<bool> {
    ask(env, client, "https://limiter/open").await
}

/// Counts `bytes` put into a mailbox (`up`) or fetched from one (`down`);
/// whether that is within the client's budget (when not, nothing is
/// counted).
pub async fn charge(env: &Env, client: &str, up: bool, bytes: i64) -> Result<bool> {
    let kind = if up { "up" } else { "down" };
    ask(
        env,
        client,
        &format!("https://limiter/charge?kind={kind}&bytes={bytes}"),
    )
    .await
}

/// One client's counts (the object's name is its key).
#[durable_object]
pub struct Limiter {
    state: State,
    /// The current minute, and connections opened in it.
    opens: Cell<(i64, u32)>,
}

impl DurableObject for Limiter {
    fn new(state: State, _env: Env) -> Self {
        Self {
            state,
            opens: Cell::new((0, 0)),
        }
    }

    async fn fetch(&self, req: Request) -> Result<Response> {
        let url = req.url()?;
        let limited = || Ok(Response::empty()?.with_status(429));
        match url.path() {
            "/open" => {
                let minute = now() / 60_000;
                let (m, n) = self.opens.get();
                let n = if m == minute { n.saturating_add(1) } else { 1 };
                self.opens.set((minute, n));
                if n > OPENS_PER_MINUTE {
                    return limited();
                }
            }
            "/charge" => {
                let q: std::collections::HashMap<String, String> =
                    url.query_pairs().into_owned().collect();
                let (kind, max) = match q.get("kind").map(String::as_str) {
                    Some("up") => ("up", UP_PER_DAY),
                    Some("down") => ("down", DOWN_PER_DAY),
                    _ => return Response::error("bad kind", 400),
                };
                let bytes: i64 = q
                    .get("bytes")
                    .and_then(|b| b.parse().ok())
                    .filter(|&b| b >= 0)
                    .unwrap_or(0);
                let sql = self.state.storage().sql();
                sql.exec(
                    "CREATE TABLE IF NOT EXISTS used (kind TEXT PRIMARY KEY, bytes INTEGER NOT NULL)",
                    None,
                )?;
                let rows: Vec<Vec<SqlStorageValue>> = sql
                    .exec("SELECT bytes FROM used WHERE kind = ?", vec![kind.into()])?
                    .raw()
                    .collect::<Result<_>>()?;
                let first = rows.is_empty();
                let used = match rows.first().and_then(|r| r.first()) {
                    Some(SqlStorageValue::Integer(i)) => *i,
                    _ => 0,
                };
                if used + bytes > max {
                    return limited();
                }
                // Counted before anything is awaited, so two charges at once
                // can't both slip under the limit.
                sql.exec(
                    "INSERT INTO used (kind, bytes) VALUES (?, ?) \
                     ON CONFLICT (kind) DO UPDATE SET bytes = bytes + excluded.bytes",
                    vec![kind.into(), bytes.into()],
                )?;
                if first && self.state.storage().get_alarm().await?.is_none() {
                    self.state.storage().set_alarm(now() + DAY).await?;
                }
            }
            _ => return Response::error("not found", 404),
        }
        Response::ok("")
    }

    /// A day after the first charge: forget the client.
    async fn alarm(&self) -> Result<Response> {
        self.state.storage().delete_all().await?;
        Response::ok("")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn client_keys() {
        let a = client_key("2001:db8:1:2:3:4:5:6", "s");
        assert_eq!(a, client_key("2001:db8:1:2:ffff::1", "s"));
        assert_ne!(a, client_key("2001:db8:1:3::1", "s"));
        assert_eq!(
            client_key("192.0.2.1", "s"),
            client_key("::ffff:192.0.2.1", "s")
        );
        assert_ne!(client_key("192.0.2.1", "s"), client_key("192.0.2.2", "s"));
        assert_ne!(client_key("192.0.2.1", "s"), client_key("192.0.2.1", "t"));
        assert_eq!(a.len(), 64);
        assert!(!a.contains("2001"));
    }
}
