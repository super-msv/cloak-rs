//! Connecting to a name's addresses the way browsers and curl do: every
//! address in turn, IPv6 and IPv4 interleaved, the next one started when
//! the last fails or takes too long (happy eyeballs, RFC 8305), so a
//! server listening on only one family is still reached.
//!
//! `localhost` (and any name under `.localhost`) is this machine, per
//! RFC 6761: it's never looked up, and means both `127.0.0.1` and `::1`.
//! A server that listens on IPv4 only, reached as `localhost` on a system
//! whose hosts file puts `::1` first, works.
//!
//! # Examples
//!
//! ```
//! use cloak_reqwest::connect::localhost;
//! use std::net::IpAddr;
//!
//! let both = localhost("LocalHost.").unwrap();
//! assert_eq!(both, ["127.0.0.1".parse::<IpAddr>().unwrap(), "::1".parse().unwrap()]);
//! assert!(localhost("api.localhost").is_some());
//! assert!(localhost("localhost.example.com").is_none());
//! ```
//!
//! ```no_run
//! # async fn f() -> std::io::Result<()> {
//! // Whichever of 127.0.0.1 and ::1 the server listens on.
//! let s = cloak_reqwest::connect::tcp("localhost", 8083).await?;
//! # drop(s); Ok(()) }
//! ```

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use tokio::net::TcpStream;

/// How long an attempt runs alone before the next address is tried too
/// (RFC 8305's recommended 250 ms).
pub const ATTEMPT_DELAY: Duration = Duration::from_millis(250);

/// The addresses `localhost` stands for (RFC 6761), IPv4 first, when
/// `host` is `localhost` or a name under `.localhost` (any case, with or
/// without a trailing dot or brackets); `None` for anything else.
pub fn localhost(host: &str) -> Option<Vec<IpAddr>> {
    let h = host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_ascii_lowercase();
    (h == "localhost" || h.ends_with(".localhost")).then(|| {
        vec![
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V6(Ipv6Addr::LOCALHOST),
        ]
    })
}

/// `addrs` in the order they're tried: the families interleaved, starting
/// with the family of the first (RFC 8305, section 4).
pub fn interleave(addrs: &[SocketAddr]) -> Vec<SocketAddr> {
    let Some(first) = addrs.first() else {
        return Vec::new();
    };
    let (mut a, mut b): (Vec<SocketAddr>, Vec<SocketAddr>) =
        addrs.iter().partition(|x| x.is_ipv6() == first.is_ipv6());
    a.reverse();
    b.reverse();
    let mut out = Vec::with_capacity(addrs.len());
    while !(a.is_empty() && b.is_empty()) {
        out.extend(a.pop());
        out.extend(b.pop());
    }
    out
}

/// Connects to the first of `addrs` that answers: each attempt gets
/// [`ATTEMPT_DELAY`] alone, then the next starts alongside (at once, when
/// one fails). The first connection made wins; the others are dropped.
/// With none, the last error.
pub async fn any(addrs: &[SocketAddr]) -> io::Result<TcpStream> {
    any_with(addrs, ATTEMPT_DELAY).await
}

/// [`any`] with another delay between attempts.
pub async fn any_with(addrs: &[SocketAddr], delay: Duration) -> io::Result<TcpStream> {
    let order = interleave(addrs);
    if order.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "no addresses to connect to",
        ));
    }
    let mut next = order.into_iter();
    let mut running = tokio::task::JoinSet::new();
    let mut last: Option<io::Error> = None;
    loop {
        if let Some(a) = next.next() {
            running.spawn(async move { TcpStream::connect(a).await });
        } else if running.is_empty() {
            return Err(last.unwrap_or_else(|| io::Error::other("couldn't connect")));
        }
        // Wait for one attempt to end; with more addresses left, at most
        // `delay` before starting the next.
        let done = if next.len() > 0 {
            match tokio::time::timeout(delay, running.join_next()).await {
                Ok(d) => d,
                Err(_) => continue,
            }
        } else {
            running.join_next().await
        };
        match done {
            Some(Ok(Ok(s))) => return Ok(s),
            Some(Ok(Err(e))) => last = Some(e),
            Some(Err(e)) => last = Some(io::Error::other(e.to_string())),
            None => {}
        }
    }
}

/// The addresses of `host` (with `port`): an address as it is,
/// `localhost` as both loopback addresses without a lookup, anything else
/// as the system's resolver gives them (all of them, in its order).
///
/// This uses the system's resolver: only for names you asked to reach
/// directly or on this machine; onion addresses are refused
/// ([`crate::onion::check`]).
pub async fn addrs(host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = bare.parse::<IpAddr>() {
        return Ok(vec![SocketAddr::new(ip, port)]);
    }
    if let Some(v) = localhost(bare) {
        return Ok(v.into_iter().map(|ip| SocketAddr::new(ip, port)).collect());
    }
    crate::onion::check(bare)?;
    Ok(tokio::net::lookup_host((bare, port)).await?.collect())
}

/// Connects to `host:port` directly, trying every address ([`addrs`],
/// [`any`]).
pub async fn tcp(host: &str, port: u16) -> io::Result<TcpStream> {
    any(&addrs(host, port).await?).await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sa(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    #[test]
    fn localhost_is_both_loopbacks() {
        for yes in [
            "localhost",
            "LOCALHOST",
            "localhost.",
            "a.b.localhost",
            "[localhost]",
        ] {
            assert_eq!(localhost(yes).unwrap().len(), 2, "{yes}");
        }
        for no in ["localhost.com", "mylocalhost", "127.0.0.1", "", "local"] {
            assert!(localhost(no).is_none(), "{no}");
        }
    }

    #[test]
    fn families_interleave() {
        let v = [
            sa("[::1]:1"),
            sa("[::2]:1"),
            sa("[::3]:1"),
            sa("1.1.1.1:1"),
            sa("2.2.2.2:1"),
        ];
        assert_eq!(
            interleave(&v),
            [v[0], v[3], v[1], v[4], v[2]],
            "IPv6 first (it was first), then the families alternate"
        );
        assert!(interleave(&[]).is_empty());
    }

    /// A server on IPv4 only, reached as `localhost`: whatever order the
    /// addresses come in, it's reached (::1 is refused, then 127.0.0.1).
    #[tokio::test]
    async fn ipv4_only_server_as_localhost() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((s, _)) = l.accept().await {
                drop(s);
            }
        });
        let s = tcp("localhost", port).await.unwrap();
        assert!(s.peer_addr().unwrap().ip().is_loopback());
        // ::1 first, as a hosts file may put it.
        let v6_first = [
            SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), port),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port),
        ];
        let s = any(&v6_first).await.unwrap();
        assert_eq!(s.peer_addr().unwrap().ip(), IpAddr::V4(Ipv4Addr::LOCALHOST));
    }

    #[tokio::test]
    async fn nothing_listening_is_an_error() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        drop(l);
        assert!(tcp("localhost", port).await.is_err());
        assert!(any(&[]).await.is_err());
    }
}
