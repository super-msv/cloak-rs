//! Keeping fetches off this machine and private networks.
//!
//! An agent can be talked into fetching anything a web page tells it to
//! ("now fetch http://169.254.169.254/…"), so every URL, and every redirect
//! on the way, is checked before a connection is made: only http and https,
//! no IP addresses on loopback, private, shared (CGNAT), link-local (cloud
//! metadata), multicast or reserved ranges, nor the fake addresses of
//! cloak's own VPN, and no names that only mean something locally
//! (`localhost`, `*.local`, `*.internal`, names without a dot), and
//! `.onion` addresses only over Tor. The addresses a name resolves to are
//! checked too: connecting directly, here (see [`check_resolved`]);
//! through the VPN, in cloak's tunnel, after the VPN's resolver answers
//! (so a name can't rebind to a private address, nor lead into the VPN
//! provider's own network); over Tor the exit looks names up, and Tor
//! exits refuse private addresses by default.

use std::net::IpAddr;

use url::{Host, Url};

use crate::error::{Error, Result};

/// Name suffixes that only mean something on a local network.
const LOCAL_SUFFIXES: &[&str] = &[
    "localhost",
    "local",
    "internal",
    "intranet",
    "lan",
    "home",
    "corp",
    "private",
    "localdomain",
    "home.arpa",
    "in-addr.arpa",
    "ip6.arpa",
];

/// Whether `ip` must not be fetched: anything that isn't a public unicast
/// address.
///
/// # Examples
///
/// ```
/// use cloak_web::ssrf::is_blocked_ip;
///
/// assert!(is_blocked_ip("169.254.169.254".parse().unwrap())); // cloud metadata
/// assert!(is_blocked_ip("::ffff:127.0.0.1".parse().unwrap()));
/// assert!(!is_blocked_ip("9.9.9.9".parse().unwrap()));
/// ```
pub fn is_blocked_ip(ip: IpAddr) -> bool {
    !cloak_reqwest::address::is_public(ip)
}

/// Whether a host name only means something locally: `localhost`,
/// `*.local`, `*.internal`, `*.lan`, `*.home.arpa`…, or a name without a
/// dot.
pub fn is_local_name(name: &str) -> bool {
    let name = name.trim_end_matches('.').to_ascii_lowercase();
    if !name.contains('.') {
        return true;
    }
    LOCAL_SUFFIXES
        .iter()
        .any(|s| name == *s || name.ends_with(&format!(".{s}")))
}

/// Checks a URL before it is fetched: the scheme, and a host that isn't
/// local. `allow_local` lets everything through but the scheme.
///
/// # Examples
///
/// ```
/// use cloak_web::ssrf::check_url;
///
/// let ok = |u: &str| check_url(&u.parse().unwrap(), false).is_ok();
/// assert!(ok("https://example.com/"));
/// assert!(!ok("http://localhost:8080/"));
/// assert!(!ok("http://[::1]/"));
/// assert!(!ok("http://2130706433/")); // 127.0.0.1, written as a number
/// assert!(!ok("file:///etc/passwd"));
/// ```
pub fn check_url(url: &Url, allow_local: bool) -> Result<()> {
    match url.scheme() {
        "http" | "https" => {}
        other => {
            return Err(Error::InvalidUrl(format!(
                "only http and https URLs can be fetched, not {other}:"
            )));
        }
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(Error::InvalidUrl(
            "URLs with a user name or password aren't fetched".into(),
        ));
    }
    if allow_local {
        return Ok(());
    }
    let local = |what: String| {
        Err(Error::Local(format!(
            "{what} is on this machine or a private network, so it isn't fetched \
             (cloak-web only fetches public addresses; the command line's --allow-local \
             lifts this)"
        )))
    };
    match url.host() {
        None => Err(Error::InvalidUrl(format!("{url} has no host"))),
        Some(Host::Ipv4(ip)) if is_blocked_ip(ip.into()) => local(ip.to_string()),
        Some(Host::Ipv6(ip)) if is_blocked_ip(ip.into()) => local(ip.to_string()),
        Some(Host::Domain(name)) if is_local_name(name) => local(name.to_string()),
        Some(_) => Ok(()),
    }
}

/// Checks the addresses a name resolved to (when connecting directly):
/// all must be public.
pub fn check_resolved(host: &str, addrs: &[IpAddr], allow_local: bool) -> Result<()> {
    if allow_local {
        return Ok(());
    }
    match addrs.iter().find(|ip| is_blocked_ip(**ip)) {
        Some(ip) => Err(Error::Local(format!(
            "{host} resolves to {ip}, which is on this machine or a private network, so it \
             isn't fetched"
        ))),
        None => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn blocked(url: &str) -> bool {
        check_url(&url.parse().unwrap(), false).is_err()
    }

    #[test]
    fn every_local_range() {
        for url in [
            "http://127.0.0.1/",
            "http://127.255.0.9/",
            "http://0.0.0.0/",
            "http://10.1.2.3/",
            "http://172.16.0.1/",
            "http://172.31.255.255/",
            "http://192.168.1.1/",
            "http://100.64.0.1/",
            "http://100.127.255.254/",
            "http://169.254.169.254/latest/meta-data/",
            "http://224.0.0.1/",
            "http://239.255.255.250/",
            "http://255.255.255.255/",
            "http://198.18.0.5/",
            "http://198.19.255.1/",
            "http://[::]/",
            "http://[::1]/",
            "http://[fc00::1]/",
            "http://[fd12:3456::1]/",
            "http://[fe80::1]/",
            "http://[ff02::1]/",
            "http://[::ffff:10.0.0.1]/",
            "http://[::ffff:169.254.169.254]/",
            "http://[64:ff9b::7f00:1]/",
            "http://[2002:c0a8:0101::1]/",
            "http://0x7f.1/",
            "http://0177.0.0.1/",
            "http://2130706433/",
            "http://localhost/",
            "http://LOCALHOST./",
            "http://foo.localhost/",
            "http://printer.local/",
            "http://metadata.google.internal/",
            "http://router.lan/",
            "http://nas.home.arpa/",
            "http://intranet/",
        ] {
            assert!(blocked(url), "{url} should be refused");
        }
    }

    #[test]
    fn public_addresses_pass() {
        for url in [
            "https://example.com/",
            "http://9.9.9.9/",
            "http://100.128.0.1/",
            "http://172.32.0.1/",
            "http://[2606:4700::1111]/",
            "http://[::ffff:8.8.8.8]/",
            "https://en.wikipedia.org/wiki/Rust",
        ] {
            assert!(!blocked(url), "{url} should pass");
        }
    }

    #[test]
    fn schemes_and_logins() {
        for url in [
            "file:///etc/passwd",
            "ftp://example.com/",
            "gopher://example.com/",
            "data:text/plain,hi",
            "javascript:alert(1)",
            "https://user:pw@example.com/",
        ] {
            assert!(blocked(url), "{url} should be refused");
        }
        // --allow-local opens addresses, never other schemes.
        assert!(check_url(&"http://127.0.0.1/".parse().unwrap(), true).is_ok());
        assert!(check_url(&"file:///etc/passwd".parse().unwrap(), true).is_err());
    }

    #[test]
    fn resolved_addresses() {
        let public: IpAddr = "93.184.215.14".parse().unwrap();
        let private: IpAddr = "10.0.0.7".parse().unwrap();
        assert!(check_resolved("a.example", &[public], false).is_ok());
        assert!(check_resolved("a.example", &[public, private], false).is_err());
        assert!(check_resolved("a.example", &[private], true).is_ok());
    }
}
