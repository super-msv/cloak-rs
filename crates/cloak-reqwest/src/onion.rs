//! Tor onion addresses (`.onion`, RFC 7686). They exist only inside Tor:
//! asking DNS for one would tell the resolver (and anyone watching it)
//! which onion service you wanted, and can never answer. So cloak never
//! looks one up: every resolver path (DNS over HTTPS, plain DNS, the
//! system's resolver, the VPN's resolver, the system VPN's DNS) refuses
//! them, and connections to them fail closed unless they go over Tor.
//!
//! # Examples
//!
//! ```
//! use cloak_reqwest::onion;
//!
//! assert!(onion::is_onion("duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion"));
//! assert!(onion::is_onion("www.Example.ONION.")); // any case, a trailing dot
//! assert!(!onion::is_onion("onion.example.com"));
//!
//! let e = onion::refuse("example.onion");
//! assert_eq!(e.kind(), std::io::ErrorKind::PermissionDenied);
//! assert!(e.to_string().contains("--tor"));
//! ```

use std::io;

/// Whether `host` is an onion address: `onion` or a name under it, in any
/// case, with or without a trailing dot (an IPv6 literal's brackets are
/// ignored, though no IP address ever is one).
pub fn is_onion(host: &str) -> bool {
    let bare = host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.');
    let bytes = bare.as_bytes();
    let n = bytes.len();
    n >= 5 && bytes[n - 5..].eq_ignore_ascii_case(b"onion") && (n == 5 || bytes[n - 6] == b'.')
}

/// The error for reaching `host`, an onion address, any way but Tor: it
/// says how to opt in.
pub fn refuse(host: &str) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, message(host))
}

/// The words of [`refuse`]'s error.
pub fn message(host: &str) -> String {
    format!(
        "{host} is a Tor onion address: it can only be reached over Tor, so cloak never \
         looks it up with DNS. Use --tor (or CLOAK_TOR=1)"
    )
}

/// `Err(refuse(host))` for an onion address, else `Ok(())`: for the start
/// of every lookup and every connection that doesn't go over Tor.
pub fn check(host: &str) -> io::Result<()> {
    if is_onion(host) {
        Err(refuse(host))
    } else {
        Ok(())
    }
}

/// The system's resolver (`localhost` as both loopback addresses, without
/// a lookup), except for onion addresses, which it refuses
/// with [`refuse`]'s error: for HTTP clients that connect directly because
/// the user asked them to (`--direct`), so even then an onion address
/// never reaches DNS.
///
/// # Examples
///
/// ```
/// let client = reqwest::Client::builder()
///     .dns_resolver(std::sync::Arc::new(cloak_reqwest::onion::SystemResolver))
///     .build()
///     .unwrap();
/// # drop(client);
/// ```
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemResolver;

impl reqwest::dns::Resolve for SystemResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let host = name.as_str().to_string();
        Box::pin(async move {
            // `localhost` is this machine (RFC 6761): both loopback
            // addresses, never looked up; the connector tries each.
            let addrs: Vec<std::net::SocketAddr> = crate::connect::addrs(&host, 0).await?;
            let addrs: reqwest::dns::Addrs = Box::new(addrs.into_iter());
            Ok(addrs)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recognises_onion_names() {
        for yes in [
            "onion",
            "x.onion",
            "X.OnIoN",
            "a.b.onion.",
            "duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion",
        ] {
            assert!(is_onion(yes), "{yes}");
            assert!(check(yes).is_err(), "{yes}");
        }
        for no in [
            "",
            "nion",
            "xonion",
            "onion.com",
            "example.com",
            "onion.example",
            "1.2.3.4",
            "[::1]",
            "é.onio",
            "éonion",
        ] {
            assert!(!is_onion(no), "{no}");
            assert!(check(no).is_ok(), "{no}");
        }
    }

    #[test]
    fn the_error_says_how() {
        let e = refuse("abc.onion");
        assert_eq!(e.kind(), io::ErrorKind::PermissionDenied);
        let text = e.to_string();
        assert!(
            text.contains("abc.onion") && text.contains("--tor"),
            "{text}"
        );
    }

    #[tokio::test]
    async fn the_direct_resolver_refuses_onion_names() {
        use reqwest::dns::Resolve;
        let name: reqwest::dns::Name = "abc.onion".parse().unwrap();
        let e = SystemResolver.resolve(name).await.err().unwrap();
        assert!(e.to_string().contains("--tor"), "{e}");
        let name: reqwest::dns::Name = "localhost".parse().unwrap();
        assert!(SystemResolver.resolve(name).await.is_ok());
    }
}
