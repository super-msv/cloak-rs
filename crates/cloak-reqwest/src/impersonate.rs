//! Browser impersonation. The TLS handshake rustls sends (and so reqwest)
//! is one no browser sends: its JA3/JA4 fingerprint tells a site that the
//! request comes from a Rust program, which narrows down who sent it. With
//! the `impersonate` feature, [`BrowserClient`] uses BoringSSL (Chrome's TLS
//! library, through wreq) set up like a browser: the same cipher suites,
//! extensions, GREASE, key shares and HTTP/2 settings, and the browser's
//! request headers.

use std::fmt;
use std::str::FromStr;

/// Which browser's TLS handshake, HTTP/2 settings and headers an HTTP client
/// copies.
///
/// - `Chrome` is Chrome 149 on Windows (the newest profile wreq-util has):
///   JA4 `t13d1516h2_8daaf6152771_d8a2da3f94cd`, which every Chrome from 133
///   to 149 sends. Chrome 158 adds ML-DSA and GREASE signature algorithms and
///   the trust_anchors extension, which this BoringSSL can't send yet.
/// - `Firefox` is Firefox 161 on Windows: its handshake byte for byte (bar
///   random values), JA4 `t13d1517h2_8daaf6152771_3cbfd9057e0d`, and its
///   User-Agent. wreq-util's newest profile, "Firefox 151", sends Firefox
///   135's handshake (the cipher suites and groups are corrected here), so
///   its 151 User-Agent would be the one that doesn't match.
/// - `None` is reqwest with rustls.
///
/// Each claims Windows, the most common desktop, whatever the system:
/// cloak's users look alike, and don't give their system away. What goes
/// into the tunnel has Windows' IP TTL to match (see `tunnel.rs`).
///
/// # Examples
///
/// ```
/// use cloak_reqwest::Impersonate;
///
/// // What a command line option or setting says. "chrome" and "firefox"
/// // are errors in builds without the `impersonate` feature.
/// let browser: Impersonate = "none".parse().unwrap();
/// assert_eq!(browser, Impersonate::None);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Impersonate {
    /// Chrome 149 on Windows.
    Chrome,
    /// Firefox 161 on Windows.
    Firefox,
    /// No impersonation: reqwest with rustls.
    None,
}

impl Impersonate {
    /// Whether this build can impersonate browsers (the `impersonate`
    /// feature).
    pub const AVAILABLE: bool = cfg!(feature = "impersonate");

    /// What the cloak tools use unless told otherwise: Chrome, the most
    /// common browser, if this build can impersonate; otherwise none.
    pub fn build_default() -> Self {
        if Self::AVAILABLE {
            Impersonate::Chrome
        } else {
            Impersonate::None
        }
    }

    /// The browser's TLS, HTTP/2 and header settings, for a `wreq` client
    /// built by hand (with its own proxy, say); `None` for
    /// [`Impersonate::None`]. [`Connector::browser_client`](crate::Connector::browser_client)
    /// is the simple way.
    #[cfg(feature = "impersonate")]
    #[cfg_attr(docsrs, doc(cfg(feature = "impersonate")))]
    pub fn emulation(self) -> Option<wreq::Emulation> {
        browser::emulation(self)
    }

    /// `CLOAK_IMPERSONATE` if it is set, otherwise
    /// [`build_default`](Self::build_default).
    pub fn from_env() -> Result<Self, String> {
        match std::env::var("CLOAK_IMPERSONATE") {
            Ok(v) if !v.trim().is_empty() => {
                v.parse().map_err(|e| format!("CLOAK_IMPERSONATE: {e}"))
            }
            _ => Ok(Self::build_default()),
        }
    }
}

impl FromStr for Impersonate {
    type Err = String;

    /// `chrome`, `firefox` or `none`. A browser is an error in a build
    /// without the `impersonate` feature.
    fn from_str(s: &str) -> Result<Self, String> {
        let browser = match s.trim().to_ascii_lowercase().as_str() {
            "chrome" => Impersonate::Chrome,
            "firefox" => Impersonate::Firefox,
            "none" => return Ok(Impersonate::None),
            other => {
                return Err(format!(
                    "unknown browser `{other}`: use chrome, firefox or none"
                ));
            }
        };
        if !Self::AVAILABLE {
            return Err(format!(
                "this build can't impersonate {browser} (it was built without the \
                 `impersonate` feature); use none"
            ));
        }
        Ok(browser)
    }
}

impl fmt::Display for Impersonate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Impersonate::Chrome => "chrome",
            Impersonate::Firefox => "firefox",
            Impersonate::None => "none",
        })
    }
}

#[cfg(feature = "impersonate")]
pub use browser::BrowserClient;
#[cfg(feature = "impersonate")]
pub(crate) use browser::emulation;

#[cfg(feature = "impersonate")]
mod browser {
    use std::ops::Deref;
    use std::sync::Arc;

    use wreq::IntoEmulation;
    use wreq::header::{HeaderValue, USER_AGENT};
    use wreq::http2::{StreamDependency, StreamId};
    use wreq_util::{Emulation, Platform, Profile};

    use super::Impersonate;
    use crate::{Connector, Endpoint, SocksServer};

    /// Firefox 161's cipher suites, in its order. wreq-util's Firefox 151
    /// profile also offers two ECDSA CBC suites.
    const FIREFOX_CIPHERS: &str = "TLS_AES_128_GCM_SHA256:TLS_CHACHA20_POLY1305_SHA256:\
        TLS_AES_256_GCM_SHA384:TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256:\
        TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256:TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256:\
        TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256:TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384:\
        TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384:TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA:\
        TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA:TLS_RSA_WITH_AES_128_GCM_SHA256:\
        TLS_RSA_WITH_AES_256_GCM_SHA384:TLS_RSA_WITH_AES_128_CBC_SHA:TLS_RSA_WITH_AES_256_CBC_SHA";

    /// Firefox 161's groups: no finite-field ones any more.
    const FIREFOX_GROUPS: &str = "X25519MLKEM768:X25519:P-256:P-384:P-521";

    /// The Firefox version whose handshake [`FIREFOX_CIPHERS`] and
    /// [`FIREFOX_GROUPS`] reproduce, and so the one the User-Agent names.
    pub(crate) const FIREFOX_VERSION: &str = "161.0";
    /// The one in wreq-util's profile's User-Agent.
    const FIREFOX_PROFILE_VERSION: &str = "151.0";

    /// The browser's TLS, HTTP/2 and header settings: wreq-util's newest
    /// profile, corrected where it differs from what the browser sends today
    /// (compared against Chrome 158 and Firefox 161). `None` for
    /// [`Impersonate::None`].
    pub(crate) fn emulation(browser: Impersonate) -> Option<wreq::Emulation> {
        let profile = match browser {
            Impersonate::Chrome => Profile::Chrome149,
            Impersonate::Firefox => Profile::Firefox151,
            Impersonate::None => return None,
        };
        let mut e = Emulation::builder()
            .profile(profile)
            .platform(Platform::Windows)
            .build()
            .into_emulation();
        // The weight a browser gives a page load's HEADERS frame: 256 in
        // Chrome, 42 in Firefox (the wire carries weight - 1).
        let (weight, exclusive) = match browser {
            Impersonate::Firefox => (41, false),
            _ => (255, true),
        };
        if let Some(h2) = e.http2_options.as_mut() {
            h2.headers_stream_dependency =
                Some(StreamDependency::new(StreamId::zero(), weight, exclusive));
        }
        if browser == Impersonate::Firefox {
            if let Some(tls) = e.tls_options.as_mut() {
                tls.cipher_list = Some(FIREFOX_CIPHERS.into());
                tls.curves_list = Some(FIREFOX_GROUPS.into());
            }
            // The version the handshake now matches.
            let ua = e.headers.get(USER_AGENT).and_then(|v| v.to_str().ok());
            if let Some(ua) = ua.map(|ua| ua.replace(FIREFOX_PROFILE_VERSION, FIREFOX_VERSION))
                && let Ok(ua) = HeaderValue::from_str(&ua)
            {
                e.headers.insert(USER_AGENT, ua);
            }
        }
        Some(e)
    }

    /// A `wreq::Client` that looks like a browser and whose connections go
    /// out through VPN tunnels: the [`Client`](crate::Client) of
    /// [`Impersonate`]. Get one from [`Connector::browser_client`].
    ///
    /// Derefs to `wreq::Client`, whose API follows reqwest's. Cheap to clone.
    #[derive(Clone)]
    pub struct BrowserClient {
        pub(crate) http: wreq::Client,
        pub(crate) browser: Impersonate,
        pub(crate) connector: Connector,
        pub(crate) _server: Arc<SocksServer>,
    }

    impl BrowserClient {
        /// The browser this client looks like.
        pub fn browser(&self) -> Impersonate {
            self.browser
        }

        /// The endpoints the client rotates through.
        pub fn endpoints(&self) -> &[Endpoint] {
            self.connector.endpoints()
        }

        /// Raw TCP connections through the same tunnels and strategy.
        pub fn connector(&self) -> &Connector {
            &self.connector
        }

        /// The underlying wreq client (the same one `Deref` gives).
        pub fn wreq(&self) -> &wreq::Client {
            &self.http
        }
    }

    impl Deref for BrowserClient {
        type Target = wreq::Client;

        fn deref(&self) -> &wreq::Client {
            &self.http
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_names() {
        assert_eq!("none".parse(), Ok(Impersonate::None));
        assert_eq!(" None ".parse(), Ok(Impersonate::None));
        assert!("safari".parse::<Impersonate>().is_err());
        for (name, browser) in [
            ("chrome", Impersonate::Chrome),
            ("Firefox", Impersonate::Firefox),
        ] {
            let parsed = name.parse::<Impersonate>();
            if Impersonate::AVAILABLE {
                assert_eq!(parsed, Ok(browser));
                assert_eq!(browser.to_string(), name.to_ascii_lowercase());
            } else {
                assert!(parsed.unwrap_err().contains("impersonate"));
            }
        }
    }
}
