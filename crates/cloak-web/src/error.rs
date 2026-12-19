//! What can go wrong, with messages meant for the person (or agent) who
//! asked.

use std::fmt;

/// How to opt in to connecting directly, for error messages.
pub const DIRECT_HINT: &str = "to connect directly instead (sites then see your address), \
     pass --direct or set CLOAK_WEB_DIRECT=1 (in Python: direct=True)";

/// Why a fetch or a search failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// Not a URL, or not one to fetch (a scheme other than http and https).
    InvalidUrl(String),
    /// The address is on this machine or a private network: refused so a
    /// prompt-injected agent can't reach local services.
    Local(String),
    /// The page or the network failed: a name that doesn't exist, a refused
    /// connection, no working VPN tunnel, too many redirects.
    Network(String),
    /// The whole fetch or search took longer than its timeout.
    Timeout(String),
    /// Bad settings, or no safe way to connect (with how to opt in).
    Config(String),
    /// No search engine could answer.
    Search(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::InvalidUrl(m)
            | Error::Local(m)
            | Error::Network(m)
            | Error::Timeout(m)
            | Error::Config(m)
            | Error::Search(m) => f.write_str(m),
        }
    }
}

impl std::error::Error for Error {}

impl Error {
    /// A short name for the kind of error: `invalid_url`, `local`,
    /// `network`, `timeout`, `config` or `search`.
    pub fn kind(&self) -> &'static str {
        match self {
            Error::InvalidUrl(_) => "invalid_url",
            Error::Local(_) => "local",
            Error::Network(_) => "network",
            Error::Timeout(_) => "timeout",
            Error::Config(_) => "config",
            Error::Search(_) => "search",
        }
    }
}

/// Results with [`Error`].
pub type Result<T> = std::result::Result<T, Error>;
