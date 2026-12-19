/// `Result` with cloak's [`Error`].
pub type Result<T, E = Error> = std::result::Result<T, E>;

/// What can go wrong building a client or a connector.
///
/// Errors from a connection itself (a request, or [`Connector::connect`](crate::Connector::connect))
/// are `std::io::Error`s, or `reqwest::Error`s wrapping them, and their
/// messages say whether the VPN or the destination failed.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// No provider gave any server: none was added, or none has servers.
    #[error("no VPN endpoints: add at least one provider that yields a server")]
    NoEndpoints,
    /// A WireGuard key isn't 32 bytes of base64.
    #[error("invalid WireGuard key: expected 32 bytes of base64")]
    InvalidKey,
    /// Something in the configuration is wrong; the message says what.
    #[error("invalid configuration: {0}")]
    Config(String),
    /// Tor couldn't be set up.
    #[error("Tor: {0}")]
    Tor(String),
    /// An I/O error, such as reading a config file.
    #[error(transparent)]
    Io(#[from] std::io::Error),
    /// Building the reqwest client, or fetching a server list, failed.
    #[error(transparent)]
    Http(#[from] reqwest::Error),
    /// Building the browser client failed.
    #[cfg(feature = "impersonate")]
    #[error(transparent)]
    Browser(#[from] wreq::Error),
}
