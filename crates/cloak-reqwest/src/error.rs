pub type Result<T, E = Error> = std::result::Result<T, E>;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("no VPN endpoints: add at least one provider that yields a server")]
    NoEndpoints,
    #[error("invalid WireGuard key: expected 32 bytes of base64")]
    InvalidKey,
    #[error("invalid configuration: {0}")]
    Config(String),
    #[error("Tor: {0}")]
    Tor(String),
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Http(#[from] reqwest::Error),
    #[cfg(feature = "impersonate")]
    #[error(transparent)]
    Browser(#[from] wreq::Error),
}
