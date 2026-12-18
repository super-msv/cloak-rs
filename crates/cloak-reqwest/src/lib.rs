//! A [`reqwest`] wrapper that sends every new HTTP connection through a VPN
//! tunnel chosen by a pluggable [`Strategy`].
//!
//! Tunnels are userspace WireGuard: no root, no network interface, and nothing
//! else on the machine is affected. If no tunnel can be established the request
//! fails; traffic never falls back to a direct connection.
//!
//! ```no_run
//! # async fn run() -> Result<(), Box<dyn std::error::Error>> {
//! use cloak_reqwest::{Client, provider::{Ivpn, Proton}, strategy::RoundRobin};
//!
//! let client = Client::builder()
//!     .provider(
//!         Ivpn::new("<wireguard private key>", "172.x.y.z")?
//!             .preshared_key("<preshared key>")?
//!             .country("CH"),
//!     )
//!     .provider(Proton::new().key("<wireguard private key>", "10.2.0.2")?)
//!     .strategy(RoundRobin::default())
//!     .build()
//!     .await?;
//!
//! // `Client` derefs to `reqwest::Client`.
//! let ip = client.get("https://api.ipify.org").send().await?.text().await?;
//! # Ok(()) }
//! ```
//!
//! With the `impersonate` feature, `Connector::browser_client` gives a wreq
//! client instead, whose TLS handshake and HTTP/2 settings match a real
//! browser's (see [`Impersonate`]).
//!
//! See the repository README for the command-line tools (`cloak-curl`,
//! `cloak-tunnel`) and `docs/providers.md` for every supported VPN.

mod bypass;
#[cfg(feature = "cli")]
pub mod cli;
mod client;
#[doc(hidden)]
pub mod dns;
mod endpoint;
pub mod envfile;
mod error;
mod impersonate;
mod pool;
pub mod provider;
#[cfg(feature = "cli")]
pub mod setup;
mod socks;
pub mod strategy;
#[cfg(feature = "tor")]
pub mod tor;
mod tunnel;
mod udp_over_tcp;
pub mod vault;

pub use bypass::{Bypass, set_mark as set_socket_mark};
pub use client::{Client, ClientBuilder, Connector};
pub use endpoint::{Endpoint, Key, Obfuscation, WireGuard};
pub use error::{Error, Result};
#[cfg(feature = "impersonate")]
pub use impersonate::BrowserClient;
pub use impersonate::Impersonate;
pub use provider::Provider;
pub use socks::{SocksAuth, SocksServer};
pub use strategy::Strategy;
pub use tunnel::{Stream, StreamRx, StreamTx};
/// The HTTP client behind [`BrowserClient`], re-exported so its types match.
#[cfg(feature = "impersonate")]
pub use wreq;
