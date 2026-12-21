#![doc = include_str!("../README.md")]
//!
//! # Common tasks
//!
//! ## Several providers, and choosing servers
//!
//! Every provider added joins one pool. [`ClientBuilder::countries`] and
//! [`ClientBuilder::only_providers`] narrow it; each provider also has
//! filters of its own ([`provider`] lists them all).
//!
//! ```no_run
//! # async fn run() -> cloak_reqwest::Result<()> {
//! use cloak_reqwest::Client;
//! use cloak_reqwest::provider::{Ivpn, Mullvad, WgQuick};
//!
//! let client = Client::builder()
//!     .provider(Ivpn::new("<private key>", "172.x.y.z")?.preshared_key("<preshared key>")?)
//!     .provider(Mullvad::new("<private key>", "10.64.1.2")?.owned_only())
//!     // Any other VPN's WireGuard config files, labelled "privado".
//!     .provider(WgQuick::new().dir("privado", "/home/me/vpn/privado")?)
//!     .countries(["ch", "se"])
//!     .build()
//!     .await?;
//! # Ok(()) }
//! ```
//!
//! ## How servers are picked
//!
//! A [`Strategy`] picks the endpoint for each new connection. The default
//! is [`Sticky`](strategy::Sticky) around [`RoundRobin`](strategy::RoundRobin):
//! a site keeps its endpoint until it has been unused for
//! [`DEFAULT_STICKY`](strategy::DEFAULT_STICKY) (20 minutes), and new sites
//! take the next one. Any closure from a [`Selection`](strategy::Selection)
//! to an index is a strategy too.
//!
//! ```no_run
//! # async fn run() -> cloak_reqwest::Result<()> {
//! use std::time::Duration;
//! use cloak_reqwest::Client;
//! use cloak_reqwest::provider::Proton;
//! use cloak_reqwest::strategy::{ProviderWeighted, Random, Sticky};
//!
//! // Sites keep their server for 10 minutes; new ones get a random one.
//! let sticky = Client::builder()
//!     .provider(Proton::new().key("<private key>", "10.2.0.2")?)
//!     .strategy(Sticky::new(Random, Duration::from_secs(600)))
//!     .build()
//!     .await?;
//!
//! // A new server for every connection (and no kept-alive connections), so
//! // each request leaves from a different address.
//! let rotating = Client::builder()
//!     .provider(Proton::new().key("<private key>", "10.2.0.2")?)
//!     .strategy(ProviderWeighted::new())
//!     .reqwest(|b| b.pool_max_idle_per_host(0))
//!     .build()
//!     .await?;
//! # Ok(()) }
//! ```
//!
//! ## Multihop across providers
//!
//! [`ClientBuilder::entry`] sends every connection into one provider's
//! server and out of another's, WireGuard inside WireGuard: the entry
//! provider sees your address but not where you go, the exit provider the
//! reverse.
//!
//! ```no_run
//! # async fn run() -> cloak_reqwest::Result<()> {
//! use cloak_reqwest::Client;
//! use cloak_reqwest::provider::{Mullvad, Proton};
//!
//! let client = Client::builder()
//!     .provider(Mullvad::new("<private key>", "10.64.1.2")?)
//!     .provider(Proton::new().key("<private key>", "10.2.0.2")?)
//!     .entry("mullvad", ["se"])
//!     .build()
//!     .await?;
//! # Ok(()) }
//! ```
//!
//! ## Tor
//!
//! With the `tor` feature, `ClientBuilder::tor` sends connections over Tor
//! instead, each site on its own circuits; with `Tor::over_vpn`, Tor itself
//! is reached through the VPN.
//!
//! ```no_run
//! # #[cfg(feature = "tor")]
//! # async fn run() -> cloak_reqwest::Result<()> {
//! use cloak_reqwest::Client;
//! use cloak_reqwest::tor::Tor;
//!
//! let client = Client::builder().tor(Tor::new()).build().await?;
//! # Ok(()) }
//! ```
//!
//! ## Looking like a browser
//!
//! With the `impersonate` feature, `Connector::browser_client` gives a
//! `wreq` client whose TLS handshake, HTTP/2 settings and headers are
//! Chrome's or Firefox's (see [`Impersonate`]).
//!
//! ```no_run
//! # #[cfg(feature = "impersonate")]
//! # async fn run() -> cloak_reqwest::Result<()> {
//! use cloak_reqwest::{Client, Impersonate};
//! use cloak_reqwest::provider::Proton;
//!
//! let connector = Client::builder()
//!     .provider(Proton::new().key("<private key>", "10.2.0.2")?)
//!     .build_connector()
//!     .await?;
//! let browser = connector.browser_client(Impersonate::Chrome, |b| b).await?;
//! let page = browser.get("https://example.com").send().await?.text().await?;
//! # Ok(()) }
//! ```
//!
//! ## Raw TCP, and existing code
//!
//! A [`Connector`] opens plain TCP connections through the same pool, for
//! protocols other than HTTP. [`Connector::serve_socks`] starts a local
//! SOCKS5 proxy, for code that takes a proxy (another HTTP client, a
//! database driver…); use `socks5h://` so names are resolved in the VPN.
//!
//! ```no_run
//! # async fn run() -> Result<(), Box<dyn std::error::Error>> {
//! use bytes::Bytes;
//! use cloak_reqwest::{Client, SocksAuth};
//! use cloak_reqwest::provider::Proton;
//!
//! let connector = Client::builder()
//!     .provider(Proton::new().key("<private key>", "10.2.0.2")?)
//!     .build_connector()
//!     .await?;
//!
//! let mut stream = connector.connect("example.com", 80).await?;
//! let request = "HEAD / HTTP/1.0\r\nHost: example.com\r\n\r\n";
//! stream.tx.send(Bytes::from(request)).await?;
//! while let Some(chunk) = stream.rx.recv().await {
//!     print!("{}", String::from_utf8_lossy(&chunk));
//! }
//!
//! let auth = SocksAuth::random();
//! let proxy = connector.serve_socks("127.0.0.1:0".parse()?, Some(auth.clone())).await?;
//! let url = format!("socks5h://{}:{}@{}", auth.username, auth.password, proxy.addr());
//! # Ok(()) }
//! ```
//!
//! ## Keeping connections apart
//!
//! [`Connector::connect_isolated`] takes a key: connections with different
//! keys get different endpoints for the same site (and different Tor
//! circuits), so the site can't link them by address. The SOCKS proxy does
//! this for each client login ([`Connector::serve_socks`]).
//!
//! ```no_run
//! # async fn run(connector: cloak_reqwest::Connector) -> std::io::Result<()> {
//! let alice = connector.connect_isolated("example.com", 443, "alice").await?;
//! let bob = connector.connect_isolated("example.com", 443, "bob").await?;
//! // example.com sees two different VPN servers.
//! # Ok(()) }
//! ```
//!
//! ## Server lists
//!
//! A provider's public server list is fetched once, then cached (in
//! [`provider::cache_dir`]) and refreshed through the tunnels, so the
//! provider's API sees your own address only on the very first run: see
//! [`provider::Fetch`], [`provider::FRESH`] and [`provider::STALE`].
//! [`ClientBuilder::server_cache`] moves the cache or turns it off.
//! A program running its own system-wide VPN uses
//! [`ClientBuilder::bootstrap`] (API calls around its routes and kill
//! switch) and [`ClientBuilder::api_through`] (API calls through another
//! pool's tunnels).
//!
//! ```no_run
//! # async fn run() -> cloak_reqwest::Result<()> {
//! use cloak_reqwest::Client;
//! use cloak_reqwest::provider::Mullvad;
//!
//! let client = Client::builder()
//!     .provider(Mullvad::new("<private key>", "10.64.1.2")?)
//!     .server_cache(Some("/var/cache/my-app/servers".into()))
//!     .build()
//!     .await?;
//! # Ok(()) }
//! ```
//!
//! ## Any WireGuard server
//!
//! [`WgQuick`](provider::WgQuick) takes `wg-quick` config files, or their
//! text, from any VPN (or your own server). Anything that implements
//! [`Provider`] can join the pool too.
//!
//! ```no_run
//! # async fn run() -> cloak_reqwest::Result<()> {
//! use cloak_reqwest::Client;
//! use cloak_reqwest::provider::WgQuick;
//!
//! let config = "
//! [Interface]
//! PrivateKey = <private key>
//! Address = 10.8.0.2/32
//! DNS = 10.8.0.1
//!
//! [Peer]
//! PublicKey = <server public key>
//! Endpoint = 198.51.100.7:51820
//! AllowedIPs = 0.0.0.0/0
//! ";
//! let client = Client::builder()
//!     .provider(WgQuick::new().config("home", "home-server", config)?)
//!     .build()
//!     .await?;
//! # Ok(()) }
//! ```
//!
//! ## Errors
//!
//! Building fails with an [`Error`]: no endpoints, a bad key, a country no
//! server is in. Connections fail with an `io::Error` (inside a
//! `reqwest::Error` for requests) whose message says which side failed:
//! "VPN problem: no working VPN tunnel could be established" when no
//! endpoint worked (each failed one is skipped for
//! [`cooldown`](ClientBuilder::cooldown)), or a problem at the destination
//! ("the name doesn't exist", "refused the connection", "did not respond"),
//! which doesn't count against the VPN.
//!
//! ```no_run
//! # async fn run(client: cloak_reqwest::Client) {
//! match client.get("https://example.com").send().await {
//!     Ok(response) => println!("{}", response.status()),
//!     Err(e) => {
//!         // The whole chain: reqwest's error, then cloak's reason.
//!         let mut source: Option<&dyn std::error::Error> = Some(&e);
//!         while let Some(err) = source {
//!             eprintln!("{err}");
//!             source = err.source();
//!         }
//!     }
//! }
//! # }
//! ```
//!
//! ## Settings like the command line tools
//!
//! With the `cli` feature, `cli::VpnArgs` is every VPN option the `cloak`
//! tools take, as clap arguments that also read environment variables,
//! and [`envfile::load_default`] loads the `*.env` files from the settings
//! folder.
#![cfg_attr(docsrs, feature(doc_cfg))]
#![warn(missing_docs)]

// Test helpers shared with the integration tests name the crate.
#[cfg(test)]
extern crate self as cloak_reqwest;

pub mod address;
mod bootstrap;
mod bypass;
#[cfg(feature = "cli")]
#[cfg_attr(docsrs, doc(cfg(feature = "cli")))]
pub mod cli;
mod client;
pub mod connect;
pub mod crash;
#[doc(hidden)]
pub mod dns;
pub mod doh;
mod endpoint;
pub mod envfile;
mod error;
mod impersonate;
pub mod onion;
pub mod persona;
pub mod plan;
mod pool;
pub mod provider;
pub mod quantum;
pub mod safe;
#[cfg(feature = "cli")]
#[cfg_attr(docsrs, doc(cfg(feature = "cli")))]
pub mod setup;
mod socks;
pub mod strategy;
#[cfg(feature = "cli")]
#[cfg_attr(docsrs, doc(cfg(feature = "cli")))]
pub mod style;
#[cfg(feature = "tor")]
#[cfg_attr(docsrs, doc(cfg(feature = "tor")))]
pub mod tor;
mod tunnel;
mod udp_over_tcp;
mod unreachable;
pub mod vault;

pub use bootstrap::Bootstrap;
pub use bypass::{Bypass, set_mark as set_socket_mark};
pub use client::{Client, ClientBuilder, Connector};
pub use endpoint::{Endpoint, Key, Obfuscation, Quantum, WireGuard};
pub use error::{Error, Result};
#[cfg(feature = "impersonate")]
#[cfg_attr(docsrs, doc(cfg(feature = "impersonate")))]
pub use impersonate::BrowserClient;
pub use impersonate::Impersonate;
pub use provider::Provider;
pub use socks::{SocksAuth, SocksServer};
pub use strategy::Strategy;
pub use tunnel::{Stream, StreamRx, StreamTx};
/// The examples in the repository's `docs/library.md`, compiled as
/// doctests so the guide keeps up with the API. Only when testing: the
/// file isn't in the published crate.
#[cfg(doctest)]
#[doc = include_str!("../../../docs/library.md")]
struct LibraryGuide;

/// The HTTP client behind [`BrowserClient`], re-exported so its types match.
#[cfg(feature = "impersonate")]
#[cfg_attr(docsrs, doc(cfg(feature = "impersonate")))]
pub use wreq;
