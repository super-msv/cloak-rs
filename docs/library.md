# Rust libraries

The cloak tools are built from crates you can use in your own programs.
The API documentation, with examples for every type, is on docs.rs:

| Crate | Use it for | API docs |
|---|---|---|
| `cloak-reqwest` | HTTP clients and raw TCP connections through the VPN pool (or Tor) | [docs.rs/cloak-reqwest](https://docs.rs/cloak-reqwest/latest/cloak_reqwest/) |
| `cloak-send` | End-to-end encrypted transfers, chat, contacts, mailboxes, groups, sealing, and the relay | [docs.rs/cloak-send](https://docs.rs/cloak-send/latest/cloak_send/) |
| `cloak-policy` | Routing rules and DNS blocklists | [docs.rs/cloak-policy](https://docs.rs/cloak-policy/latest/cloak_policy/) |
| `cloak-netstack` | A userspace TCP/IP stack that turns packets into connections, with fake DNS | [docs.rs/cloak-netstack](https://docs.rs/cloak-netstack/latest/cloak_netstack/) |
| `cloak-web` | Private web fetch and search, cleaned for language models, with tools and limits for agent hosts | [docs.rs/cloak-web](https://docs.rs/cloak-web/latest/cloak_web/) |
| `cloak-agents` | Agent tools with an egress policy, an encrypted audit log, a credential broker, memory and an MCP server | [docs.rs/cloak-agents](https://docs.rs/cloak-agents/latest/cloak_agents/) |
| `cloak-code` | The `cloak code` coding agent, as a program with its parts documented | [docs.rs/cloak-code](https://docs.rs/cloak-code/latest/cloak_code/) |
| `cloak-computer` | Computer use for agents: actions read from Anthropic's and OpenAI's shapes, screenshots scaled for models, a sandboxed virtual display, X11 and Wayland screens, the live view | [docs.rs/cloak-computer](https://docs.rs/cloak-computer/latest/cloak_computer/) |
| `cloak-curl`, `cloak-tunnel`, `cloak-vpn` | The command line tools, callable as libraries (`main_from`) | [cloak-curl](https://docs.rs/cloak-curl/latest/cloak_curl/), [cloak-tunnel](https://docs.rs/cloak-tunnel/latest/cloak_tunnel/), [cloak-vpn](https://docs.rs/cloak-vpn/latest/cloak_vpn/) |

This page is the tour of `cloak-reqwest`.

- [Add it](#add-it)
- [A client](#a-client)
- [Providers](#providers)
- [Choosing endpoints: strategies](#choosing-endpoints-strategies)
- [Filters, multihop and obfuscation](#filters-multihop-and-obfuscation)
- [Below HTTP: Connector](#below-http-connector)
- [Over Tor](#over-tor)
- [Server lists, provider APIs and a system-wide VPN](#server-lists-provider-apis-and-a-system-wide-vpn)
- [Looking like a browser](#looking-like-a-browser)
- [The command line options, in your program](#the-command-line-options-in-your-program)
- [Errors](#errors)
- [Feature flags](#feature-flags)

## Add it

```sh
cargo add cloak-reqwest
cargo add tokio --features full
```

## A client

```rust
use cloak_reqwest::Client;
use cloak_reqwest::provider::{Ivpn, Proton, ProviderExt};

# async fn run() -> cloak_reqwest::Result<()> {
let client = Client::builder()
    .provider(
        Ivpn::new("<private key>", "172.21.0.2")?
            .preshared_key("<preshared key>")?
            .shuffled(),
    )
    .provider(Proton::new().key("<private key>", "10.2.0.2")?.secure_core())
    .countries(["ch", "se"])
    .build()
    .await?;

// `Client` derefs to `reqwest::Client`.
let body = client.get("https://example.com").send().await?.text().await?;
# Ok(()) }
```

`build()` gets every provider's server list, then returns. Lists are
cached on disk ([below](#server-lists-provider-apis-and-a-system-wide-vpn)),
so only the first run fetches them directly; later runs refresh them
through the tunnels. Tunnels start on first use and close after two idle
minutes. It must run inside a Tokio runtime.

Without `.strategy(...)`, each site keeps one endpoint until it's idle for
20 minutes (`Sticky::new(RoundRobin::default(), strategy::DEFAULT_STICKY)`).
`reqwest` also keeps connections alive and reuses them, so several requests
to the same host share one. To pick per request, give a strategy that isn't
`Sticky` and `.reqwest(|b| b.pool_max_idle_per_host(0))`.

Builder settings and their defaults: `handshake_timeout` (5 s),
`connect_timeout` (15 s), `max_attempts` (5 endpoints per connection),
`cooldown` (5 min a failed endpoint is skipped). `.reqwest(|b| …)` adjusts
the inner `reqwest::ClientBuilder`; proxy settings made there are replaced,
so nothing can go around the tunnels.

## Providers

Each provider turns credentials into a list of endpoints. All are in
`cloak_reqwest::provider`:

| Type | Constructor | Options |
|---|---|---|
| `Ivpn` | `new(key, address)` | `preshared_key`, `country`, `port`, `multihop`, `entry_country` |
| `Proton` | `new()`, then `key(key, address)` or `config_dir` / `config_file` / `config` | `country`, `secure_core`, `free_only`, `server_list_url`, `server_list_json` |
| `Mullvad` | `new(key, address)` | `country`, `port`, `udp_over_tcp`, `owned_only`, `multihop`, `entry_country` |
| `NordVpn` | `new(key)` or `with_token(token)` | `address`, `country`, `p2p` |
| `Surfshark` | `new(key)` | `address`, `country` |
| `Windscribe` | `new(key, preshared_key, address)` | `port`, `country`, `free_only` |
| `AirVpn` | `new(key, preshared_key, address)` | `port`, `country` |
| `Ovpn`, `AzireVpn` | `new(key, address)` | `country` |
| `Pia` | `new(username, password)` | `country`, `port_forward_only` |
| `WgQuick` | `new()`, then `file(label, path)`, `dir(label, path)` or `config(label, name, text)` | `country` |

Methods that parse a key or address return `Result`. `.shuffled()` (from
`ProviderExt`) shuffles a provider's servers. A `Vec<Endpoint>` is a
provider too, and so is any type that implements `Provider`. Its
`endpoints` gets a `Fetch`, the way to the provider's API: directly, around
a system VPN's kill switch, or through a tunnel (with multihop, the
entry's), with the server-list cache. `name` says what the endpoints will
be called, so a multihop exit's API calls can go through the entry:

```rust
use cloak_reqwest::{Endpoint, Result};
use cloak_reqwest::provider::{BoxFuture, Fetch, Provider};

struct Mine(Vec<Endpoint>);

impl Provider for Mine {
    fn endpoints<'a>(&'a self, _fetch: &'a Fetch) -> BoxFuture<'a, Result<Vec<Endpoint>>> {
        Box::pin(async move { Ok(self.0.clone()) })
    }

    fn name(&self) -> Option<&str> {
        Some("mine")
    }
}
```

## Choosing endpoints: strategies

Built in, in `cloak_reqwest::strategy`: `RoundRobin`, `Sequential`,
`Random`, `ProviderWeighted` (`ProviderWeighted::new().weight("ivpn",
2.0)`), and `Sticky<S>`, which wraps any of them and keeps sites
(`strategy::site(host)`) on one endpoint.

A strategy implements one method; any `Fn(&Selection) -> usize` closure is
one too:

```rust
use cloak_reqwest::strategy::{Outcome, Selection, Strategy};

struct PreferSwitzerland;

impl Strategy for PreferSwitzerland {
    fn select(&self, s: &Selection<'_>) -> usize {
        // s.host, s.port and s.attempt (0, then 1, 2… after tunnel failures)
        s.endpoints
            .iter()
            .position(|e| e.country.as_deref() == Some("CH"))
            .unwrap_or(0)
    }

    // Optional feedback: Connected, TunnelFailed or TargetFailed.
    fn report(&self, _endpoints: &[cloak_reqwest::Endpoint], _index: usize, _outcome: Outcome) {}
}
```

## Filters, multihop and obfuscation

```rust
# use cloak_reqwest::{Client, provider::{Ivpn, Mullvad}};
# async fn run() -> cloak_reqwest::Result<()> {
let client = Client::builder()
    .provider(Ivpn::new("<key>", "172.21.0.2")?.preshared_key("<psk>")?)
    .provider(Mullvad::new("<key>", "10.64.0.2")?.udp_over_tcp(443))
    .entry("mullvad", ["se"])        // enter at Mullvad in Sweden, exit at IVPN
    .countries(["ch"])               // exits in Switzerland
    .only_providers(["ivpn", "mullvad"])
    .build()
    .await?;
# Ok(()) }
```

`entry` runs each exit's WireGuard inside a tunnel to the entry provider
([system-vpn.md](system-vpn.md#multihop-across-providers)). Obfuscation is
set per provider (`Mullvad::udp_over_tcp`, or a `port`).

## Below HTTP: Connector

```rust
# async fn run() -> cloak_reqwest::Result<()> {
# let builder = cloak_reqwest::Client::builder();
use bytes::Bytes;

let connector = builder.build_connector().await?;
let mut stream = connector.connect("example.com", 80).await?;
stream.tx.send(Bytes::from_static(b"HEAD / HTTP/1.0\r\nHost: example.com\r\n\r\n")).await?;
while let Some(chunk) = stream.rx.recv().await {
    print!("{}", String::from_utf8_lossy(&chunk));
}

// A SOCKS5 proxy for other programs.
let server = connector.serve_socks("127.0.0.1:1080".parse().unwrap(), None).await?;
println!("socks5h://{}", server.addr());
# Ok(()) }
```

A `Stream` is two halves: `tx` sends `Bytes` (dropping it half-closes the
connection) and `rx` receives them (`None` once the other side is done).
`connect_via` also says which endpoint carried it. `connector.client()`
makes a `Client` from it. Connectors are cheap to clone and share their tunnels.

`connect_isolated(host, port, key)` keeps connections with different keys
apart: each key gets its own endpoint for a site (and its own Tor
circuits), so the site can't link them by address. cloak-send uses one key
per mailbox; the SOCKS proxy uses the client's login as the key.

```rust
# async fn run(connector: cloak_reqwest::Connector) -> std::io::Result<()> {
let work = connector.connect_isolated("example.com", 443, "work").await?;
let home = connector.connect_isolated("example.com", 443, "home").await?;
// Two different exits, as far as example.com can tell.
# Ok(()) }
```

## Over Tor

With the `tor` feature:

```rust
# #[cfg(feature = "tor")]
# async fn run() -> cloak_reqwest::Result<()> {
use cloak_reqwest::{Client, tor::Tor};

let client = Client::builder().tor(Tor::new()).build().await?;
# Ok(()) }
```

`.tor(...)` sends connections over Tor and ignores the providers, unless
`Tor::new().over_vpn()`, which reaches Tor through them. `Tor::dir` sets
where Arti keeps its state (default: `tor/` in the settings folder) and
`Tor::isolation` how long a site keeps its circuits. `.onion` names work
over Tor. Off Tor, every resolver refuses them (`cloak_reqwest::onion`),
and `onion::SystemResolver` does the same for a direct reqwest client.

Bridges, for networks that block Tor:

```rust
# #[cfg(feature = "tor")]
# async fn run() -> cloak_reqwest::Result<()> {
use cloak_reqwest::{Client, tor::Tor};

let tor = Tor::new()
    // A plain bridge: nothing else needed.
    .bridge("192.0.2.10:443 4352E58420E68F5E40BF7C74FADDCCD9D1349413")
    // Behind obfs4: needs the `tor-pt` feature and lyrebird installed.
    .bridge("obfs4 192.0.2.55:38114 316E643333645F6D79216558614D3931657A5F5F cert=… iat-mode=0")
    .transport(["obfs4"], "/usr/bin/lyrebird");
let client = Client::builder().tor(tor).build().await?;
assert_eq!(client.connector().tor_bridges(), Some("2 bridges (obfs4, plain)"));
# Ok(()) }
```

`Tor::new()` starts with the bridges and transports in `CLOAK_TOR_BRIDGES`
and `CLOAK_TOR_TRANSPORTS`. `Tor::bridges` and `Tor::transports` replace
them. With any bridge, Arti connects only to bridges. A bridge that can't
be used (bad line, transport not set or not installed, no `tor-pt`) is an
error when the client is built, never a quiet start without it.

## Server lists, provider APIs and a system-wide VPN

Providers' public server lists are cached in
`provider::cache_dir()` (`$CLOAK_CACHE_DIR/servers`, else
`$XDG_CACHE_HOME/cloak/servers`, `~/.cache/cloak/servers`, or
`%LOCALAPPDATA%\cloak\servers`). A copy younger than `provider::FRESH`
(12 hours) is used as it is; an older one is used and refreshed through
the tunnels in the background; one older than `provider::STALE` (3 days)
is refreshed through the tunnels before `build()` returns. Logins and
keys (NordVPN's credentials, PIA's token) are never cached.

```rust
# async fn run(proton: cloak_reqwest::provider::Proton) -> cloak_reqwest::Result<()> {
use cloak_reqwest::Client;

let client = Client::builder()
    .provider(proton)
    .server_cache(None)            // no cache: fetch every list, every time
    .build()
    .await?;
# Ok(()) }
```

A program that runs its own system-wide VPN (as `cloak up` does) needs the
providers' API calls to get around its own routes and kill switch:

- `.bootstrap(Bootstrap::new(bypass, dns))` sends them, and the lookups
  of server names, out of the physical interface (`Bypass`: a firewall
  mark on Linux, the interface elsewhere), with names resolved by cloak
  from the `dns` servers rather than the system's resolver;
  `.before_connect(…)` lets the caller open its kill switch for each
  address first.
- `.api_through(connector)` sends them through another pool's tunnels
  instead, for rebuilding a pool while one is up: the provider never
  sees your address.
- `.bypass(…)` / `.socket_mark(…)` keep the tunnels' own UDP sockets off
  the system VPN's route.

## Looking like a browser

With the `impersonate` feature (needs CMake and Clang, and NASM on
Windows, to build BoringSSL):

```rust
# #[cfg(feature = "impersonate")]
# async fn run(connector: cloak_reqwest::Connector) -> cloak_reqwest::Result<()> {
use cloak_reqwest::Impersonate;

let browser = connector.browser_client(Impersonate::Chrome, |b| b).await?;
let page = browser.get("https://example.com").send().await?.text().await?;
# Ok(()) }
```

A `BrowserClient` derefs to a [wreq](https://crates.io/crates/wreq) client
(reqwest's API, on BoringSSL) whose TLS handshake, HTTP/2 settings and
headers are Chrome's or Firefox's.

## The command line options, in your program

With the `cli` feature, `cloak_reqwest::cli::VpnArgs` is the clap struct
behind every VPN option of the tools; flatten it into your own parser and
call `.builder()` to get a `ClientBuilder`. `envfile::load_default()`
reads the settings files first.

## Errors

`cloak_reqwest::Error`: `NoEndpoints` (no provider yielded a server),
`InvalidKey`, `Config` (bad options, unknown countries or providers), `Tor`,
`Io`, `Http` (reqwest), `Browser` (wreq).

Connection failures come back from reqwest as errors whose source chain
names the side that failed: no working tunnel ("network unreachable"), a
name that doesn't exist ("host unreachable"), a refused port ("connection
refused"), or a destination that didn't answer ("TTL expired"), as SOCKS
reply codes from the internal proxy.

## Feature flags

| Crate | Feature | Default | Adds | Needs to build |
|---|---|---|---|---|
| `cloak-reqwest` | `impersonate` | off | `BrowserClient`, `Connector::browser_client` (BoringSSL through wreq) | CMake, Clang; NASM on Windows |
| | `tor` | off | `tor` module, `ClientBuilder::tor` (Arti): onion services, plain bridges | Rust only (a large dependency) |
| | `tor-pt` | off | Bridges behind pluggable transports (`Tor::transport`); turns on `tor` | Rust only; the transport program (lyrebird, snowflake-client) at run time |
| | `cli` | off | `cli` (clap options), `setup` (the interactive setup); turns on `keychain` | Rust only |
| | `keychain` | off | Keeps the vault's key in the system keychain | Rust only (D-Bus is built in) |
| `cloak-send` | `cli` | on | The `cloak send`… command line | Rust only |
| | `tor` | off | `Route::tor()`: the relay over Tor (the default for messaging when no VPN is set up; without it, that refuses unless asked to connect directly) | Rust only |
| | `sim` | off | A seam for the simulation tests (`crates/cloak-sim`) | Rust only |
| `cloak-web` | `cli` | on | `cloak fetch`, `cloak search`, the `cloak-web` program | Rust only |
| | `tor` | off | Over Tor when no VPN is set up | Rust only |
| | `impersonate` | off | Requests look like a browser | CMake, Clang; NASM on Windows |
| | `sim` | off | A seam for the simulation tests | Rust only |
| `cloak-agents` | `cli` | off | `cloak agent`, `cloak mcp`, the `cloak-agents` program; turns on `link` | Rust only |
| | `link` | off | The relay link from your VPN settings, for the send tools | Rust only |
| | `web` | off | The `web_fetch` and `web_search` tools (cloak-web) | Rust only |
| | `tor` | off | The relay and web tools over Tor when no VPN is set up | Rust only |
| `cloak-code` | `tor` | on | Cloud models and commands' traffic over Tor when no VPN is set up | Rust only |
| | `tor-pt` | off (on in release builds) | `--tor-transport` | Rust only |
| `cloak-computer` | `x11` | on | Screens and input on X11 (x11rb): the virtual display and your own | Rust only |
| | `portal` | on | Your own Wayland desktop through the desktop portal (zbus) | Rust only |
| `cloak-curl` | `impersonate` | off | Browser fingerprints | CMake, Clang; NASM on Windows |
| | `tor` | off | `--tor`, `--tor-bridge` | Rust only |
| | `tor-pt` | off | `--tor-transport` | Rust only |
| `cloak-tunnel` | `tor` | off | `--tor`, `--tor-bridge` | Rust only |
| | `tor-pt` | off | `--tor-transport` | Rust only |
| `cloak-policy` | `cli` | off | clap options for blocking | Rust only |
| `cloak-cli` | `tor` | on | `--tor` and `--tor-bridge` everywhere | Rust only |
| | `tor-pt` | off (on in release builds) | `--tor-transport`: obfs4, webtunnel, snowflake bridges | Rust only |
| | `impersonate` | off | Browser fingerprints in `cloak curl`, `cloak fetch` and `cloak search` | CMake, Clang; NASM on Windows |

"Rust only" means a Rust toolchain (1.92 or newer) and the C compiler
and linker it already uses; nothing to install separately. `impersonate`
needs Rust 1.98 or newer. [building.md](building.md) has the details.

The examples on this page are compiled as `cloak-reqwest`'s doctests, so
they stay in step with the API.
