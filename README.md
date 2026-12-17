# cloak

Send your traffic through a pool of VPN servers, a different one for each new
connection.

cloak takes WireGuard credentials for one or more VPN providers, loads every
server they offer, and picks one for each new TCP connection with a strategy
you choose: round robin, sequential, random, weighted by provider, or your own.
Everything runs in userspace. There's no root, no system VPN, no network
interface to set up, and the rest of your machine is untouched.

The workspace has three parts:

| Crate | What it is |
|---|---|
| [`cloak-reqwest`](crates/cloak-reqwest) | Rust library: a [`reqwest`](https://docs.rs/reqwest) client whose connections go through the VPN pool |
| [`cloak-curl`](crates/cloak-curl) | A `curl`-like command line tool built on it |
| [`cloak-tunnel`](crates/cloak-tunnel) | Runs *any* program through the pool (Firefox, `git`, `ssh`, …), or serves it as a SOCKS5 proxy |
| [`cloak-requests` on PyPI](crates/cloak-py) | Python bindings: `import cloak`, like `requests` |

Built-in providers: **IVPN** (including every multi-hop route), **Proton VPN**
(including Secure Core), **Mullvad**, **NordVPN**, **Surfshark**,
**Windscribe**, **AirVPN**, **OVPN**, **AzireVPN** and **Private Internet
Access**. Any other VPN that gives you plain WireGuard config files works through
`--wg-config`. See [docs/providers.md](docs/providers.md) for all 60 VPNs on
Techlore's chart and how to set each one up.

## Contents

- [How it works](#how-it-works)
- [Install](#install)
- [Setting up credentials](#setting-up-credentials)
- [cloak-curl](#cloak-curl)
- [cloak-tunnel](#cloak-tunnel)
  - [run: any program through the VPN](#run-any-program-through-the-vpn)
  - [Firefox](#firefox)
  - [git and ssh](#git-and-ssh)
  - [socks: a local proxy](#socks-a-local-proxy)
  - [connect: one connection on stdin/stdout](#connect-one-connection-on-stdinstdout)
- [Choosing servers](#choosing-servers)
- [When something fails](#when-something-fails)
- [Using the library](#using-the-library)
- [Python](#python)
- [Limitations](#limitations)
- [Development](#development)

## How it works

Each VPN server is an *endpoint*: a WireGuard peer plus your key. When a
program opens a connection, the strategy picks an endpoint. cloak then starts a
WireGuard tunnel to that server if one isn't already running, and opens the TCP
connection inside it.

- **Userspace WireGuard.** [boringtun](https://github.com/cloudflare/boringtun)
  handles the WireGuard protocol and [smoltcp](https://github.com/smoltcp-rs/smoltcp)
  is the TCP/IP stack inside the tunnel. A tunnel is an ordinary UDP socket, so
  nothing needs root, and many tunnels can be open at once.
- **Lazy and cached.** A tunnel starts the first time it's needed and closes
  after two idle minutes. Thousands of endpoints cost nothing until used.
- **No leaks.** Host names are resolved by the VPN's own DNS server, inside
  the tunnel. If no tunnel works, the connection fails: nothing ever falls
  back to your real connection.
- **Failover.** A server that doesn't complete the WireGuard handshake, or
  stops passing traffic, is benched for 5 minutes and the connection is retried
  on another (up to 5 servers). Problems on the destination's side (a name that
  doesn't exist, a refused port) are *not* blamed on the VPN. See
  [When something fails](#when-something-fails).

## Install

With a Rust toolchain ([rustup](https://rustup.rs/), Rust 1.88 or newer):

```sh
cargo install cloak-curl cloak-tunnel
```

This puts `cloak-curl` and `cloak-tunnel` in `~/.cargo/bin`, which rustup adds
to your `PATH`. Run the same command again to upgrade.

To use the library in your own project:

```sh
cargo add cloak-reqwest      # Rust
pip install cloak-requests   # Python (pre-built wheels; no Rust needed)
```

The library and `cloak-curl` work anywhere Rust and reqwest do. `cloak-tunnel`
is Linux only. Its `run` command needs unprivileged user namespaces, which most
distributions enable.

To build from source instead:

```sh
git clone https://github.com/super-msv/cloak-rs
cd cloak-rs
cargo install --path crates/cloak-curl
cargo install --path crates/cloak-tunnel
```

## Setting up credentials

Every option can be given as a flag or an environment variable. Each tool also
reads `~/.config/cloak/*.env` at startup, so credentials stay out of your
shell history and work in any shell. Values from the environment
or flags win over the files.

```sh
mkdir -p ~/.config/cloak
$EDITOR ~/.config/cloak/ivpn.env
chmod 600 ~/.config/cloak/*.env    # cloak warns if others can read them
```

The files are simple `KEY=VALUE` lines. Spaces around `=`, `export`, quotes and
`#` comments are all fine. Set `CLOAK_CONFIG_DIR` to use another directory
(`$XDG_CONFIG_HOME/cloak` is used if set).

You can set up several providers at once. Every provider with credentials
joins the pool.

### IVPN

1. Log in at <https://www.ivpn.net/> and open **Account → WireGuard**.
2. Use the **WireGuard configuration file generator**: generate a key there,
   or add your own public key. Then download a config (any server).
3. Copy three values from the config's `[Interface]` section:

```sh
# ~/.config/cloak/ivpn.env
IVPN_PRIVATE_KEY   = <PrivateKey>
IVPN_PRESHARED_KEY = <PresharedKey>
IVPN_ADDRESS       = <Address, without the /32>
```

The preshared key is required. IVPN's servers pair every key with a
quantum-resistant preshared key, and without it the handshake fails ("the
server answered the handshake but its reply did not verify").

One key works on every IVPN server. cloak downloads IVPN's public server list
itself.

Optional settings:

```sh
IVPN_MULTIHOP = 1          # route through two servers in different countries
IVPN_ENTRY_COUNTRY = US    # ...entering in these countries
IVPN_COUNTRY = CH          # only these (exit) countries
IVPN_PORT = 443            # UDP port: 53, 80, 443, 2049 (default), ...
```

With multi-hop, cloak builds every possible entry → exit pair across
countries: about 7,000 routes, each a separate endpoint.

### Proton VPN

1. Go to <https://account.protonvpn.com/downloads> → **WireGuard
   configuration**.
2. Create a config for any server: the key in it works on all of them.
3. Copy the `PrivateKey`:

```sh
# ~/.config/cloak/proton.env
PROTON_PRIVATE_KEY = <PrivateKey>
PROTON_ADDRESS     = 10.2.0.2      # the config's Address; almost always this
```

The same key works on every Proton server, so cloak builds endpoints for all of
them from a server list. That list comes from the community-maintained
[gluetun-servers](https://github.com/qdm12/gluetun-servers) project because
Proton's own API needs a login. If you'd rather use only configs you
downloaded, set `PROTON_CONFIG_DIR` to a directory of `.conf` files instead.

Optional settings:

```sh
PROTON_SECURE_CORE = 1   # enter via Switzerland/Iceland/Sweden, exit elsewhere
PROTON_COUNTRY = SE      # only these exit countries
PROTON_FREE_ONLY = 1     # only free-plan servers
```

### Other providers

Mullvad, NordVPN, Surfshark, Windscribe, AirVPN, OVPN, AzireVPN and PIA are
built in. Each has its own `*_PRIVATE_KEY`/`*_ADDRESS` style variables (PIA
takes `PIA_USER`/`PIA_PASS`). Step-by-step instructions for each are in
[docs/providers.md](docs/providers.md). Note that apart from IVPN and Proton,
these were built from the providers' documentation and haven't been tried with
real accounts. Reports are welcome.

### Any WireGuard config

Any `wg-quick` config file works, from any provider or your own server:

```sh
cloak-curl --wg-config ~/vpn/server.conf https://example.com
cloak-curl --wg-config torguard=~/vpn/torguard/ https://example.com   # a directory, labelled
```

Each file is one endpoint. It needs a `DNS =` line, which cloak uses to look up
names inside the tunnel.

### Check your setup

```sh
cloak-curl --list-endpoints | head        # provider, country, name, server
cloak-curl https://ipinfo.io/json         # should show a VPN address
```

## cloak-curl

A `curl` for the VPN pool. It supports the options people use most, and
follows curl's behaviour and exit codes:

```sh
cloak-curl https://ipinfo.io/ip                          # GET to stdout
cloak-curl -sS -L -o page.html https://example.com       # follow redirects, save
cloak-curl -i -H 'Accept: application/json' https://api.example.com/items
cloak-curl -X PUT --json '{"name":"x"}' https://api.example.com/items/1
cloak-curl -d @form.txt -u user:pass https://example.com/login
cloak-curl -v https://example.com    # also shows which VPN endpoint was used
```

Supported: `-X`, `-H`, `-d`/`--data-binary`/`--data-raw`/`--json` (with
`@file` and `@-`), `-o`, `-i`, `-I`, `-L`/`--max-redirs`, `-s`/`-S`, `-v`,
`-f`, `-m`, `--connect-timeout`, `-A`, `-u`, `-k` and `--compressed`. Responses
are decompressed automatically (gzip, brotli, deflate, zstd).

Each URL is fetched on its own new connection, so with several URLs each goes
through the next endpoint:

```sh
cloak-curl https://ipinfo.io/country https://ipinfo.io/country https://ipinfo.io/country
# NL
# SG
# FI
```

All VPN options are under `cloak-curl --help`. They're the same for
`cloak-tunnel`, and listed under [Choosing servers](#choosing-servers).

## cloak-tunnel

### run: any program through the VPN

```sh
cloak-tunnel run -- curl https://ipinfo.io/ip
cloak-tunnel run --country ch -- git push
cloak-tunnel run -- bash        # a shell where everything is on the VPN
```

Linux only. The program runs in its own network namespace, where the only route out is
cloak. Every TCP connection it makes, from it or any child process, goes
through the pool, and each connection gets an endpoint from the strategy as
usual.

- **Nothing leaks, by construction.** There's no other network inside the
  namespace. If cloak stops, the program is simply offline.
- **DNS is answered locally** with placeholder addresses. The real lookup
  happens inside the VPN, by name, when the connection opens. So strategies see
  host names, and `--sticky` works per site.
- **No root needed.** It uses an unprivileged user namespace. The program runs
  as you and sees your files as usual.
- **Exit codes** are the program's own: 127 if it couldn't be started, 128+N
  if it was killed by signal N.

Some programs keep a single instance: Firefox, Chrome, VS Code, many chat
apps. If one is already running, starting another just hands the job to the
running copy, which is *not* on the VPN. cloak warns when a program exits
immediately without making a connection. Start such apps with their own
profile; for Firefox, see the next section.

### Firefox

[`contrib/cloak-firefox`](contrib/cloak-firefox) starts a throwaway, isolated
Firefox through the VPN. It runs alongside your normal Firefox without touching
it.

```sh
cp contrib/cloak-firefox ~/.local/bin/
cloak-firefox                              # or: cloak-firefox https://example.com
CLOAK_COUNTRY=ch cloak-firefox             # any cloak option, as an env var
```

What it does:

- **Fresh profile every launch:** no extensions, history, cookies or logins.
  The profile is deleted when Firefox closes.
- **`--no-remote`:** it never hands off to a Firefox that's already running.
- **Private browsing** for the whole session.
- **Fingerprinting resistance** (`privacy.resistFingerprinting`): UTC time
  zone, standard window sizes, a generic user agent.
- **Off:** WebRTC, Firefox's own DNS-over-HTTPS, HTTP/3 (QUIC is UDP, which the
  tunnel doesn't carry), geolocation, telemetry and studies. HTTPS-only mode
  is on.
- **`--sticky 600`:** each site stays on one VPN endpoint for 10 minutes, so
  logins and CDNs don't see a new IP on every request.

The heart of it is just this:

```sh
p=$(mktemp -d)
cloak-tunnel run --sticky 600 -- firefox --no-remote --profile "$p"
rm -rf "$p"
```

### git and ssh

**HTTPS remotes** work with `run`:

```sh
cloak-tunnel run -- git push
```

**SSH remotes**: give the host a `ProxyCommand` in `~/.ssh/config`, and every
`ssh`, `git push` and `git fetch` to it goes through the VPN, from any terminal:

```ssh-config
Host github-vpn
    HostName github.com
    User git
    IdentityFile ~/.ssh/my_key
    IdentitiesOnly yes
    ProxyCommand cloak-tunnel connect %h %p
```

```sh
git clone git@github-vpn:owner/repo.git
ssh -T github-vpn
```

`IdentitiesOnly yes` makes ssh offer only that key. Without it, ssh also offers
your other keys and any in your agent, and the server sees all of them.

`ssh` also works inside `cloak-tunnel run`. Files in `/etc/ssh` normally belong
to root, which would appear to be an unknown user inside the namespace. cloak
gives the program its own copy of `/etc/ssh`, so ssh's permission checks pass.

### socks: a local proxy

```sh
cloak-tunnel socks                              # 127.0.0.1:1080
cloak-tunnel socks --listen 127.0.0.1:9050 --auth me:secret
```

Then point any program at it with **remote DNS**, so names are resolved inside
the VPN:

```sh
curl --proxy socks5h://127.0.0.1:1080 https://ipinfo.io/ip
```

In a browser, choose SOCKS v5 and turn on "proxy DNS when using SOCKS v5". The
proxy only listens on localhost unless you tell it otherwise. If you expose it,
set `--auth` (or `CLOAK_SOCKS_AUTH=user:pass`).

### connect: one connection on stdin/stdout

```sh
cloak-tunnel connect example.com 80
```

Opens a single connection through the VPN and relays it over stdin and stdout,
like `nc`. This is what the ssh `ProxyCommand` above uses.

## Choosing servers

These options work the same for `cloak-curl` and every `cloak-tunnel`
command, and each has an environment variable for your `.env` files.

| Option | Env var | Effect |
|---|---|---|
| `--strategy round-robin` | `CLOAK_STRATEGY` | The default. Each new connection uses the next endpoint. |
| `--strategy sequential` | | Stay on one endpoint until it fails, then move to the next. |
| `--strategy random` | | A uniformly random endpoint per connection. |
| `--strategy provider-weighted` | | Pick a provider first (evenly, or by `--provider-weight ivpn=2,proton=1`), then a random endpoint within it, so a provider with 7,000 routes doesn't swamp one with 40. |
| `--sticky SECONDS` | `CLOAK_STICKY` | Keep each destination host on the same endpoint while it's used within this many seconds. Good for browsers and logins. |
| `--country us,ch` | `CLOAK_COUNTRY` | Only endpoints whose traffic *exits* in these countries, across all providers. |
| `--no-shuffle` | | Keep servers in the provider's listing order (they're shuffled by default). |
| `--list-endpoints` | | Print the endpoints that would be used, and exit. |

Each provider also has its own filters (`--ivpn-country`,
`--proton-secure-core`, `--mullvad-owned-only`, …). See `--help`.

Country codes are two-letter ISO 3166 codes, in any case (`uk` is accepted
for `gb`). With `--country` set, endpoints of unknown country (plain `--wg-config`
files) are left out. An unknown code gets an error listing the countries
available.

## When something fails

cloak keeps two kinds of failure apart: **the VPN** being broken, and
**the destination** being broken. Only the first moves on to another server.

| What happened | cloak-curl says | Exit | Server benched? |
|---|---|---|---|
| No endpoint completed a handshake or passed traffic | `VPN problem: no working VPN tunnel could be established` | 97 | yes, each failed one for 5 min |
| The name doesn't exist (NXDOMAIN or no address) | `could not resolve host: the name doesn't exist` | 6 | no |
| The destination refused the connection | `the destination refused the connection (the VPN is working)` | 7 | no |
| The destination never answered, but the tunnel did | `the destination did not respond (the VPN is working)` | 28 | no |

How it tells:

- Names are looked up with a DNS query to the VPN's resolver through the
  tunnel, and the answer code is kept. NXDOMAIN means the name doesn't exist;
  no answer at all means the tunnel is dead.
- If the resolver itself reports an error (SERVFAIL), one other endpoint gets a
  try before the name is blamed.
- When a connection times out, cloak checks whether the tunnel still carries
  traffic, by asking the VPN's resolver something. If it does, the destination
  is the one not answering.
- A name that turned out not to exist is remembered for a minute, so retries
  don't hammer every server.

Run with `-v` (or `RUST_LOG=cloak_reqwest=debug`) to see each decision, with
the endpoint involved. Some handshake errors are specific:

- **"no WireGuard handshake reply"**: wrong key or address for that provider,
  or UDP to the server is blocked on your network. Try another `*_PORT`.
- **"the server answered the handshake but its reply did not verify"**: a
  preshared key is missing or wrong (IVPN needs one).

## Using the library

```sh
cargo add cloak-reqwest
cargo add tokio --features full
```

```rust
use cloak_reqwest::Client;
use cloak_reqwest::provider::{Ivpn, Proton, ProviderExt};
use cloak_reqwest::strategy::{RoundRobin, Sticky};
use std::time::Duration;

let client = Client::builder()
    .provider(
        Ivpn::new(&ivpn_key, &ivpn_address)?
            .preshared_key(&ivpn_psk)?
            .multihop()
            .shuffled(),
    )
    .provider(Proton::new().key(&proton_key, "10.2.0.2")?.secure_core())
    .countries(["ch", "se"])
    .strategy(Sticky::new(RoundRobin::default(), Duration::from_secs(600)))
    .build()
    .await?;

// `Client` derefs to `reqwest::Client`.
let body = client.get("https://example.com").send().await?.text().await?;
```

`reqwest` keeps connections alive and reuses them, so several requests to the
same host can share one endpoint. To force a new connection (and pick) per
request, use `.reqwest(|b| b.pool_max_idle_per_host(0))`.

**Strategies** implement one method. Any `Fn(&Selection) -> usize` closure is
a strategy too:

```rust
use cloak_reqwest::strategy::{Outcome, Selection, Strategy};

struct PreferSwitzerland;

impl Strategy for PreferSwitzerland {
    fn select(&self, s: &Selection<'_>) -> usize {
        // s.host, s.port and s.attempt (0, then 1, 2… after tunnel failures)
        // are available too.
        s.endpoints
            .iter()
            .position(|e| e.country.as_deref() == Some("CH"))
            .unwrap_or(0)
    }

    // Optional feedback: Connected, TunnelFailed or TargetFailed.
    fn report(&self, _endpoints: &[cloak_reqwest::Endpoint], _index: usize, _outcome: Outcome) {}
}
```

Built in: `RoundRobin`, `Sequential`, `Random`, `ProviderWeighted` and
`Sticky<S>`, which wraps any other strategy.

**Below HTTP**, `ClientBuilder::build_connector()` gives a `Connector`:
`connector.connect(host, port)` opens a raw TCP stream through the pool, and
`connector.serve_socks(addr, auth)` runs a SOCKS5 server. A `Provider` is any
type that returns a list of `Endpoint`s, so you can add your own.

Builder settings: `handshake_timeout` (5 s), `connect_timeout` (15 s),
`max_attempts` (5) and `cooldown` (5 min).

## Python

```sh
pip install cloak-requests
```

```python
import cloak

cloak.get("https://ipinfo.io/ip").text          # like requests.get, through the VPN

vpn = cloak.Session(country="ch", sticky=600)    # same options and .env files as the CLI tools
vpn.post("https://httpbin.org/post", json={"a": 1})
await vpn.aget("https://example.com")            # asyncio

session = cloak.mount(requests.Session())        # existing requests code, through the VPN

with vpn.proxy() as url:                         # a local SOCKS5 proxy for httpx, aiohttp, …
    httpx.get("https://example.com", proxy=url)
```

The Rust core is compiled in, so the VPN errors are the same classified ones:
`cloak.VpnError`, `cloak.NameNotFound`, `cloak.ConnectionRefused`,
`cloak.DestinationTimeout`. See the [Python README](crates/cloak-py/README.md)
for the full API.

## Limitations

- **TCP only.** UDP, apart from DNS, isn't carried: no QUIC/HTTP3, WebRTC,
  games or VoIP. Neither is ICMP, so `ping` doesn't work.
- **`run` can't reach your own machine or LAN.** Inside the namespace,
  `localhost` is the namespace's own, and everything else goes through the
  VPN.
- **`cloak-tunnel` is Linux only.**
- **IPv4 or IPv6 per tunnel** follows the address your provider assigned. Most
  hand out IPv4 only, so IPv6-only sites won't work through them.
- **A VPN hides your IP, not your identity.** Cookies, logins, browser
  fingerprints and your own habits still identify you. Use a separate browser
  profile and accounts where it matters.

## Development

```sh
cargo test --workspace --exclude cloak-py
cargo clippy --workspace --all-targets --all-features
cargo test -p cloak-reqwest -- --ignored   # checks every provider's live server list
```

The tests don't need any VPN account. They run against fake WireGuard servers
on localhost, built from the same boringtun and smoltcp. These fake servers
include a DNS resolver and failure modes: a name that doesn't exist, a failing
resolver, a refused port, a tunnel that goes silent. The `cloak-tunnel` tests
create real network namespaces, so they need unprivileged user namespaces.

### Releasing

Releases are published by GitHub Actions with trusted publishing, so no API
token is stored anywhere: to crates.io by
[`publish.yml`](.github/workflows/publish.yml), and to PyPI by
[`python.yml`](.github/workflows/python.yml), which builds wheels for Linux,
macOS and Windows. `python.yml` also builds and tests the wheels on every push
to `main`. To release:

1. Bump `version` in the root `Cargo.toml` (both `[workspace.package]` and the
   `cloak-reqwest` dependency), and commit.
2. Tag the commit and push the tag: `git tag v0.2.0 && git push origin v0.2.0`.

Both workflows check that the tag matches the version. Then the crates are
published in dependency order, and the wheels go to PyPI.

## License

[MIT](LICENSE): use it for anything, including commercially. Just keep the
license notice with copies of the code.

The one exception is `crates/cloak-reqwest/src/provider/pia_ca.rsa.4096.crt`,
Private Internet Access's public CA certificate, which is included so PIA's
key registration can be checked. It's PIA's, also published under the MIT license, in
[pia-foss/manual-connections](https://github.com/pia-foss/manual-connections).
