# cloak

[![cloak: every site, a different exit](site/hero.png)](https://cloak-rs.com/)

[![Website](https://img.shields.io/badge/website-cloak--rs.com-7c5cff)](https://cloak-rs.com/)
[![crates.io](https://img.shields.io/crates/v/cloak-cli.svg?label=cloak-cli)](https://crates.io/crates/cloak-cli)
[![PyPI](https://img.shields.io/pypi/v/cloak-requests.svg?label=cloak-requests)](https://pypi.org/project/cloak-requests/)
[![CI](https://github.com/super-msv/cloak-rs/actions/workflows/ci.yml/badge.svg)](https://github.com/super-msv/cloak-rs/actions/workflows/ci.yml)
[![Stable release](https://img.shields.io/github/v/release/super-msv/cloak-rs?label=stable&color=4f7cff)](https://github.com/super-msv/cloak-rs/releases/latest)
[![Nightly build](https://img.shields.io/github/release-date-pre/super-msv/cloak-rs?label=nightly&color=a855f7)](https://github.com/super-msv/cloak-rs/releases/tag/nightly)

Send your traffic through a pool of VPN servers, a different one for each new
connection.

cloak takes WireGuard credentials for one or more VPN providers, loads every
server they offer, and picks one for each new TCP connection with a strategy
you choose: round robin, sequential, random, weighted by provider, or your own.
The libraries, `cloak-curl` and `cloak-tunnel` run entirely in userspace: no
root, no network interface to set up, and the rest of your machine is
untouched. When you want the whole machine covered, `cloak-vpn` does it
system-wide, with rules per host, program and user, ad and tracker blocking,
a kill switch and a live monitor.

It also sends files and chat between two people, end to end encrypted:
`cloak send` with a short code like `7-otter-tulip`, `cloak chat`, and
contacts you pair with once, who can receive while they're offline
(`cloak-send`).

| Crate | What it is |
|---|---|
| [`cloak-cli`](crates/cloak-cli) | `cloak`: every tool below behind one command |
| [`cloak-curl`](crates/cloak-curl) | A `curl`-like command line tool |
| [`cloak-tunnel`](crates/cloak-tunnel) | Runs *any* program through the pool (Firefox, `git`, `ssh`, …), or serves it as a SOCKS5 proxy, optionally blocking ads |
| [`cloak-vpn`](crates/cloak-vpn) | The whole system through the pool: per-host/program/user rules, ad, tracker and malware blocking, pause and switch countries on the fly, a live monitor |
| [`cloak-send`](crates/cloak-send) | End-to-end encrypted file transfer, chat and messages: `cloak send`, `receive`, `chat`, `pair`, `message`, with codes or contacts, live or offline through a mailbox; the relay (`cloak relay`) and a Rust library |
| [`cloak-reqwest`](crates/cloak-reqwest) | Rust library: a [`reqwest`](https://docs.rs/reqwest) client whose connections go through the VPN pool |
| [`cloak-requests` on PyPI](crates/cloak-py) | Python bindings: `import cloak`, like `requests`, plus `cloak.send`, `receive`, `Chat`, `message` and `inbox` |
| [`cloak-policy`](crates/cloak-policy), [`cloak-netstack`](crates/cloak-netstack) | Building blocks: rules and blocklists; the userspace TCP/IP stack behind `run` and `cloak-vpn` |
| [`relay-worker`](relay-worker) | The hosted relay at `relay.cloak-rs.com` for `cloak-send`, a Rust Cloudflare Worker (not published as a crate) |

Built-in providers: **IVPN** (including every multi-hop route), **Proton VPN**
(including Secure Core), **Mullvad**, **NordVPN**, **Surfshark**,
**Windscribe**, **AirVPN**, **OVPN**, **AzireVPN** and **Private Internet
Access**. Any other VPN that gives you plain WireGuard config files works through
`--wg-config`. See [docs/providers.md](docs/providers.md) for all 60 VPNs on
Techlore's chart and how to set each one up.

## Contents

- [How it works](#how-it-works)
- [Download](#download)
- [Install with Cargo](#install-with-cargo)
- [Setting up credentials](#setting-up-credentials)
  - [cloak doctor: a leak test](#cloak-doctor-a-leak-test)
- [cloak: one command](#cloak-one-command)
- [cloak-curl](#cloak-curl)
  - [Looking like a browser](#looking-like-a-browser)
- [cloak-tunnel](#cloak-tunnel)
  - [run: any program through the VPN](#run-any-program-through-the-vpn)
  - [Firefox](#firefox)
  - [git and ssh](#git-and-ssh)
  - [socks: a local proxy](#socks-a-local-proxy)
  - [connect: one connection on stdin/stdout](#connect-one-connection-on-stdinstdout)
  - [Blocking ads and trackers](#blocking-ads-and-trackers)
- [cloak-vpn: the whole system](#cloak-vpn-the-whole-system)
  - [Rules](#rules)
  - [Blocking](#blocking)
  - [Changing things while it runs](#changing-things-while-it-runs)
  - [monitor](#monitor)
  - [How cloak-vpn works](#how-cloak-vpn-works)
- [Send files and chat, end to end encrypted](#send-files-and-chat-end-to-end-encrypted)
  - [The desktop app](#the-desktop-app)
- [Choosing servers](#choosing-servers)
  - [Multihop across providers](#multihop-across-providers)
  - [Networks that block VPNs](#networks-that-block-vpns)
- [Tor](#tor)
- [When something fails](#when-something-fails)
- [Using the library](#using-the-library)
- [Python](#python)
- [Limitations](#limitations)
- [Development](#development)

## How it works

Each VPN server is an *endpoint*: a WireGuard peer plus your key. When a
program opens a connection, cloak picks an endpoint: the one this site has
been using if it has used one in the last 20 minutes, else the strategy's
next pick. cloak then starts a WireGuard tunnel to that server if one isn't
already running, and opens the TCP connection inside it.

- **One exit per site.** A site (`example.com` with all its subdomains) sees
  one address for as long as you keep using it, as it would from anyone
  else; different sites see different addresses, so they can't link your
  visits to each other by IP. Changing exit on every connection
  (`--sticky 0`) stands out instead: one visitor from many addresses at
  once is rare, and easy to spot.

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

## Download

Ready-to-run `cloak` for each system, in two channels:

- **Stable**: releases cut from time to time, after testing.
- **Nightly**: built from every change, for the newest features and fixes;
  it may break.

| | Stable | Nightly |
|---|---|---|
| Windows x86_64 | [![Windows x86_64](https://img.shields.io/badge/Windows-x86__64-4f7cff?logo=windows&logoColor=white)](https://github.com/super-msv/cloak-rs/releases/latest/download/cloak-windows-x86_64.zip) | [![Windows x86_64](https://img.shields.io/badge/Windows-x86__64-a855f7?logo=windows&logoColor=white)](https://github.com/super-msv/cloak-rs/releases/download/nightly/cloak-windows-x86_64.zip) |
| macOS Apple silicon | [![macOS Apple%20silicon](https://img.shields.io/badge/macOS-Apple%20silicon-4f7cff?logo=apple&logoColor=white)](https://github.com/super-msv/cloak-rs/releases/latest/download/cloak-macos-arm64.tar.gz) | [![macOS Apple%20silicon](https://img.shields.io/badge/macOS-Apple%20silicon-a855f7?logo=apple&logoColor=white)](https://github.com/super-msv/cloak-rs/releases/download/nightly/cloak-macos-arm64.tar.gz) |
| macOS Intel | [![macOS Intel](https://img.shields.io/badge/macOS-Intel-4f7cff?logo=apple&logoColor=white)](https://github.com/super-msv/cloak-rs/releases/latest/download/cloak-macos-x86_64.tar.gz) | [![macOS Intel](https://img.shields.io/badge/macOS-Intel-a855f7?logo=apple&logoColor=white)](https://github.com/super-msv/cloak-rs/releases/download/nightly/cloak-macos-x86_64.tar.gz) |
| Linux x86_64 | [![Linux x86_64](https://img.shields.io/badge/Linux-x86__64-4f7cff?logo=linux&logoColor=white)](https://github.com/super-msv/cloak-rs/releases/latest/download/cloak-linux-x86_64.tar.gz) | [![Linux x86_64](https://img.shields.io/badge/Linux-x86__64-a855f7?logo=linux&logoColor=white)](https://github.com/super-msv/cloak-rs/releases/download/nightly/cloak-linux-x86_64.tar.gz) |
| Linux arm64 | [![Linux arm64](https://img.shields.io/badge/Linux-arm64-4f7cff?logo=linux&logoColor=white)](https://github.com/super-msv/cloak-rs/releases/latest/download/cloak-linux-arm64.tar.gz) | [![Linux arm64](https://img.shields.io/badge/Linux-arm64-a855f7?logo=linux&logoColor=white)](https://github.com/super-msv/cloak-rs/releases/download/nightly/cloak-linux-arm64.tar.gz) |

Each archive holds the `cloak` program (plus `wintun.dll`, the WireGuard
project's signed network driver, on Windows), with a `.sha256` file next to
it on the release page ([how to check a download](#check-a-download)).
Unpack it somewhere on your `PATH`.

- **macOS**: the binaries aren't notarized yet, so remove the download
  quarantine once: `xattr -d com.apple.quarantine cloak`.
- **Windows**: keep `wintun.dll` next to `cloak.exe`. SmartScreen may warn
  about an unknown publisher (More info, then Run anyway). `cloak up` needs
  an Administrator terminal.

`cloak --version` says which channel a binary is from. Then run
`cloak setup` (next section).

### Check a download

Every file on a release page, the desktop installers included, is built by
[`release.yml`](.github/workflows/release.yml) on GitHub's runners, which
records a signed build provenance attestation for it: which repository,
workflow and commit it was built from. With the
[GitHub CLI](https://cli.github.com/):

```sh
gh attestation verify cloak-linux-x86_64.tar.gz --repo super-msv/cloak-rs
```

Each release also has `SHA256SUMS`, the checksums of all its files. Check
the files you downloaded against it (macOS: `shasum -a 256 -c`):

```sh
sha256sum --ignore-missing -c SHA256SUMS
```

`SHA256SUMS` itself is signed with [Sigstore](https://www.sigstore.dev/),
without a long-lived key: the signature in `SHA256SUMS.sigstore.json` names
the workflow that made it. With [cosign](https://docs.sigstore.dev/cosign/system_config/installation/):

```sh
cosign verify-blob SHA256SUMS --bundle SHA256SUMS.sigstore.json \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity-regexp '^https://github\.com/super-msv/cloak-rs/\.github/workflows/release\.yml@refs/(tags/v.*|heads/main)$'
```

Release builds aim to be reproducible: `--locked` dependencies,
build paths replaced by fixed ones (`/build`, `/cargo`), no symbols, no
incremental state, and archive times taken from the commit.

## Install with Cargo

With a Rust toolchain ([rustup](https://rustup.rs/), Rust 1.98 or newer),
CMake and Clang (and NASM on Windows), which build BoringSSL for
[browser impersonation](#looking-like-a-browser):

```sh
cargo install cloak-cli
```

Without those tools, `cargo install cloak-cli --no-default-features` builds
everything except impersonation.

This puts `cloak` in `~/.cargo/bin`, which rustup adds to your `PATH`. Run the
same command again to upgrade. Each tool is also its own crate and command, if
you'd rather have just one: `cargo install cloak-curl` (or `cloak-tunnel`,
`cloak-vpn`).

`cloak-vpn` starts as root, so install it where root finds it:
`sudo cargo install --root /usr/local cloak-cli` (or `cloak-vpn`).

To use the library in your own project:

```sh
cargo add cloak-reqwest      # Rust (add `-F impersonate` for browser clients)
pip install cloak-requests   # Python (pre-built wheels; no Rust needed)
```

The library, `cloak-curl` and `cloak-tunnel socks`/`connect` work anywhere
Rust and reqwest do. `cloak-vpn` runs on Linux, macOS and Windows.
`cloak-tunnel run` is Linux only: it needs unprivileged user namespaces,
which most distributions enable. On macOS and Windows, `cloak up` with a
`programs` rule does the same job for one program.

To build from source instead:

```sh
git clone https://github.com/super-msv/cloak-rs
cd cloak-rs
cargo install --path crates/cloak-cli      # or crates/cloak-curl, …
```

## Setting up credentials

The easy way:

```sh
cloak setup          # for cloak curl, run and socks
sudo cloak setup     # for the system-wide VPN (Windows: an Administrator terminal)
```

It asks which VPN you have and says where to download its WireGuard file, then
takes the file when you drag it into the terminal (or the values pasted by
hand). It saves them encrypted, then tests a request through the VPN.

Everything sensitive cloak keeps is encrypted on disk: VPN credentials and
WireGuard configs, and your identity, contacts and groups for `cloak send`.
As in Signal Desktop, one random key encrypts them all (XChaCha20-Poly1305),
and your system keeps the key: the Secret Service on Linux (GNOME Keyring,
KWallet), the Keychain on macOS, the Credential Manager on Windows. Where
there's none, as on most servers, the key is a file next to them that only
you can read (`CLOAK_KEYCHAIN=off` asks for that anyway). `cloak vault` says
where the key is and which files are encrypted, and `cloak vault edit FILE`
changes one in your editor. When the desktop app starts the system-wide VPN,
which runs as root and can't open your keychain, it hands the VPN the key
through a pipe, never on disk or in the process list. (cloak before 0.7 can't read
the encrypted files: update every cloak tool you use together.)

By hand: every option can be given as a flag or an environment variable. Each
tool also reads `~/.config/cloak/*.env` (`%APPDATA%\cloak` on Windows) at
startup, so credentials stay out of your shell history and work in any shell.
The system-wide VPN reads them from `/etc/cloak` (`%ProgramData%\cloak` on
Windows). Values from the environment or flags win over the files.

```sh
mkdir -p ~/.config/cloak
$EDITOR ~/.config/cloak/ivpn.env   # encrypted the next time cloak runs
cloak vault edit ivpn.env          # to change it after that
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

### cloak doctor: a leak test

```console
$ cloak doctor
ok    System VPN: running; connections no rule matches go to `vpn`
ok    Kill switch: on, so nothing gets out around the VPN if it stops
ok    Address through the VPN: sites see 203.0.113.45
ok    DNS for cloak curl, run and socks: looked up by Example Hosting AB (Sweden) (these should be your VPN's)
ok    System DNS: goes to the system VPN (10.89.0.1), which looks names up through the VPN
ok    DNS for other programs: looked up by Example Hosting AB (Sweden) (these should be your VPN's)
ok    IPv6: blocked; a test connection outside the tunnel didn't get out (no answer)
ok    Settings: encrypted, with the key in your system's keychain
ok    Settings: only you can read them
ok    Versions: every cloak program found is 0.7.0, like this one
```

Each line is `ok`, `warn` or `fail`; the exit status is 1 if any check
failed, and `--json` gives the same as JSON. It checks:

- **Your address** as sites see it through the VPN (from api.ipify.org).
  `--compare-direct` also fetches it directly, without the VPN, to make sure
  they differ and to name your own internet provider; that is the only time
  it reveals your real address to anyone.
- **DNS**: a random name under bash.ws (a DNS leak echo, no account) is
  looked up through the VPN, and the echo says which DNS servers asked for
  it. They should be your VPN's; with `--compare-direct`, one from your own
  provider is a fail. With the system VPN up, it also checks that the
  system's DNS points at cloak, and repeats the test through the system's
  own resolver (only when cloak-vpn would carry it into the VPN).
- **IPv6**, with the system VPN up: whether cloak-vpn blocks it or has the
  kill switch on, and one IPv6 connection outside the tunnel, which should
  not get out.
- **The system VPN**: running, not paused, its kill switch on.
- **Your settings**: encrypted, the key in the keychain (not a file next to
  them), nobody else able to read them.
- **Versions**: other cloak programs on your PATH, and the running
  cloak-vpn, should match this one.

Parts of cloak that aren't installed or set up are skipped or reported as
such. The desktop app runs the same checks with System VPN → Check for
leaks. Like every cloak command, it fetches your VPN provider's public server
list first.

## cloak: one command

`cloak` puts every tool behind one command, so there's only one to remember:

| `cloak …` | is |
|---|---|
| `cloak curl https://example.com` | `cloak-curl https://example.com` |
| `cloak run -- firefox`, `cloak socks`, `cloak connect HOST PORT` | `cloak-tunnel run …`, `socks`, `connect` |
| `cloak up`, `status`, `monitor`, `set --country ch`, `pause`, `block`, … | `cloak-vpn up`, … |
| `cloak send`, `receive`, `chat`, `relay` | [end-to-end encrypted transfers and chat](#send-files-and-chat-end-to-end-encrypted) |
| `cloak tunnel …`, `cloak vpn …` | the full `cloak-tunnel` / `cloak-vpn` command lines |
| `cloak doctor` | [a leak test](#cloak-doctor-a-leak-test) |

The rest of this README uses the individual names; `cloak` takes the same
options.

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

Each URL is fetched on its own new connection. URLs on the same site share
an endpoint (see [Choosing servers](#choosing-servers)); with `--sticky 0`
each goes through the next one:

```sh
cloak-curl --sticky 0 https://ipinfo.io/country https://ipinfo.io/country https://ipinfo.io/country
# NL
# SG
# FI
```

All VPN options are under `cloak-curl --help`. They're the same for
`cloak-tunnel`, and listed under [Choosing servers](#choosing-servers).

### Looking like a browser

A VPN hides your address, but the way a program opens a TLS connection is a
fingerprint of its own (JA3/JA4): a site can tell "a Rust tool, behind a
VPN" from "a browser", and that narrows down who you are. So `cloak-curl`
looks like Chrome by default: the same TLS handshake (cipher suites,
extensions, GREASE, post-quantum key share), the same HTTP/2 settings and
the same request headers, User-Agent included.

```sh
cloak-curl https://example.com                         # Chrome on Windows
cloak-curl --impersonate firefox https://example.com   # Firefox on Windows
cloak-curl --impersonate none https://example.com      # a plain Rust client
```

`CLOAK_IMPERSONATE` sets the default (also in `~/.config/cloak/*.env`);
`-A` still sets the User-Agent. Firefox's handshake is Firefox 161's. Chrome's
is Chrome 149's (JA4 `t13d1516h2_8daaf6152771_d8a2da3f94cd`, as sent by every
Chrome from 133 to 149): Chrome 158 adds ML-DSA signature algorithms and the
trust_anchors extension, which the BoringSSL built in can't send yet. Builds
without the `impersonate` feature only offer `none`. The Python package
does the same (`impersonate=`).

## cloak-tunnel

### run: any program through the VPN

```sh
cloak-tunnel run -- curl https://ipinfo.io/ip
cloak-tunnel run --country ch -- git push
cloak-tunnel run -- bash        # a shell where everything is on the VPN
```

Linux only. The program runs in its own network namespace, where the only route out is
cloak. Every TCP connection it makes, from it or any child process, goes
through the pool, and each site gets its endpoint as usual.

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
- **`--sticky 600`:** each site stays on one VPN endpoint until it's been
  idle for 10 minutes (the default is 20), so logins and CDNs don't see a
  new IP on every request.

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

### Blocking ads and trackers

`run` can block lookups of ad, tracker and malware domains, and anything else
on a blocklist, the way Pi-hole and NextDNS do. A blocked name looks like it
doesn't exist:

```sh
cloak-tunnel run --block default -- firefox --no-remote -P cloak
cloak-tunnel run --block ads,gafam --allow-host youtube.com -- some-app
cloak-tunnel run --block-host '*.tiktok.com' --direct-host my-nas.lan -- app
```

| Option | Env var | Effect |
|---|---|---|
| `--block LISTS` | `CLOAK_BLOCK` | Blocklists: `default` (ads, trackers, malware), any preset below, a URL or a file |
| `--block-host HOSTS` | `CLOAK_BLOCK_HOST` | Also block these hosts |
| `--allow-host HOSTS` | `CLOAK_ALLOW_HOST` | Never block these, whatever the lists say |
| `--direct-host HOSTS` | `CLOAK_DIRECT_HOST` | Connect to these directly, not through the VPN (they see your real address) |
| `--list-blocklists` | | Show the presets |

Lists are downloaded *through the VPN* and cached for a day in
`~/.cache/cloak/blocklists`. Host patterns: `example.com` covers it and its
subdomains, `=example.com` only that name, and `*` is a wildcard
(`telemetry.*`). The presets are in [Blocking](#blocking).

## cloak-vpn: the whole system

`cloak-vpn` puts the whole machine behind the pool: every program, every user,
every new connection through a different VPN server, with no setup in each
program. It's a daemon you start once:

```sh
sudo cloak-vpn up        # runs in the background; logs in /run/cloak-vpn/log
cloak-vpn status
cloak-vpn monitor        # watch every connection live
sudo cloak-vpn down      # back to normal
```

On Windows, run the same commands without `sudo` from an Administrator
terminal; settings and credentials live in `%ProgramData%\cloak` instead of
`/etc/cloak`. cloak-vpn makes that folder (and its `state`, `run` and `cache`
folders) changeable only by administrators, and refuses to start if anything
in it belongs to someone else. On macOS the paths are as on Linux, with logs in
`/var/run/cloak-vpn/log`.

Out of the box, with no configuration file, everything goes through the VPN
(with the credentials from `/etc/cloak/*.env`, written as for the other
tools), and ads, trackers and malware are blocked. A kill switch blocks
anything that would leave around the VPN, even if the daemon crashes. DNS is
answered by cloak, so lookups don't leak either. Your local network
(printers, NAS, the router) stays reachable.

Don't want a VPN, just the blocking and the monitor? Use passthrough:

```sh
sudo cloak-vpn up --default direct     # or default = "direct" in the config
```

To start it at boot:

```sh
sudo cloak service install     # starts it now, and at every boot
sudo cloak service uninstall   # stops that
```

This registers the `cloak` program you run it from (keep it where it is)
with the system's service manager: a systemd unit on Linux, a launchd daemon
on macOS, a Windows service on Windows (from an Administrator terminal, no
`sudo`). On Windows it first copies `cloak.exe` and `wintun.dll` to
`%ProgramFiles%\cloak`, where only administrators can change them, and
registers that copy; run `cloak service install` again after updating. On Linux, [`contrib/cloak-vpn.service`](contrib/cloak-vpn.service)
is a unit to adapt by hand if you prefer.

The settings live in `/etc/cloak/vpn.toml`. `cloak-vpn config-example` prints
a commented one; `cloak-vpn check` validates yours; `cloak-vpn reload` applies
changes. A taste:

```toml
default = "vpn"            # where unmatched connections go: a profile, "direct" or "block"
kill_switch = true
control_group = "wheel"    # these users may run monitor, pause, set… without sudo

[block]
lists = ["ads", "threats", "gafam"]
allow = ["youtube.com"]

[profiles.vpn]             # profiles take the tools' options, minus the dashes
strategy = "random"

[profiles.swiss]
country = ["ch"]
sticky = 600

[[rule]]
programs = ["firefox"]
route = "swiss"

[[rule]]
name = "games"
programs = ["steam"]
route = "direct"

[[rule]]
hosts = ["mybank.example", "*.lan"]
route = "direct"
```

### Rules

Rules are tried in order; the first one that matches decides where a
connection goes: to a **profile** (a VPN pool with its own options), **direct**
(your own connection) or **block** (refused). Whatever no rule matches goes to
`default`, which is itself a profile, `"direct"` or `"block"`, so you choose
whether the catch-all is VPN, open or closed.

Every condition a rule gives must match; within one, any value may:

| Condition | Matches |
|---|---|
| `hosts` | The name the program looked up: `github.com` (and its subdomains), `=github.com` (only that), `*.github.com`, `telemetry.*` |
| `programs` | The executable: a file name (`firefox`) or a full path (`/opt/app/bin/app`) |
| `users` | User names or uids |
| `units` | The program's systemd unit, wildcards allowed: `docker.service`, `app-firefox-*.scope` |
| `ips` | The destination address, for connections made to an IP rather than a name: `203.0.113.7`, `192.0.2.0/24` |
| `ports` | Destination ports: `22`, `"8000-8100"` |

Rules are checked as the connection is attempted, so a blocked one is refused
outright. `cloak-vpn explain HOST [PORT] [--program NAME] [--uid UID]` says
where a connection would go, and which rule or list sent it there.

### Blocking

Blocking works on lookups: a blocked name looks like it doesn't exist, and so
does every subdomain of it. It's on by default with `ads` and `threats`.

| Preset | Blocks |
|---|---|
| `ads` | Ads, trackers, telemetry, malware ([HaGeZi Pro](https://github.com/hagezi/dns-blocklists)). The recommended start |
| `ads-light`, `ads-strict`, `ads-ultimate` | Smaller and more aggressive versions of it |
| `oisd` | Ads and trackers, tuned for no false positives ([OISD](https://oisd.nl)) |
| `threats` | Malware, phishing, scams, cryptojacking |
| `fake`, `popups` | Fake shops and scams; pop-up ad networks |
| `doh` | Encrypted DNS servers, so apps can't get around the blocking |
| `gambling`, `porn`, `social` | Those kinds of sites |
| `native-apple`, `native-amazon`, `native-windows`, `native-samsung`, `native-xiaomi`, `native-huawei`, `native-tiktok`, `native-lg`, `native-roku` | Each device maker's built-in tracking (`native`: all of them) |
| `google`, `facebook`, `amazon`, `microsoft`, `apple` | That whole company, every service of it ([jmdugan/blocklists](https://github.com/jmdugan/blocklists)). `gafam`: all five |

Any URL of a domain list or hosts file, or a local file, works too. Lists are
downloaded through the VPN, refreshed daily and kept in `/var/cache/cloak`
(`/Library/Application Support/cloak-vpn/cache` on macOS), a folder only root
can use; cloak-vpn refuses one that others could change.

### Changing things while it runs

| Command | Does |
|---|---|
| `cloak-vpn set --country ch` | Exit in Switzerland from now on. Any VPN option works: `--provider mullvad`, `--sticky 0`, `--ivpn-multihop`; `--profile NAME` changes just one profile |
| `cloak-vpn set --route direct` | Change where unmatched connections go |
| `cloak-vpn reset` | Back to the configured settings |
| `cloak-vpn pause [vpn\|blocking\|all] [10m]` | Pause the VPN (connections go out directly) or blocking, for a while or until `resume` |
| `cloak-vpn resume [vpn\|blocking\|all]` | End a pause |
| `cloak-vpn allow example.com [--for 1h]` | A site is broken? Unblock it, for good or for a while |
| `cloak-vpn deny example.com` / `unlist example.com` | Your own denylist |
| `cloak-vpn block on\|off` | Turn blocking on or off |
| `cloak-vpn block add gafam` / `remove gafam` / `refresh` | Change the lists, or fetch them again |
| `cloak-vpn status [--json]` | Profiles, countries, blocking, counters |

Changes made with `set`, `block`, `allow` and `deny` last across restarts
(in `/var/lib/cloak-vpn`); pauses and `allow --for` don't.

### monitor

```sh
cloak-vpn monitor                  # everything
cloak-vpn monitor github ssh       # lines mentioning github or ssh
cloak-vpn monitor 'BLOCKED'        # just what's being blocked
cloak-vpn monitor '!firefox'       # all but firefox
cloak-vpn monitor --json | jq .    # for scripts
```

A live, scrolling list of every connection and blocked lookup: the time, the
program that made it, where it went, which VPN server and country carried it,
or which rule or list blocked it, with the daemon's status and an ASCII cloak
in the corner. Filters work like grep: words match anywhere, `*` is a wildcard,
`!word` hides lines. Press `/` to change the filter live, space to freeze the
view, `c` to clear, `q` to quit. Piped, it prints plain lines instead.

### How cloak-vpn works

- A TUN device (`cloak0`) gets the system's default route through policy
  routing, the way `wg-quick` does it: a routing table of its own, and rules
  that send everything without cloak's firewall mark there. cloak's own
  WireGuard and direct sockets carry the mark, so they go out normally.
- The same userspace TCP/IP stack as `cloak-tunnel run` turns the packets
  into connections. DNS is answered with placeholder addresses, so cloak knows
  the name behind every connection and the VPN's DNS resolves it.
- The program behind each connection comes from `/proc` (only looked up when
  a rule or the monitor needs it).
- An nftables table (`inet cloak_vpn`) is the kill switch: only cloak, the
  local network and loopback get out. IPv6 is refused (cloak carries IPv4), so
  programs fall back to IPv4 instead of leaking.
- DNS goes to cloak through systemd-resolved when it runs, otherwise by
  mounting a new `/etc/resolv.conf` over the old one.
- Everything is recorded in `/run/cloak-vpn/state.json` first, so
  `cloak-vpn down` can undo it even after a crash.

## Send files and chat, end to end encrypted

Send a file, a folder or a pipe to someone with a short code; nothing to sign
up for:

```console
$ cloak send report.pdf
Sending report.pdf (2.4 MB). On the other computer, run:

    cloak receive 7-otter-tulip

$ cloak receive 7-otter-tulip          # on the other computer
Receive report.pdf (2.4 MB)? [Y/n]
Received report.pdf, checksum verified.
```

`cloak send photos/` sends a folder, `pg_dump db | cloak send -` a stream
(`cloak receive CODE > db.sql` on the other side). `cloak chat` starts a chat
the same way: the other person joins with `cloak chat CODE`, and you type
lines to each other until one of you presses Ctrl-D.

- **Only the two of you can read it.** The code becomes a key with SPAKE2 (a
  password-authenticated key exchange, the one magic-wormhole and croc use),
  and a Noise handshake on that key encrypts everything with fresh keys. A
  wrong code fails right away; someone guessing gets one try. Inside, an
  ML-KEM-768 exchange (post-quantum) is mixed into the keys, so a recording
  of the session stays private even from a future quantum computer.
- **Neither of you sees the other's address**, and nor does the relay, when
  you both have a VPN set up: the connection to the relay goes through it.
- **The relay** passes encrypted messages between the two of you, and stores
  nothing except what you leave for an offline contact (below). The default one runs on Cloudflare at `relay.cloak-rs.com`; run
  your own with `cloak relay --listen 0.0.0.0:4000` (behind a TLS proxy for
  `wss://`) and use it with `--relay wss://your.host`.
- Everything arrives in a temporary file and only gets its name once the
  checksum matches; existing files are never overwritten.
- **Interrupted? Send it again.** If the connection drops partway through a
  file, what arrived is kept, and sending and receiving it again into the
  same folder continues where it stopped (when it's the same file: both
  sides check, and the final checksum still covers all of it).

**Contacts: pair once, then no more codes.** `cloak pair` prints a code; the
other person runs `cloak pair CODE`, and each of you saves the other under a
name. After that:

```console
$ cloak send --to sam plans.pdf      # sam runs: cloak receive --from alex
$ cloak chat sam                     # sam runs: cloak chat alex
$ cloak contacts                     # names and safety numbers
```

Pairing swaps long-term keys over the code's encrypted session, so what you
save is the key of whoever typed the code. Both screens show the same safety
number: compare it with them once to rule out anyone in the middle. Later
meetings need both keys to find each other on the relay and to get through
the handshake, so nobody else can join or pose as either of you. Keys live in
`~/.config/cloak/send/` (private files).

**When they're offline.** `cloak send --to sam FILE` goes straight to sam if
they're waiting for it (`cloak receive`), and otherwise leaves it in sam's
mailbox on the relay and returns. Messages work the same way:

```console
$ cloak send --to sam plans.pdf
sam isn't online, so it's waiting in their mailbox (end to end encrypted, kept 7 days) until they run `cloak receive`.
$ cloak message sam "plans are in, call me"          # or: echo ... | cloak msg sam

$ cloak receive                                      # sam, later: from all contacts
alex left you plans.pdf (2.4 MB) 3 h ago. Save it? [Y/n]
Saved plans.pdf from alex, checksum verified.
alex (3 h ago): plans are in, call me
```

`cloak receive --from alex` collects from one contact (then waits for them if
there was nothing), and `cloak send --to sam --wait FILE` waits for sam
instead of leaving it.

**Your other devices.** To be you on a second computer too, link it once:
`cloak devices link` on the one you've been using prints a code, and `cloak
devices link CODE` on the new one copies your identity and contacts over an
end-to-end encrypted session (type that code only on your own device: it
carries your key). Contacts then reach you on either. Messages and files
left while you're away go to every linked device: they stay on the relay
until they expire (7 days) instead of until collected, and each device shows
each one once. Live sends and chats reach whichever device answers first.
Each device leaves your contacts prekeys of its own (below), so what they
leave you stays forward secret on every device.

**Backups.** `cloak backup cloak.backup` writes your identity, contacts,
groups and the rest of `~/.config/cloak/send/` to one file, encrypted with a
passphrase (age's scrypt). `cloak restore cloak.backup` puts it back on a
new or reinstalled computer; over an identity that's already there it asks
for `--force`. Keep the file as safe as the device: with the passphrase, it
is you. Restored on a second computer while the first is still in use, the
two share every key and may read (and delete) what's left for each other:
to be you on two devices, link them instead.

**Disappearing messages.** `cloak contacts timer sam 1d` (or `1h`, `1w`,
`off`; `@team` for a group, or `cloak group timer team 1d`) sets how long
messages last, for both of you: sam sees "alex set messages to disappear
after 1 day", and either of you can change it. Each message disappears that
long after it was sent from the history the desktop app keeps (the `cloak`
command keeps none). It's a courtesy between people who trust each other,
not a defence: it doesn't reach screenshots or copies.

**Groups.** Messages, files and chat with several contacts at once:

```console
$ cloak group new team sam jo        # your contacts
$ cloak msg @team "standup in 5"
$ cloak send notes.pdf --to @team
$ cloak chat @team                   # live, and members who are offline get it later
$ cloak receive                      # jo: alex added you to @team, then what's new
```

You add your own contacts. Members someone else added show as "sam (via
alex)" until you pair with them yourself: you have their key from alex, so
`cloak group show team` marks them until you've compared safety numbers.
Reactions (an emoji on a message, from the desktop app) show up in `cloak
receive` as "sam reacted 👍".
Each member signs what they send, so nobody in the group can pose as
another. `cloak group remove team jo` gives the group new keys: jo can't
read what comes next. `cloak group add`, `cloak group leave` and `cloak
group` (your groups) do what they say. A group invite is taken only from
one of your contacts. Group items stay on the relay for every member until
they expire (7 days), up to 32 MB each, and like all mailboxes a full relay
drops the oldest.

**Sharing a port.** `cloak share 3000` shows someone your dev server (or
SSH, or anything on TCP) without opening it to the internet:

```console
$ cloak share 3000 --to sam          # or without --to: prints a code
$ cloak receive --from alex          # sam: http://localhost:3000 now reaches it
```

They get the same port on their own localhost (or `--port N`). It all goes
through one end-to-end encrypted session, however many connections the
browser opens. Only the port you named is reachable, never anything else on
your machine or network, and with `--to` it keeps running so they can come
back. Give `HOST:PORT` to share something on your LAN.

**Sealing a file.** To send something by email, a USB stick or a cloud
folder instead, seal it:

```console
$ cloak seal taxes.pdf --to sam      # taxes.pdf.age: only sam can open it
$ cloak seal notes.txt --passphrase  # or anyone with the passphrase
$ cloak open taxes.pdf.age           # sam
```

`--to` can be repeated, and `--to me` includes you. Sealed files are standard
[age](https://age-encryption.org) files: a contact's cloak key works as an age
key (yours is shown by `cloak contacts`), so people using the `age` tool can
seal for you and open what you seal for them. Changed files are caught, and
nothing half-opened is left behind. Each identity also has a post-quantum
age key (`age1pq1…`, ML-KEM-768 with X25519, also in `cloak contacts`), and
your contacts learn theirs from their prekeys once you've sent them
something: then `--to` seals with those, safe from a future quantum
computer. When anyone it's for has no known post-quantum key, it's sealed
with X25519 for everyone (age can't mix the two), and `cloak seal` says so.

**Watching.** `cloak receive --watch` stays running and shows messages and
files from your contacts as they arrive: the relay tells it the moment
something lands, so it isn't polling. Add `--notify` for a desktop
notification (it says who from, never what), and `--from sam` to watch one
contact. Files are asked about once (with `--yes`, saved).

**Chat works offline too.** `cloak chat sam` shows what sam left you, then
starts the chat. If sam isn't online, what you type goes to sam's mailbox,
what sam leaves meanwhile (`cloak msg alex ...`) shows up within seconds, and
the chat goes live the moment sam runs `cloak chat alex`.

- Each direction between two contacts has its own mailbox, named from their
  X25519 shared secret: only the two of them can find it, and the name says
  nothing about who they are. The name changes every day (UTC), so the relay
  can't simply follow one mailbox for months; `cloak` checks the last week's
  (as long as the relay keeps items). Watching in the background, it checks
  at random intervals, in a random order, with random pauses between one
  mailbox and the next. The channel two contacts meet on for a live chat
  changes daily too.
- Each sending device numbers what it leaves for you. If a number never
  arrives (the relay dropped it, or holds it back), `cloak receive`, the chat
  and the desktop app say "some messages may be missing".
- Each item is a one-way Noise message from the sender's key to the
  recipient's, so only the recipient can read it, and it's from the sender.
  A checksum covers the content, and items collected once are never accepted
  again.
- **Forward secrecy, with prekeys.** Each of you leaves the other a few
  one-time keys (and one that changes weekly) in a mailbox only the two of
  you can find; `cloak pair` leaves the first ones, and checking for mail
  keeps them topped up. Each item is sent to one of them as well as to your
  long-term key, with an ML-KEM-768 (post-quantum) key mixed in, and once
  you've collected it the one-time key is deleted: someone who steals your
  device later can't read it from a recording, and a stolen key alone
  can't forge items to you. Each linked device leaves its own, and an item
  carries its key for each of them. When there are none (you haven't
  checked for mail in over a week, or a device is being linked and has none
  yet), items go to your long-term key, as before: no forward secrecy, not
  post-quantum. The desktop app marks those with an open lock, and the
  Python `inbox()` and the library say so (`forward_secret`); `cloak
  receive` can't tell you yet.
- Items are up to 32 MB, and the relay deletes them after 7 days (or once
  collected). Bigger things need you both online.
- **Mailboxes are best effort.** A mailbox holds up to 64 MB (100 items): a
  new item pushes out the oldest ones. And when all mailboxes together reach
  the relay's limit (4 GB on the hosted relay, 1 GB by default for `cloak
  relay --storage MB`), the biggest mailbox's oldest items are dropped
  first. The hosted relay also limits each address (by a hash of it) in
  connections a minute and in bytes put into and fetched from mailboxes a
  day. `cloak
  send` and `cloak message` say so when they leave something; for anything
  that matters, send it live (`--wait`).
- Group items use the group's keys for the current membership, and each
  item its own key, deleted once read: someone who steals a member's device
  can read the items that come after (and any it skipped and hasn't read
  yet), but not the ones it had already read or sent, nor older
  memberships'.

The library, `cloak-send`, does the same in your own program (see its docs).

### The desktop app

`desktop/` is the same thing in a window, on the same identity, contacts
and groups as the `cloak` command (they share its settings folder):
conversations with contacts and groups, threads, pictures and videos shown
in place, reactions, search, disappearing messages (the timer button in a
conversation's header), drag and drop to send, codes for files, chats
and pairing, sharing a port, sealing files (post-quantum for contacts whose
key is known), linking devices, backing up and restoring your identity
(Settings), themes, and desktop notifications that name the sender, never
the content. Every split
in the window can be dragged.

It also runs the system-wide VPN (`cloak up`) for you: set up your provider,
turn it on (your system asks for an administrator's password), and from
there choose where connections go and which countries, block or allow hosts,
pick blocklists, write rules ("this host or program goes direct, or is
blocked"), change the kill switch, IPv6 and UDP settings, enter through one
provider and leave through another ([`--entry`](#multihop-across-providers)),
get past networks that block VPNs ([`--obfuscate`](#networks-that-block-vpns),
offering only what your providers support), check for leaks (the same
checks as [`cloak doctor`](#cloak-doctor-a-leak-test)), and watch every
connection live. The entry and obfuscation settings are kept in
`options.env` with your credentials, so the command line tools and the
app's own connection to the relay use them too. Changes made in the app are kept by the VPN across restarts
and come before what's in its config file. The app never opens links in your
browser: one opened from here would go out without the VPN.

Release builds include installers for Linux, macOS and Windows (unsigned for
now). To build it yourself you need Rust and [Tauri](https://tauri.app)'s
command (`cargo install tauri-cli`); on Linux, WebKitGTK
(`libwebkit2gtk-4.1-dev` on Debian and Ubuntu, `webkit2gtk-4.1` on Arch).

```console
$ cd desktop && cargo tauri build
```

The app keeps message history on your device, encrypted with a key in your
system's keychain (macOS Keychain, Windows Credential Manager, the Secret
Service on Linux); where there is no keychain, the key is a file next to it
that only you can read. Turn history off in Settings to keep nothing.
Disappearing messages are deleted from it when they're due (checked twice a
minute, and at start); a file you received stays where it was saved. Run
the app or `cloak receive` for one identity, not both at once: whichever
collects a mailbox item first gets it.

## Choosing servers

These options work the same for `cloak-curl` and every `cloak-tunnel`
command, and each has an environment variable for your `.env` files.

| Option | Env var | Effect |
|---|---|---|
| `--sticky SECONDS` | `CLOAK_STICKY` | Each site (`example.com` and its subdomains) keeps its endpoint until it's gone unused this long. Default 1200 (20 minutes). `0` gives every connection a fresh pick. |
| `--strategy round-robin` | `CLOAK_STRATEGY` | The default. Each new site (with `--sticky 0`, each new connection) uses the next endpoint. |
| `--strategy sequential` | | Stay on one endpoint until it fails, then move to the next. |
| `--strategy random` | | A uniformly random endpoint per new site or connection. |
| `--strategy provider-weighted` | | Pick a provider first (evenly, or by `--provider-weight ivpn=2,proton=1`), then a random endpoint within it, so a provider with 7,000 routes doesn't swamp one with 40. |
| `--country us,ch` | `CLOAK_COUNTRY` | Only endpoints whose traffic *exits* in these countries, across all providers. |
| `--entry ivpn:ch` | `CLOAK_ENTRY` | Multihop across providers: reach every exit through a tunnel to this provider (optionally entering in these countries). See below. |
| `--obfuscate tcp` or `port` | `CLOAK_OBFUSCATE` | Get past networks that block or flag WireGuard. See [below](#networks-that-block-vpns). |
| `--no-shuffle` | | Keep servers in the provider's listing order (they're shuffled by default). |
| `--list-endpoints` | | Print the endpoints that would be used, and exit. |

Each provider also has its own filters (`--ivpn-country`,
`--proton-secure-core`, `--mullvad-owned-only`, …). See `--help`.

Why one exit per site by default: a site that sees one visitor arrive from a
new address on every connection has spotted something unusual, while one
exit for everything would let every site you visit be linked by it. Per
site sits between the two. Sites are told apart by their registrable
domain, with a built-in list of common suffixes (`co.uk`, `com.au`,
`github.io`, …); under a suffix it doesn't know, sites share an endpoint.

Country codes are two-letter ISO 3166 codes, in any case (`uk` is accepted
for `gb`). With `--country` set, endpoints of unknown country (plain `--wg-config`
files) are left out. An unknown code gets an error listing the countries
available.

### Multihop across providers

IVPN, Mullvad and Proton (Secure Core) offer their own multi-hop, but then
one company runs both servers and could see both ends. `--entry` splits the
route between two providers: you connect to the entry provider, and your
tunnel to the exit provider runs inside that tunnel (WireGuard in
WireGuard).

```console
$ cloak-curl --entry ivpn:ch https://api.ipify.org        # enter via IVPN in Switzerland
$ CLOAK_ENTRY=ivpn cloak-tunnel run -- firefox            # same, any IVPN server
```

Both providers need their credentials set (here IVPN's and, say,
Mullvad's). The entry provider's servers then serve only as entries; every
other configured provider supplies the exits, and `--country`,
`--provider` and the strategy pick among those exits as usual. In a
`cloak-vpn` profile it's `entry = "ivpn:ch"`.

| Who | Sees |
|---|---|
| Your network, ISP | Encrypted UDP to the entry server, as with one hop |
| Entry provider | Your address; encrypted UDP to the exit server, but not what's inside |
| Exit provider | The entry server's address, not yours; the sites you visit (and their contents, unless HTTPS) |
| Sites you visit | The exit server's address |

So neither provider alone sees who you are and where you go; both together
(or someone watching both servers' traffic) could match them up by timing.
If the entry and exit are the same provider, cloak warns: that company sees
both ends, and its own multi-hop does the same job with less overhead.

Each packet carries a second WireGuard header, so the inner tunnel's MTU is
80 bytes smaller, and traffic takes the longer path through both servers.
One entry tunnel is shared by all the exits in use; if it fails, another
entry server is tried.

### Networks that block VPNs

Some networks (offices, hotels, some countries) block WireGuard: by its
port, by blocking UDP altogether, or by recognising its packets.
`--obfuscate` (`CLOAK_OBFUSCATE`) changes what your tunnel looks like on
the wire:

| Mode | Providers | What the network sees |
|---|---|---|
| `--obfuscate port` | IVPN, Windscribe (UDP 443); Mullvad (UDP 53) | WireGuard on a port networks leave open, the one QUIC (443) or DNS (53) uses. Gets past port blocks; a filter that looks at the packets still recognises WireGuard. |
| `--obfuscate tcp` | Mullvad | One TCP connection to port 443 with WireGuard inside, using Mullvad's [udp-over-tcp](https://github.com/mullvad/udp-over-tcp). Gets past networks that only let TCP out. It isn't TLS, so a filter that reads into the connection can tell it's not HTTPS. |

```console
$ cloak-curl --provider mullvad --obfuscate tcp https://api.ipify.org
$ CLOAK_OBFUSCATE=tcp CLOAK_ENTRY=mullvad cloak-tunnel run -- firefox   # exits at other providers
```

It only changes what your network and ISP see, and only the shape of the
traffic: the server's address is still the provider's, and server lists are
public, so a network that blocks by address still blocks it. The VPN
provider and the sites you visit see exactly what they did before.
Obfuscation doesn't make you more anonymous; it keeps you from being
blocked.

It applies to the servers this machine talks to. With `--entry`, that's the
entry provider's (the exits run inside the entry tunnel, out of the
network's sight), so `--entry mullvad --obfuscate tcp` hides the route to
any exit. Without `--entry`, every configured provider must support the
mode, or it's an error: narrow them with `--provider`. Providers' own
multi-hop (`--mullvad-multihop`, `--ivpn-multihop`) can't be combined with
it; use `--entry` instead. `--obfuscate port` overrides `*_PORT`.

TCP has a cost: WireGuard's packets wait in line behind any lost one, so on
a lossy network it's slower than UDP. Use it where UDP doesn't get through.

Not supported, and why:

- **Mullvad's Shadowsocks mode** wraps WireGuard in Shadowsocks (AES-256-GCM
  with a public password), which looks like random bytes rather than
  WireGuard. Its ports are only in Mullvad's app relay list, not in the
  server list cloak reads; it may come later.
- **Mullvad's QUIC mode** sends WireGuard as HTTP/3 datagrams (MASQUE). It
  needs an HTTP/3 client with datagram support, which cloak doesn't have.
- **AmneziaWG** changes WireGuard's headers, so it needs servers that run
  AmneziaWG, and none of the supported providers do. Its junk packets alone
  would pass an ordinary WireGuard server, but every real packet would still
  show WireGuard's header.
- **Proton's Stealth, NordVPN's obfuscated servers, Surfshark's NoBorders**
  are the providers' own protocols (or OpenVPN only), not documented for
  other clients.

## Tor

`cloak-curl`, every `cloak-tunnel` command and `cloak send`/`receive`/`chat`
can send connections over [Tor](https://www.torproject.org/) instead of out
of a VPN server, with [Arti](https://arti.torproject.org/), the Tor
Project's Rust client, built in:

```sh
cloak curl --tor https://check.torproject.org/api/ip
cloak run --tor -- git fetch
cloak socks --tor                 # socks5h://127.0.0.1:1080, over Tor
cloak curl --tor-over-vpn https://check.torproject.org/api/ip
```

| Option | Env var | Effect |
|---|---|---|
| `--tor` | `CLOAK_TOR` | Connections leave from Tor exit relays. Your VPN settings aren't used. |
| `--tor-over-vpn` | `CLOAK_TOR_OVER_VPN` | The same, but cloak reaches Tor through your VPN: Arti's own connections to Tor relays go through cloak's WireGuard tunnels, picked as usual (`--country`, `--strategy`, …). |

What each party sees:

| | VPN exit (default) | `--tor` | `--tor-over-vpn` |
|---|---|---|---|
| Your network / ISP | WireGuard to a VPN server | that you use Tor | WireGuard to a VPN server |
| VPN provider | your address and every site you visit | (not used) | your address, and that you use Tor; not the sites |
| First Tor relay | | your address, not the sites | a VPN address, not the sites |
| Tor exit relay | | the sites, not who you are | the sites, not who you are |
| The site | a VPN address | a Tor exit address | a Tor exit address |

Which to use:

- **A VPN exit** is fast, works with sites that block Tor, and hides what
  you visit from your network. But the VPN provider sees both who you are
  and where you go: you trust that one company.
- **Tor** splits that knowledge: no single relay knows both your address
  and the sites. Nobody needs an account, and nobody you pay. It's slower,
  and many sites block Tor or make you solve CAPTCHAs; exit relays are
  public, so a site knows a visit came over Tor.
- **Tor over a VPN** hides from your network that you use Tor, and keeps
  your address away from the Tor network, at the cost of some speed, and
  of telling your VPN provider that you use Tor.

As with VPN endpoints, each site (`example.com` with its subdomains) gets
its own Tor circuits: different sites never share a circuit, so an exit
can't link them. A site keeps its circuits until it's gone unused for
`--sticky` seconds; `--sticky 0` gives every connection circuits of its
own. Unlike a VPN endpoint, a site may still see more than one exit: Tor
can build several circuits at once, and moves to fresh ones every ten
minutes. Host names are looked up by the exit relay, never on your machine.

Arti keeps its state (its choice of entry relays, and a cache of the Tor
network directory) in `tor/` in the settings directory
(`~/.config/cloak/tor`), readable only by you. The first use downloads the
directory, which takes some seconds; later starts use the cache.

Not supported: `.onion` addresses, bridges, and Tor for `cloak up` (the
whole system) or the desktop app. Tor carries TCP only, like the rest of
cloak. `--tor` is in `cloak` and the release binaries; the separate crates
build it with `--features tor` (e.g. `cargo install cloak-curl --features
tor`), as Arti is a large dependency.

Over Tor, `cloak-curl`'s errors name Tor instead of the VPN: `Tor problem:
couldn't connect to the Tor network` (exit 97) when Tor itself can't be
reached, and the destination's own failures as in the table below.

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
  or UDP to the server is blocked on your network. Try another `*_PORT`, or
  [`--obfuscate`](#networks-that-block-vpns).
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

Without `.strategy(...)`, a client keeps each site on one endpoint until
it's idle for 20 minutes (`Sticky::new(RoundRobin::default(),
strategy::DEFAULT_STICKY)`). `reqwest` also keeps connections alive and
reuses them, so several requests to the same host share one. To force a new
connection and pick per request, give a strategy that isn't `Sticky` and
`.reqwest(|b| b.pool_max_idle_per_host(0))`.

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
`Sticky<S>`, which wraps any other strategy and keeps sites
(`strategy::site(host)`) on one endpoint.

**Below HTTP**, `ClientBuilder::build_connector()` gives a `Connector`:
`connector.connect(host, port)` opens a raw TCP stream through the pool, and
`connector.serve_socks(addr, auth)` runs a SOCKS5 server. A `Provider` is any
type that returns a list of `Endpoint`s, so you can add your own.

Builder settings: `handshake_timeout` (5 s), `connect_timeout` (15 s),
`max_attempts` (5) and `cooldown` (5 min).

**Over Tor** (feature `tor`): `.tor(cloak_reqwest::tor::Tor::new())` sends
the client's connections over Tor instead, and ignores the providers;
`Tor::new().over_vpn()` reaches Tor through them. `Tor::dir` and
`Tor::isolation` set where Arti keeps its state and how long a site keeps
its circuits.

**Looking like a browser**: with the `impersonate` feature,
`connector.browser_client(Impersonate::Chrome, |b| b)` gives a
[wreq](https://crates.io/crates/wreq) client (reqwest's API, on BoringSSL)
whose TLS handshake, HTTP/2 settings and headers are Chrome's or Firefox's;
see [Looking like a browser](#looking-like-a-browser).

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

It also has [end-to-end encrypted transfers and chat](#send-files-and-chat-end-to-end-encrypted):
`cloak.send(path_or_bytes, on_code=print)`, `cloak.receive(code)`,
`cloak.Chat.start()`, `cloak.pair(...)`.

## Limitations

- **TCP only.** UDP, apart from DNS, isn't carried: no QUIC/HTTP3, WebRTC,
  games or VoIP. Neither is ICMP, so `ping` doesn't work. Under `cloak-vpn`,
  `udp = "direct"` lets UDP out around the VPN (from your real address) so
  games and calls work; by default it's blocked.
- **`run` can't reach your own machine or LAN.** Inside the namespace,
  `localhost` is the namespace's own, and everything else goes through the
  VPN.
- **`cloak run` is Linux only.** On macOS and Windows use `cloak up` with a
  `programs` rule, or `cloak socks`.
- **`cloak-vpn` on macOS and Windows is new.** It's tested in CI on real
  machines, but has seen less use than on Linux. There, `udp = "direct"`
  and rules by `users` and `units` aren't available yet. On Windows the kill
  switch lifts if cloak crashes (the network then works as without cloak);
  on Linux and macOS it holds until `cloak down`.
- **`cloak-vpn` sees the system's own traffic.** Containers and VMs with their
  own network stacks are routed into it, but their programs can't be told
  apart by `programs`/`users` rules.
- **IPv4 or IPv6 per tunnel** follows the address your provider assigned. Most
  hand out IPv4 only, so IPv6-only sites won't work through them.
- **A VPN hides your IP, not your identity.** Cookies, logins, browser
  fingerprints and your own habits still identify you. Use a separate browser
  profile and accounts where it matters.
- **Only `cloak-curl` and the Python package look like a browser.** Programs
  run through `cloak-tunnel` or `cloak-vpn` keep their own TLS fingerprint,
  and so does the SOCKS proxy's client.

## Development

```sh
cargo test --workspace
cargo clippy --workspace --all-targets --all-features
cargo test -p cloak-reqwest -- --ignored   # checks every provider's live server list
```

The tests don't need any VPN account. They run against fake WireGuard servers
on localhost, built from the same boringtun and smoltcp. These fake servers
include a DNS resolver and failure modes: a name that doesn't exist, a failing
resolver, a refused port, a tunnel that goes silent. The `cloak-tunnel` tests
create real network namespaces, so they need unprivileged user namespaces.
The `cloak-vpn` test brings the whole daemon up (TUN device, policy routing,
nftables, DNS takeover) inside a throwaway user, network and mount namespace,
so it needs `ip`, `nft` and `curl` but no root, and touches nothing real.

### Releasing

Releases are published by GitHub Actions with trusted publishing, so no API
token is stored anywhere: to crates.io by
[`publish.yml`](.github/workflows/publish.yml), and to PyPI by
[`python.yml`](.github/workflows/python.yml), which builds wheels for Linux,
macOS and Windows. `python.yml` also builds and tests the wheels on every push
to `main`. To release:

1. Bump `version` in the root `Cargo.toml` (`[workspace.package]` and the
   internal dependencies) and the internal dependencies in
   `crates/cloak-cli/Cargo.toml` and `crates/cloak-py/Cargo.toml`, and commit.
2. Tag the commit and push the tag: `git tag v0.2.0 && git push origin v0.2.0`.

A crate's *first* release can't use trusted publishing (crates.io only
allows it for crates that exist): publish a new crate once by hand with a
token, `cargo publish -p NAME`, then add the trusted publisher in its
settings on crates.io.

Both workflows check that the tag matches the version. Then the crates whose
version isn't on crates.io yet are published in dependency order (so a
release that stopped halfway can be run again), and the wheels go to PyPI.

The binaries and desktop installers go to the GitHub release by
[`release.yml`](.github/workflows/release.yml), with `SHA256SUMS`, its
signature and an attestation per file ([Check a download](#check-a-download)).
Its build jobs can only read the repository; a separate job holds the write
permissions and uploads. CI also runs `cargo deny check` (`deny.toml`) for
known vulnerabilities, licenses and crate sources, and every workflow action
is pinned to a commit, updated weekly by Dependabot.

The hosted relay (`relay-worker/`) deploys separately, by
[`relay.yml`](.github/workflows/relay.yml), whenever it changes on `main`.

## License

[MIT](LICENSE): use it for anything, including commercially. Just keep the
license notice with copies of the code.

The one exception is `crates/cloak-reqwest/src/provider/pia_ca.rsa.4096.crt`,
Private Internet Access's public CA certificate, which is included so PIA's
key registration can be checked. It's PIA's, also published under the MIT license, in
[pia-foss/manual-connections](https://github.com/pia-foss/manual-connections).
