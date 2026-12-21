# Building, verifying and releasing

- [Install with Cargo](#install-with-cargo)
- [Build from a checkout](#build-from-a-checkout)
- [Features and what they need](#features-and-what-they-need)
- [Verifying a download](#verifying-a-download)
- [Reproducible builds](#reproducible-builds)
- [Development](#development)
- [Releasing](#releasing)

## Install with Cargo

With a Rust toolchain ([rustup](https://rustup.rs/), Rust 1.92 or newer)
and nothing else:

```sh
cargo install cloak-cli
```

This builds `cloak` with Tor, without browser impersonation, and puts it
in `~/.cargo/bin`. Run it again to upgrade. To add impersonation:

```sh
cargo install cloak-cli -F impersonate     # needs Rust 1.98+, CMake and Clang (and NASM on Windows)
```

Each tool is also a crate and a program of its own: `cargo install
cloak-curl` (or `cloak-tunnel`, `cloak-vpn`, `cloak-web`, `cloak-code`;
`cloak-agents --features cli`). These leave Tor out unless you add
`--features tor`, except cloak-code, which has it by default.

`cloak up` runs as root, so install it where root finds it:

```sh
sudo cargo install --root /usr/local cloak-cli
```

## Build from a checkout

```sh
git clone https://github.com/super-msv/cloak-rs
cd cloak-rs
cargo build --release -p cloak-cli                     # target/release/cloak
cargo install --path crates/cloak-cli                  # or install it
cargo build --release -p cloak-cli --features impersonate
```

The Python package builds with [maturin](https://www.maturin.rs/):

```sh
cd crates/cloak-py
pip install maturin
maturin develop --release                              # without impersonation
MATURIN_PEP517_ARGS="--features impersonate" pip install .
```

The desktop app: see [desktop.md](desktop.md#build-it-yourself).

## Features and what they need

Building with the default features needs only Rust: the C parts some
dependencies have (the keychain's D-Bus library, SQLite for Tor's cache,
the crypto library behind rustls) are built by Cargo with the C compiler
Rust already uses for linking.

The minimum Rust version is **1.92** (`rust-version` in `Cargo.toml`;
Arti, the Tor client, needs it).

Only `impersonate` needs more: **Rust 1.98** or newer (for wreq), and it
builds BoringSSL, which needs **CMake** and **Clang** (for bindgen), and
**NASM** on Windows. On Debian and Ubuntu: `apt install cmake clang
libclang-dev`.

| Crate | Feature | Default | What it adds |
|---|---|---|---|
| `cloak-cli` | `tor` | on | `--tor`, `--tor-over-vpn`, `--tor-bridge` and `.onion` for curl, run, socks, connect, the send commands, fetch, search, code and the agent tools; Tor when no VPN is set up for messaging, the web tools and cloak code |
| | `tor-pt` | off | `--tor-transport`: bridges behind pluggable transports (obfs4, webtunnel, snowflake). Pure Rust; the transport program itself (lyrebird, snowflake-client) is never bundled, you install it |
| | `impersonate` | off | `cloak curl`, `cloak fetch` and `cloak search` look like Chrome or Firefox |
| `cloak-curl` | `tor`, `tor-pt`, `impersonate` | off | The same, for `cloak-curl` |
| `cloak-tunnel` | `tor`, `tor-pt` | off | `--tor`, `--tor-bridge`; `--tor-transport` |
| `cloak-send` | `cli` | on | The command line (`main_from`) |
| | `tor` | off | `--tor` for the relay |
| | `sim` | off | A seam for the simulation tests (`crates/cloak-sim`); changes nothing otherwise |
| `cloak-web` | `cli` | on | `cloak fetch`, `cloak search` and the `cloak-web` program |
| | `tor` | off | Over Tor when no VPN is set up |
| | `impersonate` | off | Requests look like a browser |
| | `sim` | off | A seam for the simulation tests |
| `cloak-agents` | `cli` | off | `cloak agent`, `cloak mcp` and the `cloak-agents` program |
| | `link` | off | The relay link from your VPN settings, for sending |
| | `web` | off | The `web_fetch` and `web_search` tools (cloak-web) |
| | `tor` | off | The relay and the web tools over Tor when no VPN is set up |
| `cloak-code` | `tor` | on | Cloud models and commands' traffic over Tor when no VPN is set up |
| | `tor-pt` | off | `--tor-transport` (on in release builds) |
| `cloak-computer` | `x11` | on | Screens and input on X11 (pure Rust; Xvfb is found at run time) |
| | `portal` | on | Your own Wayland desktop through the desktop portal |
| `cloak-reqwest` | `cli`, `keychain`, `tor`, `impersonate` | off | See [library.md](library.md#feature-flags) |
| `cloak-policy` | `cli` | off | clap options for blocking |
| `cloak-py` | `tor` | on | Messaging, `cloak.fetch` and `cloak.search` over Tor when no VPN is set up |
| | `impersonate` | off (on in the PyPI wheels) | Browser fingerprints |

The release binaries are built with `-p cloak-cli --features
impersonate,tor-pt`, so they have Tor (with pluggable transports) and
impersonation. The PyPI wheels have
impersonation, and Tor for messaging, fetch and search (not for
`cloak.get` and `Session` requests).

## Verifying a download

Every file on a release page, desktop installers included, is built by
[`release.yml`](../.github/workflows/release.yml) on GitHub's runners,
which records a signed build provenance attestation for it: which
repository, workflow and commit it was built from. With the
[GitHub CLI](https://cli.github.com/):

```sh
gh attestation verify cloak-linux-x86_64.tar.gz --repo super-msv/cloak-rs
```

Each release also has `SHA256SUMS`, the checksums of all its files, and a
`.sha256` next to each archive. Check what you downloaded (macOS:
`shasum -a 256 -c`):

```sh
sha256sum --ignore-missing -c SHA256SUMS
```

`SHA256SUMS` itself is signed with [Sigstore](https://www.sigstore.dev/),
without a long-lived key: the signature in `SHA256SUMS.sigstore.json`
names the workflow, and the git ref, that made it. With
[cosign](https://docs.sigstore.dev/cosign/system_config/installation/),
for a **stable** release (made from a version tag, and nothing else):

```sh
cosign verify-blob SHA256SUMS --bundle SHA256SUMS.sigstore.json \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity-regexp '^https://github\.com/super-msv/cloak-rs/\.github/workflows/release\.yml@refs/tags/v[0-9]+\.[0-9]+\.[0-9]+$'
```

For a **nightly** build (made from `main`):

```sh
cosign verify-blob SHA256SUMS --bundle SHA256SUMS.sigstore.json \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity 'https://github.com/super-msv/cloak-rs/.github/workflows/release.yml@refs/heads/main'
```

Don't accept a nightly signature for a file you expected to be stable:
the stable command rejects it, as it should.

`cloak --version` says which channel a binary is from (stable or nightly;
the `CLOAK_BUILD` value it was built with).

The Windows archive includes `wintun.dll`, the WireGuard project's signed
driver, unmodified (version 0.14.1, checked against its SHA-256 at build
time), with its license.

## Reproducible builds

Release builds aim to be reproducible. `release.yml` builds with:

- `--locked` dependencies;
- `RUSTFLAGS=--remap-path-prefix=$CARGO_HOME=/cargo --remap-path-prefix=$PWD=/build`,
  and the same prefix maps in `CFLAGS`/`CXXFLAGS` for BoringSSL (not on
  Windows);
- `SOURCE_DATE_EPOCH` from the commit, `CARGO_INCREMENTAL=0`,
  `CARGO_PROFILE_RELEASE_STRIP=symbols`;
- archives with fixed times (the commit's), owners (0), normalized file
  modes and a fixed order, gzip without a name or time.

Every release checks it: the `reproducible` job builds the Linux x86_64
archive a second time, on a separate runner, in a different folder and
with a different umask (077), and fails unless the two are identical,
byte for byte.

To compare yourself, build the same commit with the same Rust version and
target, those variables set, then package the same way (see the
workflow's Package step) and compare checksums. Differences in C
toolchains between machines can still change the bytes; reports are
welcome.

## Development

```sh
CLOAK_KEYCHAIN=off cargo test --workspace
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test -p cloak-reqwest -- --ignored   # checks every provider's live server list
CLOAK_KEYCHAIN=off cargo test --doc --workspace --all-features   # every example in the docs
RUSTDOCFLAGS="--cfg docsrs -D warnings" cargo +nightly doc --workspace --all-features --no-deps
python3 contrib/check-links.py             # links and anchors in the documentation
```

The doc build is what docs.rs does (`--cfg docsrs` turns on the "Available
on crate feature … only" badges, which need nightly). The examples in
[library.md](library.md) are compiled with `cloak-reqwest`'s doctests,
and the kill switch text in [troubleshooting.md](troubleshooting.md) is
checked against the program's by a test.

The deterministic simulation tests (`crates/cloak-sim`), which check
cloak-send's privacy guarantees as well as its correctness under faults,
run with `cargo test` too; [testing.md](testing.md) says how to run many
seeds and replay a failing one.

The tests don't need any VPN account. They run against fake WireGuard
servers on localhost, built from the same boringtun and smoltcp, with a
DNS resolver and failure modes: a name that doesn't exist, a failing
resolver, a refused port, a tunnel that goes silent. The `cloak-tunnel`
tests create real network namespaces, so they need unprivileged user
namespaces. The `cloak-vpn` test brings the whole daemon up (TUN device,
policy routing, nftables, DNS takeover) inside a throwaway user, network
and mount namespace, so it needs `ip`, `nft` and `curl` but no root, and
touches nothing real.

Set `CLOAK_KEYCHAIN=off` and a temporary `CLOAK_CONFIG_DIR` when you try
things by hand, so nothing touches your real settings or keychain.

Variables for builds and tests:

| Variable | What it does |
|---|---|
| `CLOAK_BUILD` | At build time: the channel `cloak --version` shows (set by the release workflow) |
| `CLOAK_VPN_REAL_SYSTEM=1` | Lets `cloak-vpn`'s `real_system` test change this machine's network (CI, on throwaway runners) |
| `CLOAK_VPN_TEST_INSIDE` | Internal: marks the `cloak-vpn` test's own namespaced child process |
| `CLOAK_LIVE=1` | Lets the Python tests use your real VPN credentials |
| `CLOAK_DESKTOP_EVAL` | Debug builds of the desktop app: run a script in the page (for tests) |

CI also runs `cargo deny check` ([`deny.toml`](../deny.toml)) for known
vulnerabilities, licenses and crate sources, builds and tests on Linux,
macOS and Windows, and checks that the crates' READMEs only use absolute
links (`contrib/check-links.py`, which also checks every relative link and
anchor in the documentation).

## Releasing

Releases are published by GitHub Actions with trusted publishing, so no
token is stored anywhere: to crates.io by
[`publish.yml`](../.github/workflows/publish.yml), and to PyPI by
[`python.yml`](../.github/workflows/python.yml), which builds wheels for
Linux, macOS and Windows (and builds and tests them on every push to
`main`).

1. Bump `version` in the root `Cargo.toml` (`[workspace.package]` and the
   internal dependencies), in every crate's `Cargo.toml` that pins an
   internal dependency's version (`cloak-cli`, `cloak-code`,
   `cloak-agents`, `cloak-web`, `cloak-curl`, `cloak-tunnel` and
   `cloak-py`: `grep -n 'version = "' crates/*/Cargo.toml` lists them), and
   in `desktop/Cargo.toml` and `desktop/tauri.conf.json`. Add the release's
   section to `CHANGELOG.md`. Commit.
2. Tag the commit and push the tag: `git tag vX.Y.Z && git push origin vX.Y.Z`.

Both workflows check that the tag matches the version. The crates whose
version isn't on crates.io yet are published in dependency order (so a
release that stopped halfway can be run again), and the wheels go to PyPI.

A crate's first release can't use trusted publishing (crates.io only
allows it for crates that exist): publish a new crate once by hand with a
token, `cargo publish -p NAME`, then add the trusted publisher in its
settings on crates.io.

The binaries and desktop installers go to the GitHub release by
[`release.yml`](../.github/workflows/release.yml), with `SHA256SUMS`, its
signature and an attestation per file. Its build jobs can only read the
repository; a separate job holds the write permissions and uploads. Every
change to `main` also updates the `nightly` release. Every workflow action
is pinned to a commit and updated weekly by Dependabot.

The hosted relay (`relay-worker/`) deploys separately, by
[`relay.yml`](../.github/workflows/relay.yml), whenever it changes on
`main`.
