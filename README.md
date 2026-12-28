# cloak

[![Website](https://img.shields.io/badge/website-cloak--rs.com-7c5cff)](https://cloak-rs.com/)
[![crates.io](https://img.shields.io/crates/v/cloak-cli.svg?label=cloak-cli)](https://crates.io/crates/cloak-cli)
[![PyPI](https://img.shields.io/pypi/v/cloak-requests.svg?label=cloak-requests)](https://pypi.org/project/cloak-requests/)
[![CI](https://github.com/super-msv/cloak-rs/actions/workflows/ci.yml/badge.svg)](https://github.com/super-msv/cloak-rs/actions/workflows/ci.yml)
[![Stable release](https://img.shields.io/github/v/release/super-msv/cloak-rs?label=stable&color=4f7cff)](https://github.com/super-msv/cloak-rs/releases/latest)
[![Nightly build](https://img.shields.io/github/release-date-pre/super-msv/cloak-rs?label=nightly&color=a855f7)](https://github.com/super-msv/cloak-rs/releases/tag/nightly)

**Privacy and security tools that share one private network.** cloak
sends your connections through the VPN servers of every provider you
use, a different server for each site, and never in the clear. Browsing,
web search, messages and files, a coding agent and your whole machine
all run on that network, so each tool is private from the first command.

```sh
cargo install cloak-cli            # or download a ready-to-run binary (below)
cloak setup                        # add your VPN's WireGuard file, saved encrypted
cloak curl https://ipinfo.io/ip    # a VPN address; each site gets its own
```

No VPN subscription? Messaging and web tools still work, over Tor.

## What you can do with it

| | | |
|---|---|---|
| **Browse and fetch** | Fetch pages, search the web, run any program or a throwaway browser through the VPN, with each site on its own exit, or over Tor | `cloak curl`, `cloak fetch`, `cloak search`, `cloak run`, `cloak socks`, `--tor` |
| **Talk and send** | Files, messages, chats, groups and shared ports, end to end encrypted, with a short code or to contacts who are offline | `cloak send`, `chat`, `message`, `group`, `share`, `seal`, the desktop app |
| **Run code and agents** | A coding agent whose cloud models go over your VPN or Tor and whose commands run sandboxed; web tools, an MCP server and guard rails for any agent | `cloak code`, `cloak mcp`, `cloak agent` |
| **Protect the whole machine** | Every app through the VPN, rules per app, host and user, ad and tracker blocking, a kill switch from boot, a leak test, encrypted DNS | `cloak up`, `cloak app`, `cloak doctor --leaks` |
| **Keep things safe at rest** | Every setting, key, contact, message history and session encrypted on disk; a passphrase, a duress passphrase, a desktop app that locks itself | `cloak vault`, `cloak wipe`, the desktop app's lock |

**The one rule: cloak never sends your traffic in the clear on its own.**
If the VPN (or Tor) doesn't work, connections fail; they don't fall back
to your own connection. Going around the VPN is always possible, but only
when you ask for it by name, and when something is broken, the error tells
you how. [security.md](docs/security.md) says exactly what's protected,
what isn't, and the few things that go out directly today.

New in 0.8: encrypted DNS for the few lookups made before a tunnel exists,
post-quantum tunnels with Mullvad, per-app routes and `doctor --leaks`,
metadata stripped from what you send, padding and cover traffic, a vault
passphrase with a duress passphrase, Tor bridges and onion services,
`cloak fetch` and `search`, the MCP server and `cloak code`. The full list
is in [CHANGELOG.md](CHANGELOG.md).

## Contents

- [Install](#install)
- [Set up your VPN](#set-up-your-vpn)
- [Browse and fetch](#browse-and-fetch)
- [Talk and send](#talk-and-send)
- [Run code and agents](#run-code-and-agents)
- [Protect the whole machine](#protect-the-whole-machine)
- [Keep things safe at rest](#keep-things-safe-at-rest)
- [In your own programs: Python and Rust](#in-your-own-programs-python-and-rust)
- [How it works](#how-it-works)
- [Internet blocked?](#internet-blocked)
- [Documentation](#documentation)
- [Trust: releases and the warrant canary](#trust-releases-and-the-warrant-canary)
- [Limitations](#limitations)
- [The crates](#the-crates)
- [Contributing](#contributing)
- [License](#license)

## Install

**Ready-to-run binaries**, in two channels: **stable** releases, cut from
time to time after testing, and **nightly**, built from every change (it
may break).

| | Stable | Nightly |
|---|---|---|
| Windows x86_64 | [![Windows x86_64](https://img.shields.io/badge/Windows-x86__64-4f7cff?logo=windows&logoColor=white)](https://github.com/super-msv/cloak-rs/releases/latest/download/cloak-windows-x86_64.zip) | [![Windows x86_64](https://img.shields.io/badge/Windows-x86__64-a855f7?logo=windows&logoColor=white)](https://github.com/super-msv/cloak-rs/releases/download/nightly/cloak-windows-x86_64.zip) |
| macOS Apple silicon | [![macOS Apple%20silicon](https://img.shields.io/badge/macOS-Apple%20silicon-4f7cff?logo=apple&logoColor=white)](https://github.com/super-msv/cloak-rs/releases/latest/download/cloak-macos-arm64.tar.gz) | [![macOS Apple%20silicon](https://img.shields.io/badge/macOS-Apple%20silicon-a855f7?logo=apple&logoColor=white)](https://github.com/super-msv/cloak-rs/releases/download/nightly/cloak-macos-arm64.tar.gz) |
| macOS Intel | [![macOS Intel](https://img.shields.io/badge/macOS-Intel-4f7cff?logo=apple&logoColor=white)](https://github.com/super-msv/cloak-rs/releases/latest/download/cloak-macos-x86_64.tar.gz) | [![macOS Intel](https://img.shields.io/badge/macOS-Intel-a855f7?logo=apple&logoColor=white)](https://github.com/super-msv/cloak-rs/releases/download/nightly/cloak-macos-x86_64.tar.gz) |
| Linux x86_64 | [![Linux x86_64](https://img.shields.io/badge/Linux-x86__64-4f7cff?logo=linux&logoColor=white)](https://github.com/super-msv/cloak-rs/releases/latest/download/cloak-linux-x86_64.tar.gz) | [![Linux x86_64](https://img.shields.io/badge/Linux-x86__64-a855f7?logo=linux&logoColor=white)](https://github.com/super-msv/cloak-rs/releases/download/nightly/cloak-linux-x86_64.tar.gz) |
| Linux arm64 | [![Linux arm64](https://img.shields.io/badge/Linux-arm64-4f7cff?logo=linux&logoColor=white)](https://github.com/super-msv/cloak-rs/releases/latest/download/cloak-linux-arm64.tar.gz) | [![Linux arm64](https://img.shields.io/badge/Linux-arm64-a855f7?logo=linux&logoColor=white)](https://github.com/super-msv/cloak-rs/releases/download/nightly/cloak-linux-arm64.tar.gz) |

Each archive holds the `cloak` program, with every tool in it (plus
`wintun.dll`, the WireGuard project's signed network driver, on Windows).
Unpack it somewhere on your `PATH`.

- **macOS**: the binaries aren't notarized yet, so remove the download
  quarantine once: `xattr -d com.apple.quarantine cloak`.
- **Windows**: keep `wintun.dll` next to `cloak.exe`. SmartScreen may warn
  about an unknown publisher (More info, then Run anyway). `cloak up` needs
  an Administrator terminal.

Every file is built by GitHub Actions with a signed provenance
attestation, and `SHA256SUMS` is signed with Sigstore:
[how to check a download](docs/building.md#verifying-a-download).
`cloak --version` says which channel a binary is from.

**With Cargo** (Rust 1.92 or newer, and nothing else):

```sh
cargo install cloak-cli
```

That build leaves out [looking like a browser](#cloak-curl), which needs
Rust 1.98 or newer plus CMake and Clang (and NASM on Windows): `cargo
install cloak-cli -F impersonate` adds it (`-F impersonate,tor-pt` also
adds Tor bridges behind pluggable transports). The ready-to-run binaries
and the Python wheels have it. For `cloak up`, install where root finds
it: `sudo cargo install --root /usr/local cloak-cli`. More in
[building.md](docs/building.md).

**Libraries**:

```sh
cargo add cloak-reqwest      # Rust
pip install cloak-requests   # Python (pre-built wheels; no Rust needed)
```

**The desktop app**: installers for Linux, macOS and Windows are on each
release page ([desktop.md](docs/desktop.md)). Once it's installed,
`cloak desktop` opens it from a terminal.

## Set up your VPN

```sh
cloak setup          # for every tool but the system-wide VPN
sudo cloak setup     # for the system-wide VPN (Windows: an Administrator terminal)
```

It asks which VPN you have, says where to download its WireGuard file, and
takes the file when you drag it into the terminal (or the values pasted by
hand). It saves them encrypted, then tests a request through the VPN.
Then check that nothing leaks:

```sh
cloak doctor
```

Built-in providers: **IVPN** (including every multi-hop route), **Proton
VPN** (including Secure Core), **Mullvad**, **NordVPN**, **Surfshark**,
**Windscribe**, **AirVPN**, **OVPN**, **AzireVPN** and **Private Internet
Access**. Any other VPN that gives you plain WireGuard config files works
through `--wg-config`. Several providers can be set up at once: every
provider with credentials joins the pool.

By hand, every option is also an environment variable, and each tool reads
`~/.config/cloak/*.env` (`%APPDATA%\cloak` on Windows) at startup:

```sh
# ~/.config/cloak/proton.env
PROTON_PRIVATE_KEY = <PrivateKey from a Proton WireGuard config>
```

- [providers.md](docs/providers.md): what each provider needs, and all 60
  VPNs on Techlore's chart.
- [configuration.md](docs/configuration.md): every file, folder and
  environment variable, on each system.

Every tool is behind one command, `cloak`. [cli.md](docs/cli.md) lists
every command and option.

## Browse and fetch

### cloak curl

A `curl` for the VPN pool, with curl's common options and exit codes:

```sh
cloak curl https://ipinfo.io/ip                          # GET to stdout
cloak curl -sS -L -o page.html https://example.com       # follow redirects, save
cloak curl -X PUT --json '{"name":"x"}' https://api.example.com/items/1
cloak curl -v https://example.com                        # also shows the endpoint used
cloak curl --country ch,se https://ipinfo.io/country     # exit in these countries
```

**Looking like a browser.** The way a program opens TLS is a fingerprint
of its own (JA3/JA4): a site can tell "a Rust tool, behind a VPN" from "a
browser". So in the released binaries and wheels (or built with `-F
impersonate`), `cloak curl`, `cloak fetch` and `cloak search` send Chrome's
TLS handshake, HTTP/2 settings and headers by default; `--impersonate
firefox` sends Firefox's, and `--impersonate none` a plain Rust client.

### cloak fetch and cloak search

The web as clean text, for you and for agents: pages as Markdown, and
searches across several engines at once, merged. Each site and each
engine gets an exit of its own; no API keys, no accounts.

```sh
cloak fetch https://example.com/article           # Markdown on stdout
cloak fetch --json --max-length 10000 URL         # title, byline, exit, hash, as JSON
cloak search rust async runtimes                  # several engines, merged
cloak search --time week --site docs.rs tokio
```

Search returns without waiting for slow engines. Pages that need
JavaScript are rendered in a Firefox or Chrome you already have, headless,
with a fresh profile on the same route. Your own machine and network are
off limits unless you pass `--allow-local`. What sites see of the browser
(time zone, language) is a neutral identity, not yours (`--timezone`,
`--locale`). [agent-tools.md](docs/agent-tools.md).

### cloak run: any program through the VPN

```sh
cloak run -- curl https://ipinfo.io/ip
cloak run --country ch -- git push
cloak run --block default -- some-app        # also block ads, trackers, malware
cloak run -- bash                            # a shell where everything is on the VPN
```

Linux only. The program runs in its own network namespace, where the only
way out is cloak: every TCP connection it or its children make goes through
the pool, DNS is answered inside, and if cloak stops the program is simply
offline. No root needed (it uses an unprivileged user namespace); the
program runs as you and sees your files, but not the local services that
could connect for it around the VPN (D-Bus, Docker, systemd's user
manager…; `--allow-socket` lets one through).

Programs that keep a single instance (Firefox, Chrome, VS Code) hand off to
a copy that's already running, outside the VPN; start them with their own
profile. [`contrib/cloak-firefox`](contrib/cloak-firefox) starts a
throwaway, hardened Firefox through the VPN:

```sh
p=$(mktemp -d)
cloak run --sticky 600 -- firefox --no-remote --profile "$p"
rm -rf "$p"
```

On macOS and Windows, `cloak up` with an app rule does the same job.

### cloak socks and cloak connect

```sh
cloak socks                                       # a SOCKS5 proxy on 127.0.0.1:1080
curl --proxy socks5h://127.0.0.1:1080 https://ipinfo.io/ip
cloak connect example.com 80                      # one connection on stdin/stdout
```

Use `socks5h://` (remote DNS), so names are resolved inside the VPN. For
SSH and `git` over SSH, from any terminal:

```ssh-config
Host github-vpn
    HostName github.com
    User git
    IdentityFile ~/.ssh/my_key
    IdentitiesOnly yes
    ProxyCommand cloak-tunnel connect %h %p
```

### Tor

`cloak curl`, `fetch`, `search`, `run`, `socks`, `connect`, `cloak code`
and the send commands can go over [Tor](https://www.torproject.org/)
instead, with [Arti](https://arti.torproject.org/) built in:

```sh
cloak curl --tor https://check.torproject.org/api/ip
cloak run --tor -- git fetch
cloak curl --tor-over-vpn https://check.torproject.org/api/ip   # reach Tor through the VPN
cloak curl --tor http://duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion/   # onion services
cloak curl --tor-bridge "obfs4 192.0.2.55:38114 FINGERPRINT cert=… iat-mode=0" \
  --tor-transport obfs4=/usr/bin/lyrebird https://example.com   # where Tor is blocked
```

Each site gets its own circuits. Where Tor is blocked, bridges get you in:
plain ones need nothing else, while obfs4, webtunnel and snowflake ones
need lyrebird or snowflake-client, which you install yourself
([how](docs/cli.md#bridges-and-pluggable-transports)). `.onion` addresses
work over Tor, and without Tor they fail saying to use `--tor`, never
looked up. A VPN exit is faster and works with sites that block Tor, but
the VPN provider sees who you are and where you go; Tor splits that
knowledge. [security.md](docs/security.md#tor) compares who sees what.

## Talk and send

### cloak send, chat and contacts

```console
$ cloak send report.pdf
Sending report.pdf (2.4 MB). On the other computer, run:

    cloak receive 7-otter-tulip

$ cloak receive 7-otter-tulip          # on the other computer
Receive report.pdf (2.4 MB)? [Y/n]
Received report.pdf, checksum verified.
```

Folders and pipes work too, and `cloak chat` starts a chat the same way.
Pair once (`cloak pair`) and you can send to contacts by name, even while
they're offline (their mailbox on the relay keeps it, encrypted, for 7
days):

```sh
cloak send --to sam plans.pdf
cloak message sam "plans are in, call me"
cloak receive                        # sam: collect what's waiting
cloak chat sam --cover               # cover traffic: when you type doesn't show
cloak group new team sam jo          # groups: msg @team, chat @team
cloak share 3000 --to sam            # show sam your dev server
cloak seal taxes.pdf --to sam        # an age file, to send any way
cloak identity rotate                # a new key; contacts keep trusting you
```

Photos, PDFs and office files go without their metadata (GPS position,
camera, author, company), stripped from a copy that's checked to still
open, and the command says what went (`--keep-metadata` to send them as
they are). Live frames are padded to a few fixed sizes, `--pad` pads a
whole file, and `--cover` hides when you type in a live chat.

Only the people in the conversation can read it: SPAKE2 and Noise
handshakes, ML-KEM-768 mixed in for post-quantum keys, prekeys for forward
secrecy offline. The relay in the middle sees encrypted, padded bytes, and
nobody's address: it's reached through your VPN, or over Tor when you
haven't set one up (`--direct` connects directly, if you choose to). The
relay resists floods without knowing who calls it. [send.md](docs/send.md)
covers it all (metadata, devices, changing your key, disappearing
messages, backups, running your own relay);
[security.md](docs/security.md#cloak-send) and
[design/cloak-send.md](docs/design/cloak-send.md) the cryptography.

### The desktop app

The same identity, contacts and groups as `cloak send`, in a window:
conversations, groups, files by drag and drop, reactions, search,
disappearing messages, deleting messages (yours for everyone too), port sharing, sealing, linked devices, backups,
themes. With a passphrase, it locks itself when you're away and keeps its
window out of screenshots and screen sharing (Windows, macOS). It also runs the
system-wide VPN for you, with its rules, blocklists, multihop, obfuscation,
a leak check and a live monitor. [desktop.md](docs/desktop.md).

## Run code and agents

### cloak code: a coding agent that keeps to itself

```sh
ollama pull qwen3-coder
cloak code                           # this folder; a local model by default
cloak code "fix the failing test"
cloak code login anthropic           # an API key, saved encrypted
cloak code --llm anthropic           # a cloud model, over your VPN or Tor
cloak code -c                        # carry on the last session here
cloak code --computer                # computer use, on a sandboxed desktop of its own
```

It reads and edits files, runs commands and tests, and explains what it
did. Local models are reached directly; cloud models (Anthropic, OpenAI,
Gemini, OpenRouter, Bedrock, or the `claude`, `codex` and `gemini` CLIs
you already have) only over your VPN or Tor, unless you pass `--direct`.
The commands it runs are sandboxed (Linux namespaces, Landlock and
seccomp; macOS `sandbox-exec`), with their network held to cloak's proxy.
In the Linux sandbox they also see a neutral identity instead of your
user, host name, time zone and hardware serial numbers, and no devices
unless you allow them (`[sandbox] allow = ["gpu"]`). Where the network
can't be held (Windows, some Linux setups), commands don't run unless the
system VPN is up or you allow it.

Your secrets are used by name and never shown to the model; personal data
can be swapped for placeholders; `/audit sent` shows what each request
carried. Sessions are saved after every step, so a crash loses at most
the step in flight, and kept encrypted. Background agents, checkpoints
(`/rewind`), MCP servers, hooks, plugins pinned to a commit, skills,
subagents, worktrees, schedules and an editor protocol (ACP) are all
there. A cloud provider still sees your prompts and your account: cloak
hides your address, not who you are to it. [code.md](docs/code.md).

With `--computer`, any model can see a screen and drive its mouse and
keyboard: a sandboxed virtual desktop of its own (its apps' traffic
through cloak, none of your files), the private browser, or your own
screen when you allow it for the session. Anthropic's and OpenAI's own
computer tools are used where they exist; the desktop app watches it
live, pauses it and lets you take over. [computer.md](docs/computer.md).

### Agent tools: cloak mcp and cloak agent

```sh
cloak mcp --agent coder                     # an MCP server: web, seal, memory
cloak mcp --computer                        # plus a sandboxed desktop to drive
cloak agent profile set coder --allow docs.rs --allow crates.io
cloak agent secret add github --host api.github.com --agent coder
cloak agent log --agent coder --since 2h    # what it did, from an encrypted log
```

One MCP server for any agent that speaks MCP: private web fetch and
search, sealing, encrypted memory, and (when you turn them on) sending
and opening files. Each agent has a profile of what it may reach, by
which route and how much; every request lands in an encrypted, chained
audit log; credentials are added to requests without the agent seeing
them; and once a session has read the web, anything that could carry
data out asks first. [agents.md](docs/agents.md).

## Protect the whole machine

```sh
sudo cloak up            # everything through the VPN; runs in the background
cloak status
cloak monitor            # watch every connection live
cloak set --country ch   # change options while it runs
sudo cloak down          # stop it: traffic goes out directly again
sudo cloak service install   # start it at boot, kill switch up from boot
```

With no configuration, everything goes through the VPN, ads, trackers and
malware are blocked, DNS is answered by cloak, and a kill switch blocks
anything that would leave around the VPN, from boot until it's up (as a
service), and through crashes and restarts, until `cloak down`. Your
local network stays reachable. `/etc/cloak/vpn.toml` adds profiles, rules
by host, program, user or port, and blocklists:

```toml
[profiles.swiss]
country = ["ch"]

[[rule]]
hosts = ["mybank.example"]
route = "direct"
```

One app can have a route of its own, matched by its path, its contents and
its Flatpak, Snap or bundle id (so a renamed copy of a blocked app is still
blocked):

```sh
cloak app firefox --profile swiss
cloak app flatpak:com.spotify.Client --block
cloak app list
```

`cloak doctor --leaks` tests for leaks without any outside "what's my IP"
site: exits (through the VPN only, or `--offline` for nothing sent), DNS,
IPv6, WebRTC, the system VPN's firewall rules, and on Linux the kill switch
itself, in a throwaway namespace.

The few names cloak looks up before a tunnel exists (a provider's API, a
server's name) go over DNS over HTTPS, never your system's resolver
unless you ask. `--quantum-resistant` adds a post-quantum key exchange
with Mullvad's servers ([security.md](docs/security.md#post-quantum-tunnels)).
It runs on Linux, macOS and Windows. [system-vpn.md](docs/system-vpn.md)
covers the config file, rules, apps, blocklists, the kill switch on each
system, multihop across two providers (`--entry`) and getting past
networks that block VPNs (`--obfuscate`).

## Keep things safe at rest

Everything cloak keeps in your settings folder is encrypted on disk
(credentials, identity, contacts, history, cloak code's sessions and
settings, agents' memory and audit log, the desktop app's choices), with
the key in your system's keychain (or, where there's none, a file only you
can read):

```sh
cloak vault status           # locked or not, and what's left unencrypted, with why
cloak vault edit proton.env  # change a file
cloak vault lock             # keep the key under a passphrase instead
cloak vault duress           # a second passphrase that destroys everything
cloak wipe --now             # destroy it all at once
```

A duress passphrase, typed at any prompt instead of the real one, destroys
the real settings and opens an empty cloak. With a passphrase, the desktop
app locks after a while without input and when the computer sleeps,
forgetting the key until you unlock it. Crash dumps are turned off, so a
crash can't write keys to disk (Ubuntu's apport and Fedora's abrt make
their own decision: security.md says how to cover them).
[security.md](docs/security.md#a-passphrase-a-duress-passphrase-and-wiping)
has the details, and
[the full list](docs/security.md#everything-cloak-writes-and-whether-its-encrypted)
of what cloak writes and whether it's encrypted.

## In your own programs: Python and Rust

```sh
pip install cloak-requests
```

```python
import cloak

cloak.get("https://ipinfo.io/ip").text          # like requests.get, through the VPN

vpn = cloak.Session(country="ch", sticky=600)    # same options and .env files as the CLI
vpn.post("https://httpbin.org/post", json={"a": 1})
session = cloak.mount(requests.Session())        # existing requests code, through the VPN

with vpn.proxy() as url:                         # a local SOCKS5 proxy for httpx, aiohttp, …
    httpx.get("https://example.com", proxy=url)

page = cloak.fetch("https://example.com/")       # clean Markdown, as cloak fetch
cloak.send("report.pdf", on_code=print)          # end to end encrypted, as cloak send
```

[python.md](docs/python.md) has the whole API.

```rust
use cloak_reqwest::Client;
use cloak_reqwest::provider::Proton;

let client = Client::builder()
    .provider(Proton::new().key(&proton_key, "10.2.0.2")?)
    .countries(["ch", "se"])
    .build()
    .await?;

// `Client` derefs to `reqwest::Client`.
let body = client.get("https://example.com").send().await?.text().await?;
```

[library.md](docs/library.md) is the tour; the API is documented on
[docs.rs](https://docs.rs/cloak-reqwest/latest/cloak_reqwest/). The other
crates (messaging, web fetch and search, agent tools) are in
[the crates](#the-crates).

## How it works

[![cloak: every site, a different exit](docs/hero.png)](https://cloak-rs.com/)

Each VPN server is an *endpoint*: a WireGuard peer plus your key. When a
program opens a connection, cloak picks an endpoint (the one this site has
used in the last 20 minutes, else the strategy's next pick), starts a
WireGuard tunnel to it if one isn't already running, and opens the TCP
connection inside it. Every tool above sits on this.

- **One exit per site.** A site (`example.com` with all its subdomains)
  sees one address while you keep using it, as it would from anyone else;
  different sites see different addresses, so they can't link your visits
  to each other by IP. `--sticky 0` changes exit on every connection
  instead, which stands out: one visitor from many addresses at once is
  rare.
- **Userspace WireGuard.** [boringtun](https://github.com/cloudflare/boringtun)
  speaks WireGuard and [smoltcp](https://github.com/smoltcp-rs/smoltcp) is
  the TCP/IP stack inside the tunnel. A tunnel is an ordinary UDP socket, so
  nothing needs root, and many tunnels can be open at once.
- **Lazy.** A tunnel starts the first time it's needed and closes after two
  idle minutes. Thousands of endpoints cost nothing until used.
- **No leaks.** Host names are resolved by the VPN's own DNS server, inside
  the tunnel. If no tunnel works, the connection fails.
- **Failover.** A server that doesn't complete the handshake, or stops
  passing traffic, is benched for 5 minutes and the connection is retried on
  another (up to 5). Problems on the destination's side (a name that
  doesn't exist, a refused port) are *not* blamed on the VPN.
- **Two providers or Tor.** `--entry PROVIDER` runs the exit's tunnel
  inside a tunnel to another provider, so neither sees both ends; `--tor`
  uses Tor's circuits instead, one per site.

## Internet blocked?

If your internet stopped working and you use `cloak up`, it's most likely
the kill switch, doing its job: it blocks everything that would leave
outside the VPN while the VPN isn't working (from boot until it's up,
after a crash, after a failed start). Every `cloak` command says so first,
with the fix. To get out (Windows: the same without `sudo`, in an
Administrator terminal):

```sh
sudo cloak up       # start the VPN: everything works again, through it
sudo cloak down     # or lift the kill switch: traffic goes out directly
cloak status        # why the VPN isn't up
```

`cloak help kill-switch` explains it all offline, and the same text is in
`KILL-SWITCH-HELP.txt` next to `vpn.toml` (`/etc/cloak`, or
`%ProgramData%\cloak` on Windows). If the `cloak` command itself is gone
or broken, these lift the kill switch with the system's own tools:

| | Commands |
|---|---|
| Linux | `sudo nft delete table inet cloak_vpn`<br>`sudo umount /etc/resolv.conf` ("not mounted" is fine)<br>`sudo systemctl disable --now cloak-vpn.service cloak-vpn-killswitch.service` |
| macOS | `sudo pfctl -a com.apple/cloak-vpn -F all`<br>`sudo networksetup -setdnsservers Wi-Fi empty` (and so for each service `networksetup -listallnetworkservices` lists)<br>`sudo launchctl bootout system /Library/LaunchDaemons/cloak-vpn-killswitch.plist`<br>`sudo launchctl bootout system /Library/LaunchDaemons/cloak-vpn.plist` |
| Windows (Administrator terminal) | `powershell -ExecutionPolicy Bypass -File "%ProgramData%\cloak\cloak-vpn-unblock.ps1"`<br>`sc.exe config cloak-vpn start= disabled` |

[troubleshooting.md](docs/troubleshooting.md#internet-blocked-the-kill-switch)
has the whole text for each system, and what else can go wrong.

## Documentation

[docs/README.md](docs/README.md) is the index. The main pages:

| | |
|---|---|
| [cli.md](docs/cli.md) | Every command and option |
| [configuration.md](docs/configuration.md) | Files, folders and environment variables, per system |
| [providers.md](docs/providers.md) | Setting up each VPN provider |
| [agent-tools.md](docs/agent-tools.md) | `cloak fetch` and `cloak search`: the web for people and agents |
| [send.md](docs/send.md) | Sending, chat, contacts, groups, sharing, sealing, devices, the relay |
| [code.md](docs/code.md) | `cloak code`: the coding agent |
| [agents.md](docs/agents.md) | `cloak mcp` and `cloak agent`: profiles, audit log, credentials, memory |
| [system-vpn.md](docs/system-vpn.md) | `cloak up`, rules, apps, blocklists, kill switch, multihop, obfuscation |
| [desktop.md](docs/desktop.md) | The desktop app |
| [security.md](docs/security.md) | Threat model, who sees what, cryptography, the warrant canary |
| [python.md](docs/python.md), [library.md](docs/library.md) | Python and Rust |
| [building.md](docs/building.md) | From source, features, verifying downloads, releasing |
| [testing.md](docs/testing.md) | The tests, and the simulation tests' guarantees |
| [troubleshooting.md](docs/troubleshooting.md) | A blocked internet, `cloak doctor` and what errors mean |
| [CHANGELOG.md](CHANGELOG.md) | What changed in each release |

The website has an overview of each part, and
[llms-full.txt](https://cloak-rs.com/llms-full.txt) is every page and
document in one file.

## Trust: releases and the warrant canary

- Release files are built by GitHub Actions from the tagged commit, with
  signed build provenance and a Sigstore-signed `SHA256SUMS`; the Linux
  x86_64 build is checked to be reproducible
  ([how to check a download](docs/building.md#verifying-a-download)).
- **Warrant canary.** Once a month the maintainer signs a statement that
  no warrants, gag orders, searches or backdoor requests have been
  received and no user data disclosed:
  [canary.txt](https://cloak-rs.com/canary.txt), signed by
  `3996EED660E2695DB052258D6A6E2EF9D8801F24`
  ([pubkey.txt](https://cloak-rs.com/pubkey.txt)). Check it with
  `gpg --import pubkey.txt && gpg --verify canary.txt`, and that it's less
  than a month old ([more](docs/security.md#the-warrant-canary)).
- cloak never phones home: no telemetry, no update checks.

## Limitations

- **TCP only.** UDP other than DNS isn't carried: no QUIC/HTTP3, WebRTC,
  games or calls through the VPN. Neither is ICMP, so `ping` doesn't work.
  Under `cloak up`, `udp = "direct"` (Linux) lets UDP out around the VPN,
  from your real address (STUN stays blocked, so websites can't learn it
  through WebRTC); by default it's blocked.
- **A VPN hides your address, not your identity.** Cookies, logins,
  fingerprints and habits still identify you, and the VPN provider sees
  both who you are and where you go. A model provider sees your prompts
  and your account.
- **`cloak run` is Linux only**, and can't reach your own machine or LAN
  from inside.
- **`cloak up` on macOS and Windows is newer** and has seen less use.
  So is `cloak code`'s sandbox on macOS; on Windows it has no file or
  network isolation.
- **IPv4 or IPv6 per tunnel** follows what your provider assigned; most hand
  out IPv4 only, and `cloak up` refuses IPv6.
- **Only `cloak curl`, `fetch`, `search` and Python look like a browser.**
  Programs run through `run`, `socks` or `up` keep their own TLS
  fingerprint.
- Apart from IVPN and Proton, the providers were built from their
  documentation and haven't been tried with real accounts. Reports are
  welcome.

## The crates

| Crate | What it is |
|---|---|
| [`cloak-cli`](crates/cloak-cli) | `cloak`: every tool behind one command |
| [`cloak-curl`](crates/cloak-curl) | A `curl`-like command line tool |
| [`cloak-tunnel`](crates/cloak-tunnel) | `run`, `socks` and `connect` |
| [`cloak-vpn`](crates/cloak-vpn) | The system-wide VPN |
| [`cloak-send`](crates/cloak-send) | End-to-end encrypted transfers, chat and messages, and the relay |
| [`cloak-web`](crates/cloak-web) | Private web fetch and search, cleaned for language models (`cloak fetch`, `cloak search`) |
| [`cloak-agents`](crates/cloak-agents) | Agent tools, an egress policy, an encrypted audit log, a credential broker, memory and an MCP server |
| [`cloak-code`](crates/cloak-code) | `cloak code`, the coding agent |
| [`cloak-reqwest`](crates/cloak-reqwest) | Rust library: a [`reqwest`](https://docs.rs/reqwest) client whose connections go through the VPN pool |
| [`cloak-requests` on PyPI](crates/cloak-py) | Python bindings |
| [`cloak-policy`](crates/cloak-policy), [`cloak-netstack`](crates/cloak-netstack) | Building blocks: rules and blocklists; the userspace TCP/IP stack |
| [`relay-worker`](relay-worker) | The hosted relay at `relay.cloak-rs.com`, a Rust Cloudflare Worker |
| [`desktop`](desktop) | The desktop app (Tauri) |
| [`cloak-sim`](crates/cloak-sim) | Deterministic simulation tests (not published) |

## Contributing

Issues and pull requests are welcome. Before sending a change, run
`cargo fmt --all`, `cargo clippy --workspace --all-targets --all-features
-- -D warnings` and `CLOAK_KEYCHAIN=off cargo test --workspace`. A change
to cloak-send, or a new privacy claim, should keep the
[simulation tests](docs/testing.md) passing and come with a check of its
own; a failing seed prints the command that replays it. Keep the docs in
step with the change, and run `python3 contrib/llms-full.py` to refresh
the website's `llms-full.txt`.

## License

[MIT](LICENSE): use it for anything, including commercially. Just keep the
license notice with copies of the code.

The one exception is `crates/cloak-reqwest/src/provider/pia_ca.rsa.4096.crt`,
Private Internet Access's public CA certificate, which is included so PIA's
key registration can be checked. It's PIA's, also published under the MIT
license, in
[pia-foss/manual-connections](https://github.com/pia-foss/manual-connections).
