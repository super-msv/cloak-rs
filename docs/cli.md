# Command reference

Every command and option of `cloak`, `cloak-curl`, `cloak-tunnel` and
`cloak-vpn`, as `--help` prints them; the web tools, the agent tools and
cloak code in brief, with their own guides linked. `cloak <COMMAND> --help` (or `-h`)
shows the same on your machine, for every command; it never starts
anything.

- [How commands are named](#how-commands-are-named)
- [How options are read](#how-options-are-read)
- [Start here: setup, vault, doctor](#start-here-setup-vault-doctor)
- [curl](#curl)
- [run, socks, connect](#run-socks-connect)
- [VPN options](#vpn-options) (shared by curl, run, socks, connect and the
  send commands)
- [Tor options](#tor-options)
- [Blocking and routing options (run)](#blocking-and-routing-options-run)
- [End-to-end encrypted: send, receive, chat, …](#end-to-end-encrypted-send-receive-chat-)
- [The system-wide VPN: up, down, status, …](#the-system-wide-vpn-up-down-status-)
- [The web, agents and cloak code: fetch, search, mcp, agent, code](#the-web-agents-and-cloak-code-fetch-search-mcp-agent-code)
- [cloak help kill-switch](#cloak-help-kill-switch)
- [Exit status](#exit-status)

## How commands are named

`cloak` puts every tool behind one command. The tools also exist as their
own programs and crates, with the same options:

| `cloak …` | Same as |
|---|---|
| `cloak curl URL…` | `cloak-curl URL…` |
| `cloak run`, `cloak socks`, `cloak connect` | `cloak-tunnel run`, `socks`, `connect` |
| `cloak tunnel …` | `cloak-tunnel …` (the full command line, with `-v` before the subcommand) |
| `cloak up`, `down`, `status`, `set`, `reset`, `pause`, `resume`, `block`, `allow`, `deny`, `unlist`, `explain`, `monitor`, `reload`, `blocklists`, `check`, `config-example`, `service` | `cloak-vpn up`, … |
| `cloak vpn …` | `cloak-vpn …` (including `cloak vpn setup`) |
| `cloak send`, `receive`, `chat`, `pair`, `message` (`msg`), `share`, `seal`, `open`, `contacts`, `group`, `devices`, `identity`, `backup`, `restore`, `relay` | only in `cloak` (the `cloak-send` crate has no program of its own) |
| `cloak setup`, `cloak vault`, `cloak doctor`, `cloak desktop` | only in `cloak` |
| `cloak help kill-switch` (`help offline`) | `cloak-vpn help kill-switch` |
| `cloak --version` (`-V`, `version`) | prints the version, and for release builds the channel (stable or nightly) |

`cloak help` (or no command) prints a short overview of everything.

While the system VPN's kill switch is blocking the internet (the VPN
isn't running, or can't connect), every `cloak` command first prints a
notice saying so, with the commands that fix it
([troubleshooting.md](troubleshooting.md#internet-blocked-the-kill-switch)).

## How options are read

Each option can come from three places. The first one found wins:

1. The command line.
2. The environment variable shown next to it (`[env: …]` in `--help`).
3. The settings files: every `*.env` file in your settings folder, read in
   name order when the program starts. See
   [configuration.md](configuration.md).

Lists take commas: `--country us,ch`, `CLOAK_COUNTRY=us,ch`. On/off options
take `1`/`0`, `true`/`false`, `yes`/`no` or `on`/`off` in the environment
(`IVPN_MULTIHOP=1`). Country codes are two-letter ISO 3166 codes in any case;
`uk` means `gb`.

Options that are secrets (private keys, passwords, tokens) are never printed
by `--help`, even when they're set.

## Start here: setup, vault, doctor

### cloak setup

```sh
cloak setup          # your credentials, for curl, run, socks and send
sudo cloak setup     # the system-wide VPN's (Windows: an Administrator terminal)
```

Asks which VPN you have (Mullvad, Proton VPN, IVPN, NordVPN, Surfshark,
Windscribe, AirVPN, OVPN, AzireVPN, Private Internet Access, or any
WireGuard `.conf` files), says where to get its WireGuard file, and takes
the file when you drag it into the terminal (or the values typed in). It
saves them, encrypted, as `PROVIDER.env` in your settings folder (as root:
in `/etc/cloak`, `%ProgramData%\cloak` on Windows), then fetches
`https://api.ipify.org` through the VPN to check them.

`cloak setup` takes no options (`--help` only prints what it does).
`cloak vpn setup` is the same.

### cloak vault

```text
cloak vault status          Locked or not, how many files are encrypted, and what
                            isn't and why (--json; --unlock asks for the passphrase,
                            to say whether a duress passphrase is set; --all lists
                            the encrypted files)
cloak vault edit FILE       Change a file in your editor ($VISUAL, $EDITOR, else nano or vim)
cloak vault show FILE       Print a file
cloak vault seal            Encrypt the plaintext files you put there
cloak vault lock            Keep the key under a passphrase (--off: back to the keychain)
cloak vault passphrase      Change the passphrase
cloak vault duress          Set a duress passphrase (--off removes it)
cloak wipe --now            Destroy the key and every encrypted file (--yes: don't ask; --vpn-down: stop the system VPN first)
```

`FILE` is a name in the settings folder (`ivpn.env`) or a path;
`vault edit` creates it if it's missing. `cloak vault` is the same as
`cloak vault status`. Once the folder is encrypted, a plaintext file put
there isn't used until `cloak vault seal` encrypts it, except the
settings you may edit by hand (`code.toml`, `keybindings.json`,
`send/desktop.json`), which are encrypted the next time they're read.
`vault seal` and `vault lock` encrypt those too. See
[configuration.md: the vault](configuration.md#the-vault-encrypted-settings).

`cloak vault status` opens nothing unless asked: a locked vault stays
locked, and whether a duress passphrase is set is shown only with
`--unlock` (or `CLOAK_VAULT_PASSPHRASE`), since only the owner of the real
passphrase may know. Its list of unencrypted files gives each one's
reason; anything without one ("UNENCRYPTED, and shouldn't be") is a file
cloak didn't expect there.

```text
$ cloak vault status
settings folder: /home/sam/.config/cloak
key: locked with your passphrase (vault.lock); every command that needs it asks
duress passphrase: only shown once you unlock (`cloak vault status --unlock`)
encrypted: 14 files
unencrypted on purpose:
  AGENTS.md
      instructions you write yourself (or ask for with `#`): kept as you wrote them, for your editor; ...
  tor/ (9 files)
      Tor's own state and directory cache, kept by the Tor library: ...
in the cache folder (/home/sam/.cache/cloak), unencrypted on purpose:
  servers/ (2 files)
      public server lists from your VPN providers' own APIs ...
nothing else of cloak's is unencrypted.
```

`--json` gives `locked`, `open`, `keeper` (`passphrase`, `keychain`,
`file` or `null`), `duress` (`true`, `false`, or `null` when not
unlocked), `encrypted` (a count), `unencrypted` and `cache` (each
`{path, name, why, expected}`) and `unexpected` (a count).

### cloak doctor

A leak test. Each line is `ok`, `warn` or `fail`; the exit status is 1 if
any check failed.

| Option | What it does |
|---|---|
| `--compare-direct` | Also fetch your address directly, without the VPN, to compare it with the VPN's and with the DNS servers seen. The echo service then sees your real address |
| `--json` | Print the results as JSON |

`--leaks` runs a leak test instead that needs no outside "what's my IP"
site: the exits of `cloak curl`/`run`/`tunnel` and of the system VPN
(through the VPN only, against cloak's own echo endpoint, `--echo URL` to
use another), DNS resolvers and open DNS sockets, IPv6, WebRTC's STUN, the
kill switch (tested in a throwaway namespace on Linux) and the system VPN's
firewall rules. `--offline` sends nothing at all. Each line is `PASS`,
`WARN`, `FAIL` (with its fix) or `SKIP`; see
[system-vpn.md](system-vpn.md#checking-for-leaks) for a transcript.

| Option | What it does |
|---|---|
| `--leaks` | The self-contained leak test |
| `--offline` | With `--leaks`: only checks that send nothing |
| `--echo URL` | With `--leaks`: where to ask which address the VPN's exit has (default `https://relay.cloak-rs.com/ip`) |

It also takes every [VPN option](#vpn-options), to test other settings than
the saved ones. What it checks (your address, DNS, IPv6, the system VPN
and its kill switch, UDP, containers, pushed routes, your settings,
versions, and how messaging reaches the relay) is described in
[troubleshooting.md](troubleshooting.md#cloak-doctor).

## curl

`cloak curl [OPTIONS] [URLS]...`, or `cloak-curl`. A `curl` whose
connections go out through the VPN pool. Each URL is fetched on a new
connection; URLs on the same site share an endpoint.

| Option | Env var | Default | What it does |
|---|---|---|---|
| `-X, --request METHOD` |  |  | Request method to use |
| `-H, --header HEADERS` |  |  | Extra header, e.g. "Accept: text/html". Repeatable |
| `-d, --data DATA` |  |  | HTTP POST data. `@file` reads a file (newlines stripped), `@-` reads stdin |
| `--data-binary DATA` |  |  | Like --data, but `@file` contents are sent unchanged |
| `--data-raw DATA` |  |  | Like --data, without `@file` handling |
| `--json JSON` |  |  | POST JSON data (sets Content-Type and Accept). `@file` reads a file |
| `-o, --output OUTPUT` |  |  | Write the body to this file instead of stdout |
| `-i, --include` |  |  | Include response headers in the output |
| `-I, --head` |  |  | Fetch headers only (HEAD request) |
| `-L, --location` |  |  | Follow redirects |
| `--max-redirs N` |  | `50` | Maximum redirects to follow with -L |
| `-s, --silent` |  |  | Silent mode: no error messages |
| `-S, --show-error` |  |  | With -s, still show errors |
| `-v, --verbose` |  |  | Show the request, response headers and the VPN endpoint used (on stderr) |
| `-f, --fail` |  |  | Fail with exit code 22 on HTTP errors (status >= 400), printing no body |
| `-m, --max-time SECONDS` |  |  | Maximum time in seconds for each request |
| `--connect-timeout SECONDS` |  |  | Maximum time in seconds to set up a connection, VPN tunnel included |
| `-A, --user-agent USER_AGENT` |  | the impersonated browser's, or Chrome on Windows's with `none` | User-Agent header to send |
| `-u, --user USER` |  |  | Basic auth credentials, "user:password" |
| `-k, --insecure` |  |  | Allow insecure TLS connections (skip certificate checks) |
| `--compressed` |  |  | Request a compressed response and decompress it (always on when looking like a browser, as browsers do) |
| `--impersonate BROWSER` | `CLOAK_IMPERSONATE` | `chrome` (`none` without the `impersonate` feature) | Look like this browser to websites: its TLS handshake, HTTP/2 settings and headers (User-Agent included, unless -A is given). `chrome`, `firefox`, or `none` for a plain Rust client |
| `-V, --version` |  |  | Print version |

Plus the [VPN options](#vpn-options) and [Tor options](#tor-options).
Responses are decompressed automatically (gzip, brotli, deflate, zstd).

```sh
cloak curl https://ipinfo.io/ip                          # GET to stdout
cloak curl -sS -L -o page.html https://example.com       # follow redirects, save
cloak curl -i -H 'Accept: application/json' https://api.example.com/items
cloak curl -X PUT --json '{"name":"x"}' https://api.example.com/items/1
cloak curl -d @form.txt -u user:pass https://example.com/login
cloak curl -v https://example.com                        # shows the endpoint used
cloak curl --impersonate firefox https://example.com
```

Exit codes follow curl's; see [Exit status](#exit-status).

## run, socks, connect

Options that apply to all three: `-v, --verbose` (log which VPN endpoint
each connection uses, to stderr), the [VPN options](#vpn-options) and the
[Tor options](#tor-options).

### run

`cloak run [OPTIONS] [-- PROGRAM ARGS...]`, or `cloak-tunnel run`.

Runs a program with all of its network traffic going through the VPN. The
program gets its own network namespace: every TCP connection it makes goes
out through the VPN pool, DNS is resolved inside the VPN, and if cloak stops
the program has no network at all. Other UDP (QUIC, WebRTC) and ICMP (ping)
are not supported. Linux only; needs unprivileged user namespaces, but not
root.

`run` also takes the [blocking and routing options](#blocking-and-routing-options-run).
The exit status is the program's own: 127 if it couldn't be started, 128+N
if a signal N killed it.

Local services that could make connections for the program outside the
VPN are hidden from it: the D-Bus system and session buses
(`DBUS_SESSION_BUS_ADDRESS` is set to `disabled:`), systemd's user
manager, Docker, Podman, containerd, snapd, GnuPG's dirmngr and gvfsd.
So notifications, the Secret Service keyring, portals and opening links
in your browser don't work inside `run`; your display and sound do.
`--allow-socket PATH` lets one through.

```sh
cloak run -- curl https://ipinfo.io/ip
cloak run --country ch -- git push
cloak run --block default -- firefox --no-remote -P cloak
cloak run -- bash                 # a shell where everything is on the VPN
```

### socks

`cloak socks [OPTIONS]`, or `cloak-tunnel socks`. A SOCKS5 proxy that sends
each connection through the VPN. Point programs at it with remote DNS
(`socks5h://`), so names are resolved inside the VPN.

| Option | Env var | Default | What it does |
|---|---|---|---|
| `--listen ADDR` | `CLOAK_SOCKS_LISTEN` | `127.0.0.1:1080` | Address to listen on. Anything that can reach it can use your VPN, so keep it on 127.0.0.1 unless you add --auth |
| `--auth USER:PASSWORD` | `CLOAK_SOCKS_AUTH` |  | Require this "user:password" from clients |

```sh
cloak socks
curl --proxy socks5h://127.0.0.1:1080 https://ipinfo.io/ip
```

**Each SOCKS5 login is its own isolation key**, as with Tor's
`IsolateSOCKSAuth`: connections with different usernames or passwords
get their own endpoint for a site (and their own Tor circuits), so the
site can't link them by address. Without `--auth`, any login is taken;
with `--auth user:pw`, the username may be `user+KEY` (any `KEY`) with the
same password. In a browser, a login per first-party site (some browsers
and extensions do this) keeps the third parties on different sites
apart.

### connect

`cloak connect [OPTIONS] HOST PORT`, or `cloak-tunnel connect`. Opens one
connection through the VPN and relays it on stdin/stdout, like `nc`. For SSH
(and so `git` over SSH):

```ssh-config
Host github-vpn
    HostName github.com
    User git
    ProxyCommand cloak-tunnel connect %h %p
```

## VPN options

`cloak curl`, `run`, `socks`, `connect`, `doctor`, `set` (as the arguments
after it), the send commands, and the Python package (as keyword arguments,
`-` written `_`) all take these. Each provider's options only matter if its
key (or login) is set; every provider with credentials joins the pool.
[providers.md](providers.md) says where to get each value.

### Providers

| Option | Env var | Default | What it does |
|---|---|---|---|
| `--ivpn-key KEY` | `IVPN_PRIVATE_KEY` |  | IVPN WireGuard private key (base64) |
| `--ivpn-preshared-key KEY` | `IVPN_PRESHARED_KEY` |  | Preshared key that IVPN pairs with the private key, if any (base64). IVPN's servers need it |
| `--ivpn-address IP` | `IVPN_ADDRESS` |  | IP address IVPN assigned to the key |
| `--ivpn-country CODES` | `IVPN_COUNTRY` |  | Only use IVPN servers in these countries (exit countries with multi-hop) |
| `--ivpn-port PORT` | `IVPN_PORT` | `2049` | UDP port for IVPN servers (single-hop): e.g. 53, 80, 443, 2049 |
| `--ivpn-multihop` | `IVPN_MULTIHOP` |  | Route IVPN traffic through two servers in different countries |
| `--ivpn-entry-country CODES` | `IVPN_ENTRY_COUNTRY` |  | With --ivpn-multihop, only enter through these countries |
| `--proton-key KEY` | `PROTON_PRIVATE_KEY` |  | Proton WireGuard private key (base64), usable on every Proton server |
| `--proton-address IP` | `PROTON_ADDRESS` | `10.2.0.2` | The Address from the Proton config the key came from |
| `--proton-dir DIR` | `PROTON_CONFIG_DIR` |  | Directory of Proton VPN WireGuard .conf files (instead of the server list) |
| `--proton-country CODES` | `PROTON_COUNTRY` |  | Only use Proton servers that exit in these countries |
| `--proton-secure-core` | `PROTON_SECURE_CORE` |  | Use Proton's Secure Core servers (enter via CH/IS/SE, exit elsewhere) |
| `--proton-free-only` | `PROTON_FREE_ONLY` |  | Use only servers on Proton's free plan |
| `--mullvad-key KEY` | `MULLVAD_PRIVATE_KEY` |  | Mullvad WireGuard private key (base64), from its WireGuard config generator |
| `--mullvad-address IP` | `MULLVAD_ADDRESS` |  | The Address from the Mullvad config the key came from |
| `--mullvad-country CODES` | `MULLVAD_COUNTRY` |  | Only use Mullvad servers in these countries (exit countries with multi-hop) |
| `--mullvad-port PORT` | `MULLVAD_PORT` | `51820` | UDP port for Mullvad servers (single-hop): 51820, 53, 123, or most of 4000-60000 |
| `--mullvad-owned-only` | `MULLVAD_OWNED_ONLY` |  | Use only servers Mullvad owns (not rented) |
| `--mullvad-multihop` | `MULLVAD_MULTIHOP` |  | Route Mullvad traffic through two servers in different countries (needs --mullvad-entry-country) |
| `--mullvad-entry-country CODES` | `MULLVAD_ENTRY_COUNTRY` |  | With --mullvad-multihop, enter through these countries |
| `--nordvpn-key KEY` | `NORDVPN_PRIVATE_KEY` |  | NordVPN NordLynx private key (base64) |
| `--nordvpn-token TOKEN` | `NORDVPN_TOKEN` |  | NordVPN access token, used to fetch the NordLynx private key instead of --nordvpn-key |
| `--nordvpn-address IP` | `NORDVPN_ADDRESS` | `10.5.0.2` | In-tunnel address for NordVPN (the same for everyone) |
| `--nordvpn-country CODES` | `NORDVPN_COUNTRY` |  | Only use NordVPN servers in these countries |
| `--nordvpn-p2p` | `NORDVPN_P2P` |  | Use NordVPN's P2P servers instead of its standard ones |
| `--surfshark-key KEY` | `SURFSHARK_PRIVATE_KEY` |  | Surfshark WireGuard private key (base64), from Manual setup |
| `--surfshark-address IP` | `SURFSHARK_ADDRESS` | `10.14.0.2` | The Address from a Surfshark WireGuard config |
| `--surfshark-country CODES` | `SURFSHARK_COUNTRY` |  | Only use Surfshark servers in these countries |
| `--windscribe-key KEY` | `WINDSCRIBE_PRIVATE_KEY` |  | Windscribe WireGuard private key (base64), from its config generator |
| `--windscribe-preshared-key KEY` | `WINDSCRIBE_PRESHARED_KEY` |  | The PresharedKey from the same Windscribe config |
| `--windscribe-address IP` | `WINDSCRIBE_ADDRESS` |  | The Address from the same Windscribe config |
| `--windscribe-country CODES` | `WINDSCRIBE_COUNTRY` |  | Only use Windscribe servers in these countries |
| `--windscribe-port PORT` | `WINDSCRIBE_PORT` | `443` | UDP port for Windscribe servers: 53, 80, 123, 443, 1194 or 65142 |
| `--windscribe-free-only` | `WINDSCRIBE_FREE_ONLY` |  | Use only the locations on Windscribe's free plan |
| `--airvpn-key KEY` | `AIRVPN_PRIVATE_KEY` |  | AirVPN WireGuard private key (base64), from the Config Generator |
| `--airvpn-preshared-key KEY` | `AIRVPN_PRESHARED_KEY` |  | The PresharedKey from the same AirVPN config |
| `--airvpn-address IP` | `AIRVPN_ADDRESS` |  | The Address from the same AirVPN config |
| `--airvpn-country CODES` | `AIRVPN_COUNTRY` |  | Only use AirVPN servers in these countries |
| `--airvpn-port PORT` | `AIRVPN_PORT` | `1637` | UDP port for AirVPN servers: 1637 or 47107 |
| `--ovpn-key KEY` | `OVPN_PRIVATE_KEY` |  | OVPN WireGuard private key (base64), from a downloaded OVPN WireGuard config |
| `--ovpn-address IP` | `OVPN_ADDRESS` |  | The Address from the same OVPN config |
| `--ovpn-country CODES` | `OVPN_COUNTRY` |  | Only use OVPN servers in these countries |
| `--azirevpn-key KEY` | `AZIREVPN_PRIVATE_KEY` |  | AzireVPN WireGuard private key (base64), from a downloaded AzireVPN config |
| `--azirevpn-address IP` | `AZIREVPN_ADDRESS` |  | The Address from the same AzireVPN config |
| `--azirevpn-country CODES` | `AZIREVPN_COUNTRY` |  | Only use AzireVPN locations in these countries |
| `--pia-user USER` | `PIA_USER` |  | Private Internet Access username (p1234567); registers a key on one server per region at startup |
| `--pia-pass PASSWORD` | `PIA_PASS` |  | Private Internet Access password |
| `--pia-country CODES` | `PIA_COUNTRY` |  | Only use PIA regions in these countries (fewer key registrations) |
| `--pia-port-forward-only` | `PIA_PORT_FORWARD_ONLY` |  | Use only PIA regions that support port forwarding |
| `--wg-config [NAME=]PATH` | `CLOAK_WG_CONFIG` |  | Any WireGuard (wg-quick) .conf file, or a directory of them. Repeatable. Prefix with a provider name to label the endpoints, e.g. `warp=./wgcf-profile.conf` (default label: `wireguard`). In the environment, separate several with `;`. Each file needs a `DNS =` line |

### Choosing servers

| Option | Env var | Default | What it does |
|---|---|---|---|
| `--country CODES` | `CLOAK_COUNTRY` |  | Only use servers whose traffic exits in these countries, across all providers (e.g. "us,ch"). For multi-hop routes this is the exit country. Endpoints of unknown country (plain `--wg-config` files) are left out once this is set |
| `--provider NAMES` | `CLOAK_PROVIDER` |  | Only use these providers' servers (comma-separated names as in --list-endpoints, e.g. "proton,mullvad", or --wg-config labels) |
| `--entry PROVIDER[:COUNTRY]` | `CLOAK_ENTRY` |  | Multihop across providers: reach every exit through a tunnel to this provider, e.g. "ivpn", or "ivpn:ch,se" to enter in those countries. It sees your address, the exit sees your destinations, neither sees both. Its credentials must be set too; its servers then serve only as entries. See [system-vpn.md](system-vpn.md#multihop-across-providers) |
| `--obfuscate MODE` | `CLOAK_OBFUSCATE` |  | Disguise WireGuard on networks that block or flag it. `tcp`: WireGuard inside TCP to port 443, with Mullvad's udp-over-tcp (Mullvad). `port`: UDP port 443 (IVPN, Windscribe) or 53 (Mullvad). It applies to the servers this machine connects to (with --entry, the entry provider's); other providers' servers there are an error. See [system-vpn.md](system-vpn.md#networks-that-block-vpns) |
| `--quantum-resistant` (`--pq`) | `CLOAK_QUANTUM_RESISTANT` |  | Add a post-quantum key exchange to each tunnel: an ML-KEM-1024 preshared key negotiated inside the tunnel, with a fresh WireGuard key per tunnel. Only Mullvad offers it (IVPN users can make a post-quantum preshared key by hand: [providers.md](providers.md#ivpn)); other servers are left out, and if the exchange fails the server isn't used (no fallback). Opt-in for now. See [security.md](security.md#post-quantum-tunnels) |
| `--bootstrap-dns RESOLVERS` | `CLOAK_BOOTSTRAP_DNS` | `quad9,mullvad,cloudflare` | How cloak looks up the names it needs before a tunnel exists (providers' APIs, servers' names): DNS over HTTPS to these resolvers, in order, at addresses built in. `quad9`, `mullvad`, `cloudflare`, or `https://HOST[:PORT][/PATH]@IP[+IP]` for another (its address given, so no lookup is needed to reach it). `system`: plain DNS with your system's resolver, which anyone on your network can read. See [security.md](security.md#what-goes-out-without-the-vpn-today) |
| `--strategy NAME` | `CLOAK_STRATEGY` | `round-robin` | How a new site (or, with --sticky 0, each connection) picks its VPN endpoint. `round-robin` takes the next one; `sequential` stays on one until it fails; `random` picks uniformly among all endpoints; `provider-weighted` first picks a provider (evenly, or by --provider-weight), then a random endpoint within it |
| `--provider-weight WEIGHTS` |  |  | Provider weights for --strategy provider-weighted, e.g. "ivpn=2,proton=1". Unlisted providers weigh 1; 0 excludes one |
| `--sticky SECONDS` | `CLOAK_STICKY` | `1200` | Keep each site (example.com, with all its subdomains) on the same VPN endpoint until it goes unused for this many seconds; different sites still get different endpoints. 0 gives every connection a fresh pick, which sites can notice: one visitor from many addresses is rare |
| `--no-shuffle` |  |  | Keep providers' servers in listing order instead of shuffling them |
| `--list-endpoints` |  |  | Print the VPN endpoints that would be used, then exit |

## Tor options

`cloak curl`, `run`, `socks`, `connect` and the send commands take these
(in `cloak` and the release binaries; the separate crates need
`--features tor`).

| Option | Env var | What it does |
|---|---|---|
| `--tor` | `CLOAK_TOR` | Send connections over Tor instead of out of a VPN server: they leave from Tor exit relays, each site on its own circuits, and names are looked up by the exit. Your network and the first Tor relay see your address; see --tor-over-vpn. Slower than a VPN, and many sites block or challenge Tor |
| `--tor-over-vpn` | `CLOAK_TOR_OVER_VPN` | Like --tor, reaching Tor through the VPN: the first Tor relay sees a VPN address instead of yours, and your network sees only WireGuard |
| `--tor-bridge LINE` | `CLOAK_TOR_BRIDGES` | Enter Tor through this bridge (repeatable), for networks that block Tor. Implies `--tor`. `ADDRESS:PORT FINGERPRINT` for a plain bridge, `TRANSPORT ADDRESS:PORT FINGERPRINT KEY=VALUE...` for one behind a pluggable transport (a leading `Bridge` is fine). With bridges set, Tor is never entered any other way. In the environment, separate several with `;`; the variable alone doesn't turn Tor on, it sets the bridges for whenever Tor is used |
| `--tor-transport NAME=PATH` | `CLOAK_TOR_TRANSPORTS` | The program for a pluggable transport, as Tor's `ClientTransportPlugin` names one: `obfs4=/usr/bin/lyrebird`, `snowflake=/usr/bin/snowflake-client`, `obfs4,webtunnel=/opt/lyrebird` (repeatable; `;` between several in the environment). A bare name is looked up on `PATH`. Never bundled: you install it. Needs a build with pluggable transports (the release binaries; from source, `--features tor-pt`) |

### Bridges and pluggable transports

Where Tor is blocked, [bridges](https://bridges.torproject.org) are
unlisted entry relays. Plain bridges need nothing else:

```sh
cloak curl --tor-bridge "192.0.2.10:443 4352E58420E68F5E40BF7C74FADDCCD9D1349413" https://example.com
```

Most bridges hide behind a **pluggable transport** (obfs4, snowflake,
webtunnel), which makes Tor look like something else. The transport is a
separate program that cloak starts, the way Tor does. cloak doesn't
include it, so install it first:

| Transport | Program | Where to get it |
|---|---|---|
| obfs4, webtunnel, meek_lite | lyrebird (formerly obfs4proxy) | your system's `lyrebird` or `obfs4proxy` package, or the copy inside Tor Browser (`Browser/TorBrowser/Tor/PluggableTransports/lyrebird` in its folder on Linux and Windows, `Tor Browser.app/Contents/MacOS/Tor/PluggableTransports/lyrebird` on macOS) |
| snowflake | lyrebird, or snowflake-client | lyrebird runs snowflake too (Tor Browser uses its lyrebird for it and has no separate snowflake-client); or your system's `snowflake-client` package |

```sh
cloak curl --tor-transport obfs4=/usr/bin/lyrebird \
  --tor-bridge "obfs4 192.0.2.55:38114 316E643333645F6D79216558614D3931657A5F5F cert=… iat-mode=0" \
  https://example.com
```

For every tool at once, put them in a settings file (`cloak vault edit
tor.env`):

```sh
CLOAK_TOR_BRIDGES="obfs4 192.0.2.55:38114 316E… cert=… iat-mode=0;obfs4 198.51.100.7:443 0123… cert=… iat-mode=0"
CLOAK_TOR_TRANSPORTS="obfs4=/usr/bin/lyrebird"
```

Then whenever a tool uses Tor (`--tor`, or on its own because no VPN is
set up) it goes through those bridges and never straight to Tor's public
relays. `--list-endpoints` ends with a `tor bridges` line, and `cloak
socks` says "entered through 2 bridges (obfs4)".

If something's missing, cloak won't start Tor without the bridges. It
says what to do instead: a transport with no program set or not
installed names the program and where to get it, and a build without
pluggable transports says to use a release build or `--features tor-pt`.
A transport program makes its own connections, which cloak can't send
through its VPN, so `--tor-over-vpn` takes plain bridges only.

### Onion services

With Tor, `.onion` addresses work in `cloak curl`, `fetch`, `socks`,
`run` and `connect`, and in cloak-code's web tools when they go over Tor:
the connection is made inside Tor, with no exit and no lookup. Without
Tor, an onion address fails at once, saying to use `--tor`. It's never
looked up anywhere: not with DNS over HTTPS, plain DNS, the system's
resolver or the VPN's resolver. The system-wide VPN answers onion lookups
with "no such name". To reach onion services there, use `cloak run --tor`
or `cloak socks --tor`.

## Blocking and routing options (run)

Only `cloak run` takes these. The system-wide VPN has its own (its config
file, `cloak block`, `allow`, `deny`).

| Option | Env var | What it does |
|---|---|---|
| `--block LISTS` | `CLOAK_BLOCK` | Block lookups of domains on these lists: `default` (ads, trackers, malware), presets such as gafam or google (see --list-blocklists), URLs or files, comma-separated. Downloaded through the VPN, cached a day |
| `--block-host HOSTS` | `CLOAK_BLOCK_HOST` | Also block these hosts (with their subdomains; `*` wildcards work) |
| `--allow-host HOSTS` | `CLOAK_ALLOW_HOST` | Never block these hosts, whatever the lists say |
| `--list-blocklists` |  | List the blocklist presets and exit |
| `--direct-host HOSTS` | `CLOAK_DIRECT_HOST` | Connect to these hosts directly instead of through the VPN (with their subdomains; `*` wildcards work). They see your real address |
| `--allow-socket PATH` | | Let the program use this Unix socket (or folder of them) after all; see [run](#run) for the ones hidden. Repeatable |

The presets are listed in [system-vpn.md](system-vpn.md#blocklists).

## End-to-end encrypted: send, receive, chat, …

[send.md](send.md) explains how these fit together. Every command here that
reaches the relay also takes:

| Option | Env var | Default | What it does |
|---|---|---|---|
| `--relay URL` | `CLOAK_RELAY` | `wss://relay.cloak-rs.com` | The relay to use: `wss://host[:port]` or `ws://host:port` |
| `--direct` | `CLOAK_SEND_DIRECT` | | Reach the relay directly, not through the VPN or Tor: the relay then sees your address (never your content) |
| `-v, --verbose` | | | Show what's going on, each line with the seconds since the start |

and the [VPN options](#vpn-options) and [Tor options](#tor-options) for the
route to the relay.

How they reach the relay, never directly unless you ask:

| Your setup | Route |
|---|---|
| A VPN set up | Through it, each mailbox and channel from its own endpoint |
| `--tor` / `--tor-over-vpn` | Over Tor |
| No VPN set up | Over Tor (built into `cloak`; the first use starts Tor, which takes a while). `-v` says so |
| `--direct` or `CLOAK_SEND_DIRECT=1` | Directly |
| Settings that exist but can't be decrypted | Not at all: unlock them, or use `--tor` or `--direct` |
| A relay on this machine (`localhost`, `127.0.0.1`) | Directly (nothing leaves the machine) |

If Tor can't be reached, the error says how to connect directly instead.
`cloak doctor` shows which way it would go.

While watching (`receive --watch`, offline chat), a notification from the
relay is acted on after a random 3 to 60 seconds, so the fetch can't be
matched to the watching connection by its timing; a chat on screen
fetches within 0 to 3 seconds. `CLOAK_SEND_FETCH_DELAY` (seconds) caps
both; `0` fetches at once.

| Command | What it does |
|---|---|
| `cloak send PATH` | Send a file, a folder, or stdin (`-`). Prints a code for the other side. `--to NAME`: to a contact, no code (`@GROUP` for a group); left in their mailbox if they're not waiting (bigger than a mailbox takes, 32 MB: it waits for them). `--wait` (with `--to`): wait for them instead of leaving it. `--require-fs` (with `--to`): don't leave it unless it's forward secret (only their prekeys can open it). Photos, PDFs and office files go without their metadata, from a copy, and it says what was removed; `--keep-metadata` sends them as they are. `--pad`: pad the total to a Padmé size, so its exact size doesn't show (live, with cloak 0.8 or later on the other side) |
| `cloak receive [CODE]` | Receive with a code; without one, collect what your contacts and groups left you, marking items "not forward secret" or "sender unverified" when they came to your long-term key. `--from NAME`: from one contact: a live send from them if they're waiting to send, and what they left; with neither, wait for them. `-o, --output PATH` (`-` for stdout; default: its own name, here). `-y, --yes`: accept without asking. `-w, --watch`: keep watching for messages and files from your contacts (or `--from`). `--notify` (with `--watch`): a desktop notification for each (who from, not what). `--port PORT`: for a shared port, the port to open here (default: the same number, or any free one) |
| `cloak chat [CODE\|NAME\|@GROUP]` | Without an argument, start a chat and print a code. With a code, join. With a contact's name or `@group`, chat with them (offline: what you type goes to their mailbox). Type a line and press Enter; Ctrl-D leaves. `--cover [SECONDS]` (`CLOAK_COVER`): cover traffic, dummy frames at random moments (every second on average, or SECONDS) so when you type doesn't show; about 1 MB an hour ([security.md](security.md#cover-traffic)) |
| `cloak pair [CODE]` | Pair once with someone. Without a code, prints one; the other side runs `cloak pair CODE`. `--name NAME`: what to save them as (asked otherwise). Both sides show a safety number to compare |
| `cloak message NAME [TEXT]...` (`msg`) | Leave a message in a contact's mailbox (`@GROUP` for a group). Without TEXT, reads stdin. `--require-fs`: don't leave it unless it's forward secret |
| `cloak share PORT` | Share a local TCP port (or `HOST:PORT` on your LAN). Without `--to`, prints a code; the other side runs `cloak receive CODE`. `--to NAME`: for a contact, who runs `cloak receive --from YOU` |
| `cloak seal FILE` | Encrypt a file (`-` for stdin) as an age file. `--to NAME\|KEY` (repeat; a contact, `me`, or an `age1…` key), or `-p, --passphrase` (asked for, or `$CLOAK_PASSPHRASE`). `-o, --output PATH` (`-` for stdout; default `FILE.age`). Removes the file's metadata first, like `send` (`--keep-metadata`: not). Doesn't use the relay |
| `cloak open FILE` | Open a sealed file (`-` for stdin). `-o, --output PATH` (`-` for stdout; default: the name without `.age`). Asks for a passphrase if it needs one (or `$CLOAK_PASSPHRASE`). Doesn't use the relay |
| `cloak contacts` | List contacts with their safety numbers, and your own age keys |
| `cloak contacts remove NAME` | Forget a contact |
| `cloak contacts timer NAME [TIME]` | Show or set disappearing messages with a contact (or `@group`): a number and a unit (`s`, `m`, `h`, `d`, `w`: `30m`, `8h`, `1d`, `1w`) from 30 seconds to a year, or `off` |
| `cloak group` | List your groups |
| `cloak group new NAME MEMBERS...` | Start a group with some of your contacts |
| `cloak group add GROUP MEMBERS...` | Add contacts to a group |
| `cloak group remove GROUP MEMBERS...` | Remove members (the group gets new keys: they can't read what comes after) |
| `cloak group leave GROUP` | Leave a group |
| `cloak group show GROUP` | Who's in a group, and who added whom |
| `cloak group timer GROUP [TIME]` | Disappearing messages in a group, for everyone |
| `cloak devices` | Whether this identity is linked to other devices |
| `cloak devices link [CODE]` | Without a code, on the device you've been using: prints one. With it, on the new device: copies your identity and contacts. `--replace`: replace the new device's own identity and contacts |
| `cloak devices list` | This identity's devices, as this one knows them, with their IDs |
| `cloak devices remove ID` | Unlink one of your other devices (the ID, or its start): your contacts stop sending to it. It still has your identity key, so for a lost or stolen device this isn't enough |
| `cloak identity` | Your identity key (and, after a change, until when the old one is kept) |
| `cloak identity rotate` | Change your identity key: contacts, group members and your linked devices get the new one from the old, and keep you as verified; the old key reads what was sent to it for 7 days 2 hours more, then it's deleted. Again: tells whoever wasn't reached |
| `cloak backup FILE` | Write identity, contacts, groups and the rest of the send folder to one file (`-` for stdout), encrypted with a passphrase (asked, or `$CLOAK_PASSPHRASE`) |
| `cloak restore FILE` | Put a backup back (`-` for stdin). `--force`: replace the identity already here |
| `cloak relay` | Run your own relay (plain WebSockets; put TLS in front for `wss://`). `--listen ADDR` (`CLOAK_RELAY_LISTEN`, default `127.0.0.1:4000`). `--storage MB` (default `1024`): the most the mailboxes hold together, in memory; past it, the biggest mailbox's oldest items are dropped |

`seal`, `open`, `contacts` (without `timer`), `contacts remove`,
`group show`, `group`, `devices list`, `identity` (without `rotate`), `backup`, `restore` and `relay`
don't take the relay and VPN options.

## The system-wide VPN: up, down, status, …

All of these take `--config FILE` (`CLOAK_VPN_CONFIG`, default
`/etc/cloak/vpn.toml`, `%ProgramData%\cloak\vpn.toml` on Windows). Starting
and stopping need root (an Administrator terminal on Windows); the others
talk to the running daemon, which root may always use, and members of
`control_group` too. [system-vpn.md](system-vpn.md) explains it all.

| Command | What it does |
|---|---|
| `cloak up` | Start the VPN. Runs in the background unless `--foreground` (for systemd; logs to stderr). `--default ROUTE`: override the config's `default` for this run (a profile, `direct` or `block`). `-v, --verbose`: more logging. `--credentials DIR`: read the VPN credentials from this folder (a user's settings folder) instead of the system's. `--control-user USER`: let this user control and watch it too (Linux and macOS). `--runtime FILE`: start with the hosts, lists, rules and settings in this file instead of the ones kept from last time. `--key-from FILE`: read the key that opens the encrypted VPN credentials (and nothing else in the folder) from this file or pipe (`-`: stdin), as hex. The last three are what the desktop app passes. If it fails while the kill switch is on, the kill switch stays on and the error says how to lift it |
| `cloak down` | Stop the VPN, lift the kill switch and put the system's network back as it was: traffic then goes out directly |
| `cloak status` | What it's doing: profiles, countries, blocking, counters. `--json`. When the VPN isn't running but its kill switch is holding the network, says so and how to get out |
| `cloak set [--profile NAME] [--route ROUTE] [VPN OPTIONS]` | Change which servers are used while running, e.g. `set --country ch`. Takes `--country`, `--provider`, `--entry`, `--obfuscate`, `--quantum-resistant`, `--provider-weight`, `--strategy`, `--sticky`, `--no-shuffle`, `--tor`, `--tor-over-vpn` and the providers' filters, not credentials ([why](system-vpn.md#changing-things-while-it-runs)). `--profile`: only this profile (default: every profile in use). `--route`: where unmatched connections go. Changes last across restarts until `reset` |
| `cloak reset` | Undo `set` changes |
| `cloak pause [vpn\|blocking\|all] [DURATION]` | Pause the VPN (connections go out directly) or blocking (default `vpn`), for `30s`, `10m`, `2h`, `1d`, or until `resume` |
| `cloak resume [vpn\|blocking\|all]` | End a pause (default `all`) |
| `cloak block on\|off` | Turn blocking on or off |
| `cloak block add LISTS...` / `remove LISTS...` | Add or remove blocklists (presets, URLs or files) |
| `cloak block refresh` | Download every list again now |
| `cloak allow HOSTS... [--for DURATION]` | Never block these hosts (with subdomains), or only for a while |
| `cloak deny HOSTS...` | Always block these hosts (with subdomains) |
| `cloak unlist HOSTS...` | Take hosts off your allow and deny lists |
| `cloak explain HOST [PORT]` | Where a connection would go, and why (port default 443). `--program NAME`, `--uid UID`: as if made by this program or user |
| `cloak app APP --profile P` / `--vpn` / `--block` / `--direct` / `--remove` | Give one app a route of its own, ahead of the rules. APP is a path, a name, or `flatpak:ID`, `snap:NAME`, `bundle:ID`; it's matched by path, id and contents, so a renamed copy of a blocked app stays blocked, and a direct one goes through the VPN again once it changes. `--direct` opts that app out of the VPN ([details](system-vpn.md#apps)) |
| `cloak app list` / `running` / `APP` | The apps given routes; the apps running now and theirs; one app's. `--json` for JSON |
| `cloak monitor [PATTERNS]...` | Watch connections and blocked lookups live. Patterns filter like grep: words match anywhere, `*` is a wildcard, `!word` excludes. `--json`: one JSON object per line |
| `cloak reload` | Re-read the configuration file |
| `cloak blocklists` | List the blocklist presets |
| `cloak check` | Check the configuration file |
| `cloak config-example` | Print an example configuration |
| `cloak service install` | Copy this program where only root can change it, and run that copy at boot: a systemd unit, launchd daemon or Windows service, plus the boot-time kill switch on Linux and macOS ([details](system-vpn.md#start-and-stop)). Run it again after every upgrade |
| `cloak service uninstall` | Stop and remove the service, the copy and the boot-time kill switch (on Windows, the kill switch's filters too) |
| `cloak service status` | Whether the service is installed |
| `cloak service hold` | Internal: the boot-time kill switch, run before the network starts; `cloak up` takes over from it |

Changes made with `set`, `block`, `allow` and `deny` last across restarts;
pauses and `allow --for` don't.

## The web, agents and cloak code: fetch, search, mcp, agent, code

Each has a guide of its own with every option; `--help` on each lists
them too.

| Command | What it does | Guide |
|---|---|---|
| `cloak fetch URL...` | A page as Markdown (`--format text\|html`, `--raw`, `--json`), in windows (`--max-length`, `--start-index`); `--render auto\|always\|never` for JavaScript pages | [agent-tools.md](agent-tools.md#the-command-line) |
| `cloak search QUERY` | Several engines, merged (`--engines`, `-n`, `--time day\|week\|month\|year`, `--site`, `--json`) | [agent-tools.md](agent-tools.md#search-engines) |
| `cloak mcp` | An MCP server for any agent: `--agent NAME`, `--tools web,seal,memory,send,open,secrets`, `--http PORT` (127.0.0.1, with a token), `--computer` (a sandboxed desktop the model drives) | [agents.md](agents.md) |
| `cloak agent profile\|secret\|memory\|log\|check\|retention` | What an agent may reach, credentials it uses without seeing, its memory, the audit log | [agents.md](agents.md) |
| `cloak code [PROMPT]` | The coding agent: `-c` carries on, `-p` answers once and exits, `--llm`/`--model` choose the model, `--offline`, `--bg`; `cloak code login\|secret\|ps\|attach\|audit\|schedule\|acp` | [code.md](code.md) |

`fetch`, `search` and `code` take the [VPN options](#vpn-options) and the
[Tor options](#tor-options) for their route, and go through your VPN, or
Tor when none is set up. Directly only with `--direct` (`CLOAK_WEB_DIRECT`,
`CLOAK_CODE_DIRECT`); if neither works, nothing is sent and the error says
how to opt in. `cloak code --direct-commands` lets commands run where their
network can't be held to cloak's proxy.

## cloak help kill-switch

`cloak help kill-switch` (or `cloak help offline`, `cloak-vpn help
kill-switch`) prints, without needing the internet, what the kill switch
is, why your internet may be blocked, and every way to get out, down to
the system's own commands for when `cloak` itself is broken. The same
text is in `KILL-SWITCH-HELP.txt` next to `vpn.toml`.
[troubleshooting.md](troubleshooting.md#internet-blocked-the-kill-switch)
has it in full for each system.

## Exit status

`cloak curl` uses curl's codes, plus 97 for the VPN (or Tor) itself:

| Code | Meaning |
|---|---|
| 0 | Success |
| 2 | Bad command line |
| 3 | Bad URL |
| 6 | The name doesn't exist (looked up through the VPN) |
| 7 | The destination refused the connection, or couldn't connect |
| 22 | HTTP error with `-f` |
| 23 | Couldn't write the output |
| 26 | Couldn't read a `@file` |
| 28 | Timeout, or the destination didn't respond over a working tunnel |
| 47 | Too many redirects |
| 56 | Other failure receiving data |
| 97 | No working VPN tunnel could be established (or Tor couldn't be reached) |

`cloak run` exits with the program's status. `cloak doctor` exits 1 if a
check failed. `cloak code -p` has codes of its own for its limits and
failures ([code.md](code.md#exit-codes)). The other commands exit 0 on success, 1 on failure and 2 for
a bad command line.
