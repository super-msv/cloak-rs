# Security and privacy

What each part of cloak protects against, what it doesn't, who can see
what, and the exact cryptography. If something here doesn't match what the
code does, the code is right and this page is a bug: please report it.

- [The rule: nothing in the clear unless you ask](#the-rule-nothing-in-the-clear-unless-you-ask)
- [What goes out without the VPN today](#what-goes-out-without-the-vpn-today)
- [Who sees what](#who-sees-what)
- [The VPN tools](#the-vpn-tools)
- [The system-wide VPN](#the-system-wide-vpn)
- [Tor](#tor)
- [cloak send](#cloak-send)
- [What the relay sees](#what-the-relay-sees)
- [cloak code and agents](#cloak-code-and-agents)
- [Settings on disk](#settings-on-disk)
  - [Everything cloak writes, and whether it's encrypted](#everything-cloak-writes-and-whether-its-encrypted)
  - [What a locked cloak protects](#what-a-locked-cloak-protects)
- [The desktop app](#the-desktop-app)
- [Releases and the supply chain](#releases-and-the-supply-chain)
  - [The warrant canary](#the-warrant-canary)
- [Not protected](#not-protected)
- [Cryptography reference](#cryptography-reference)

## The rule: nothing in the clear unless you ask

**cloak never sends your traffic in the clear (outside the VPN or Tor) on
its own. It always lets you, when you ask. And when something is broken,
the error says exactly how to opt in.**

- If no VPN tunnel works, a connection fails. It doesn't fall back to your
  own connection.
- Host names are looked up by the VPN's resolver inside the tunnel (over
  Tor: by the exit relay), never by your system's resolver.
- Messaging with no VPN set up goes over Tor, not directly.
- Every way out around the VPN is something you turn on, by name:

  | Where | Opt-in |
  |---|---|
  | `cloak curl`, `run`, `socks`, `connect` | `cloak run --direct-host HOSTS` (`CLOAK_DIRECT_HOST`), `cloak run --allow-socket PATH` |
  | Messaging (send, receive, chat, …) | `--direct` or `CLOAK_SEND_DIRECT=1`; Python `direct=True`; the desktop app's "Connect to the relay directly when no VPN is set up" |
  | The system VPN | `kill_switch = false`; `default = "direct"` or `cloak up --default direct`; a rule with `route = "direct"`; `udp = "direct"` (and `direct_stun = true`); `[block] download_direct = true`; `cloak pause vpn` |
  | Checking | `cloak doctor --compare-direct` |
  | `cloak code` | `--direct` (`CLOAK_CODE_DIRECT`, `direct = true`); `--direct-commands` (`CLOAK_CODE_DIRECT_COMMANDS`, `[sandbox] direct_commands`); `[mcp.servers.X] direct = true`; a provider's or MCP server's `local = true` (your own network; on a public address only with `--direct`); `/route direct`; `--no-sandbox` and an MCP server's `sandbox = "off"` (their network is then unenforced, so they need one of the above or the system VPN) |
  | `cloak fetch`, `cloak search`, Python `cloak.fetch` | `--direct` (`CLOAK_WEB_DIRECT=1`, `direct=True`); `--allow-local` for your own network |
  | Agents (`cloak mcp`, cloak-agents) | `cloak agent profile set NAME --route direct`; `--private-addresses on` for your own network |

  (`block_ipv6 = false` isn't one: IPv6 is then routed into cloak and
  dropped there.)
- When cloak can't do something safely, it stops and says what to change,
  rather than quietly doing something less safe, and the error names the
  opt-in. For example, if your settings are encrypted and the key isn't
  available (a locked keychain), the send commands and the desktop app
  refuse to connect instead of treating that as "no VPN configured"; if
  Tor can't be reached, the error says how to connect directly instead.

## What goes out without the VPN today

Being exact about the exceptions: a VPN can't be reached through itself,
so a few things go to the VPN provider before a tunnel exists.

| What | Goes to | When | Seen by your network |
|---|---|---|---|
| Looking up the names below (the providers' API hosts, servers' names in WireGuard configs, Surfshark's and AzireVPN's servers) | a DNS-over-HTTPS resolver, at an address built into cloak: Quad9 (`dns.quad9.net`, 9.9.9.9 or 149.112.112.112), then Mullvad (`dns.mullvad.net`, 194.242.2.2), then Cloudflare (`cloudflare-dns.com`, 1.1.1.1 or 1.0.0.1), the next only if one doesn't answer. `--bootstrap-dns` (or `[dns] bootstrap` for the system VPN) names others. Never your system's resolver unless you ask: `--bootstrap-dns system` | When cloak starts and no copy of a list is cached, as `wg-quick` does: the tunnel needs an address first. The system VPN makes them around its kill switch | A TLS connection (TCP 443) to the resolver's address, with its name (`dns.quad9.net`) in the TLS handshake (SNI): that you use that resolver, and when and roughly how much, not the names. Queries are padded to 128 bytes, so their size doesn't give the name away. The resolver sees the names and your address. With `--bootstrap-dns system`: plain DNS, the names, to anyone on the network |
| Providers' public server lists (and Proton's from the gluetun-servers project on GitHub) | the provider's API, GitHub | Only when there's no cached copy: the first run. After that the copy is used and refreshed through the tunnels ([configuration.md](configuration.md#caches)). The system VPN asks directly only when no tunnel exists yet (its first start, or a start while the kill switch holds), and through the VPN after that. Public data; no credentials are sent for most providers | A TLS connection to the API's address, its name in SNI: that you use cloak with this provider |
| PIA's login and key registration, NordVPN's key fetch with `--nordvpn-token` | the provider | Each start (they're never cached), unless `--entry` sends them through the entry tunnel. Proxies in your environment are ignored so the login can't go elsewhere | The same: that you use that provider, which knows you as a customer anyway |
| The WireGuard tunnels themselves | the VPN servers | That's the VPN | Encrypted UDP (or TCP with `--obfuscate tcp`) to a VPN server |

The system VPN's own DNS (what programs on the machine look up) isn't in
this table: it's answered inside the tunnel, by the VPN's resolver, as
before. So are the names the VPN tools connect to. Connections you route
`direct` have their names looked up the way the system would, plain DNS
to `[dns] direct_servers`: that's the route you chose for them.

Everything else (blocklists, Tor's directory, messaging, connections from
`cloak curl`, `run`, `socks`, `connect`, the Python package, the system
VPN's profiles) goes through the VPN or Tor, unless you've opted in to
something above.

`cloak doctor` and `cloak setup`'s test ask two outside echo services,
through the VPN: `api.ipify.org` (the address it sees) and `bash.ws`
(which DNS servers looked up a test name). `--compare-direct` asks
the same two services directly, to show your own address beside the VPN's.
With the system VPN's kill switch or IPv6 block on, it also tries one TCP
connection to Cloudflare's DNS address over IPv6
(`[2606:4700:4700::1111]:443`), which should be stopped. Nothing is sent
on it.

## Who sees what

With the VPN (one hop):

| | Sees |
|---|---|
| Your network, ISP | Encrypted WireGuard traffic to VPN servers; when and how much. Not the sites, not your DNS |
| The VPN provider | Your address, and every site you connect to (and the content, unless it's HTTPS). It could link sites to you; per-site exits don't hide anything from it |
| The sites you visit | A VPN server's address, one per site while you keep using it; different sites see different addresses. Also your TLS fingerprint (see [Looking like a browser](#looking-like-a-browser)), cookies, logins |

With `--entry` (multihop across two providers), Tor, or Tor over a VPN,
see [system-vpn.md](system-vpn.md#multihop-across-providers) and
[Tor](#tor).

## The VPN tools

`cloak curl`, `run`, `socks`, `connect`, the Rust library and the Python
package.

**Protects against**: sites (and anyone they share data with) learning
your address or linking your visits across sites by address; your network
seeing which sites you visit or your DNS; DNS leaks (names are resolved
inside the tunnel); falling back to your connection when the VPN fails.

**How**:

- Userspace WireGuard ([boringtun](https://github.com/cloudflare/boringtun))
  and a userspace TCP/IP stack ([smoltcp](https://github.com/smoltcp-rs/smoltcp)):
  the tunnel is an ordinary UDP socket, so nothing else on the machine is
  touched and nothing needs root.
- Each site gets its own endpoint, kept while you use it
  ([system-vpn.md](system-vpn.md#choosing-servers)).
- `cloak run` puts the program in its own network namespace whose only way
  out is cloak: no other network exists in there, so it can't leak, even
  by bugs in the program. If cloak stops, the program is offline.
- `cloak socks` listens on 127.0.0.1 by default. Exposed on another
  address without `--auth`, anyone who reaches it uses your VPN.
- Before the tunnel exists, the few names cloak needs are looked up over
  DNS over HTTPS, not in the clear ([the table above](#what-goes-out-without-the-vpn-today)).
- `--quantum-resistant` (or `pq = true` in a profile) adds a
  post-quantum key exchange where the provider offers one (Mullvad), so
  traffic recorded now can't be decrypted by a future quantum computer;
  see [Post-quantum tunnels](#post-quantum-tunnels).

**Doesn't protect against**: the VPN provider (it sees your address and
destinations); anything that identifies you above IP (cookies, logins,
browser fingerprints, writing style); timing correlation by someone who
sees both your side and the server's; programs run through `cloak run`,
`socks` or the system VPN being recognised by their own TLS fingerprint;
UDP and ICMP (not carried: they fail rather than leak, except where you
route them `direct`).

### Looking like a browser

The way a program opens TLS is a fingerprint (JA3/JA4). `cloak curl` and
the Python package, when built with the `impersonate` feature (the release
binaries and PyPI wheels are), send Chrome's handshake by default:
cipher suites, extensions, GREASE, the post-quantum key share, HTTP/2
settings and header order, User-Agent included. `--impersonate firefox`
sends Firefox's. This is Chrome 149's handshake (JA4
`t13d1516h2_8daaf6152771_d8a2da3f94cd`, as sent by Chrome 133 to 149):
Chrome 158 adds ML-DSA signature algorithms and the trust_anchors
extension, which the bundled BoringSSL can't send yet. Firefox's is
Firefox 161's handshake, byte for byte (JA4
`t13d1517h2_8daaf6152771_3cbfd9057e0d`), and its User-Agent; its HTTP/2
settings are still those of the Firefox 135 profile the library has, not
checked against 161. Both claim Windows, the most common desktop, whatever
system you're on, and traffic going into the tunnel carries Windows' IP
TTL (hop limit 128) to match. The TCP options can't match Windows
exactly: they're those of smoltcp, the userspace TCP/IP stack, which no
system sends. Builds without the feature only offer `none`, a plain Rust
(rustls) client that's easy to tell apart by its handshake; it still
sends Chrome on Windows's User-Agent, never the tool's name and version.

It covers TLS and HTTP/2, not JavaScript, cookies or behaviour.

## The system-wide VPN

**Protects against**: programs that don't support proxies, or ignore them,
going around the VPN; DNS leaks from the system resolver; leaks while the
VPN reconnects, after it crashes or fails to start, and from boot until
it's up (with the service installed); IPv6 leaks; containers and VMs
going around it; routes a network pushes to take traffic around the VPN
(TunnelVision, Linux); WebRTC learning your address through STUN when
UDP goes direct.

**How**: a TUN device takes the default route; cloak answers DNS with
placeholder addresses so every connection arrives with its name; a kill
switch in nftables, pf or WFP lets out only cloak's own traffic to its
providers and servers, loopback, the local network and DHCP, and stays
until cloak runs again or `cloak down`
([system-vpn.md](system-vpn.md#the-kill-switch)). It runs as root, from a
copy of the program only root can change (`cloak service install`). Its
log and state are readable by root only (and `control_group`); on
Windows, `cloak` refuses a control pipe not made by SYSTEM or an
administrator. `cloak set` over the control socket only chooses servers;
it can't change credentials or name files outside `/etc/cloak`. Its
folders are made changeable only by administrators, and it refuses ones
that aren't. Its settings files can only set cloak's and the
providers' variables, and the system commands it runs get a clean
environment, so a user's settings can't inject `LD_PRELOAD` or the like
into root's commands. With `--credentials`, paths in a user's settings
must stay inside that folder. Blocklists from files come only from its own
config; `http://` lists are refused.

**Doesn't protect against**:

- **Your local network**: reachable on purpose. A device on it sees your
  traffic to it.
- **Things you route direct**: the opt-ins [above](#the-rule-nothing-in-the-clear-unless-you-ask).
- **People who may control it**: root, `control_group` members and the
  `--control-user` can pause it, change routes and watch every connection
  in the monitor.
- **Other operating systems' stacks**: VMs and containers are routed in
  and covered by the kill switch, but rules can't tell their programs
  apart.
- **The moments before the boot-time block on macOS**: launchd can't
  order it strictly before the network comes up.

## Tor

`--tor` sends connections over Tor (through [Arti](https://arti.torproject.org/),
the Tor Project's Rust client) instead of out of a VPN server;
`--tor-over-vpn` reaches Tor through your VPN.

| | VPN exit (default) | `--tor` | `--tor-over-vpn` |
|---|---|---|---|
| Your network / ISP | WireGuard to a VPN server | that you use Tor | WireGuard to a VPN server |
| VPN provider | your address and every site you visit | (not used) | your address, and that you use Tor; not the sites |
| First Tor relay | | your address, not the sites | a VPN address, not the sites |
| Tor exit relay | | the sites, not who you are | the sites, not who you are |
| The site | a VPN address | a Tor exit address | a Tor exit address |

Each site gets its own circuits (isolated by site, kept for `--sticky`
seconds), so an exit can't link two sites. Names are looked up by the exit.
Each SOCKS5 login to `cloak socks`, and each mailbox in messaging, gets
its own circuits too. Tor isn't available for the system VPN. The
desktop app uses Tor for messaging only, when no VPN is set up; the Python
package uses it for messaging and for `cloak.fetch`/`cloak.search` (and
`cloak.Web(tor=True)`), never for `cloak.get` and `Session` requests. Arti keeps its state in `tor/` in the settings folder.

### Bridges and pluggable transports

With [bridges](cli.md#bridges-and-pluggable-transports) set
(`--tor-bridge`, `CLOAK_TOR_BRIDGES`), Arti enters Tor only through them:
it never connects to a public relay, a directory authority or a fallback
directory. If a bridge can't be used (its transport program isn't set or
installed, or the build has no pluggable transports), Tor doesn't start.
The error says what to install. Nothing falls back to Tor without bridges,
or to a direct connection.

What they protect against: a network that blocks Tor by its public relays'
addresses (plain bridges are unlisted), or by what Tor traffic looks like
(obfs4 looks like random bytes, webtunnel like HTTPS to a web server,
snowflake like a WebRTC call through volunteers' browsers).

Their limits:

- Your network still sees connections to the bridge's address. A censor
  who learns that address can block it, and could tell that you use it.
  Bridges from the same source tend to be found together.
- A bridge is your first Tor relay: it sees your address (as the first
  relay always does), but not the sites.
- The transport program (lyrebird, snowflake-client) is someone else's
  code, run with your rights and connecting on its own. cloak doesn't
  bundle, check or update it: install it from a source you trust. Because
  it connects on its own, cloak can't send it through the VPN, so
  `--tor-over-vpn` takes plain bridges only.
- Snowflake goes through a broker and volunteer proxies, reached through
  domain fronting or similar, whose operators see your address.
- Obfuscation isn't invisibility: careful traffic analysis can still pick
  out some transports.

### Onion services

`.onion` addresses only exist inside Tor. Over Tor, cloak reaches them
inside Tor (no exit relay, end-to-end encrypted to the service, and the
service doesn't learn your address). Off Tor they're refused before
anything happens: no lookup with DNS over HTTPS, plain DNS, the system's
resolver or the VPN's resolver ever carries one, because asking a resolver
for an onion address tells it which service you wanted. The system-wide
VPN answers onion lookups with "no such name" itself. A simulation test
(`onion_never_resolved_in_clear`) checks every one of these paths.

Limits: an onion address says nothing about who runs the service, only
that the connection reaches whoever holds its key. Check the address
character by character, since look-alike addresses are common. Services
that need client authorization aren't supported. Other programs on your
computer (a browser not set to use `cloak socks`) still send onion lookups
to the system's resolver; cloak's system VPN stops those from going out.

## cloak send

The full design is in [design/cloak-send.md](design/cloak-send.md). In
short:

| What | Protected against | Not protected against |
|---|---|---|
| Live sessions with a code (send, receive, chat, share, pair, devices link) | The relay, the network, someone who records everything and later steals a device or has a quantum computer; someone who guesses the code (3 tries per code, each one guess: 3 in about 1.7 million) | Someone who sees the code before the other person uses it, and gets there first: compare what arrives |
| Live sessions with a contact | The same; nobody without both keys can join | A device compromised while in use |
| Mailbox items to a prekey (the usual case) | The relay; a later theft of the device once the item is collected (one-time prekeys) or once its weekly prekey is deleted (within about 17 days); a quantum computer | A device stolen before you collect |
| Mailbox items to the long-term key only (no prekeys: the recipient hasn't collected in over a week, a device being linked, library identities without a folder) | The relay, as long as the recipient's long-term key stays secret | **Not forward secret, not post-quantum**: a later theft of the recipient's key, or a quantum computer, reads recorded ones. Marked "not forward secret" and "sender unverified" |
| Group items | The relay; a later theft can't read what the device had already read or sent (a ratchet per sender); stolen group keys stop working when the sender's device makes new ones (weekly, or every 500 posts) | A stolen device reads what comes after, and items skipped and not yet read |
| Sealed files | Anyone without the key or passphrase; post-quantum when every recipient's post-quantum key is known | Not forward secret: the recipient's key opens them whenever |
| Backups | Anyone without the passphrase (scrypt; one estimated under 45 bits, like a common password or a short word, is refused) | The file with the passphrase is you |

Things to know:

- **Safety numbers**: pairing trusts whoever typed the code. Compare the
  safety number once to rule out someone in the middle. Group members
  added by someone else are trusted through them until you pair.
- **Forward secrecy can't be stripped by the relay.** A sender remembers
  that your devices leave prekeys, and keeps using the last weekly one
  until it expires, so deleting prekeys from the relay doesn't make items
  fall back to your long-term key. When they really have expired, `cloak
  send --to` and `cloak msg` warn (`--require-fs` refuses), and so does
  the desktop app.
- **Who sent it.** An item sent through your prekeys can only have been
  made by the sender (or someone with that prekey's secret). An item only
  your long-term key opens could also have been made by someone holding
  your identity key: it's marked "sender unverified" (`sender_verified`
  in the library and Python). Once a device has had prekeys out for a
  contact for more than about 8 days, it refuses such items, and group
  changes that came that way after a day. So someone who steals only your
  identity key can't make items that look like they came from a contact,
  to a device in regular use; someone with the whole device (prekeys
  included) can.
- **Deniable one-to-one, signed in groups.** One-to-one items aren't
  signed: your contact knows you sent one but can't prove it to anyone.
  Group items are signed (Ed25519), so a member can show others what you
  posted.
- **The relay can't count your devices**: every item carries the same
  number of encrypted key slots.
- **Prekeys are authenticated by the pair's shared secret**, not signed
  with a separate key as in Signal. Someone with your key can forge your
  contacts' prekeys to you: they still can't read what you send, but those
  items lose forward secrecy against them.
- **Unlinking a device** (`cloak devices remove`) stops contacts sending
  to it, but it keeps your identity key: change it too (`cloak identity
  rotate`, below).
- **Changing your identity key** (`cloak identity rotate`): each contact
  and group member gets the new key in a one-to-one item from the old
  one, with two proofs: HKDF from the secret each key shares with them,
  over the old key, the new key and the time. Both must check out, the
  item must come from the old key, and it must have come through their
  prekeys (`sender_verified`), so someone who stole only *their* identity
  key can't forge one. Otherwise it's refused, or when their prekeys
  were never out, not applied: they're told to pair again. Taken, the
  contact keeps its name and verified state with the new key; groups
  keep their epoch, with the member's key changed and new sender keys
  from the new key. Like other one-to-one items it's deniable. Your own
  devices get the new secret only through their prekeys. The old key is
  kept 7 days 2 hours to read what was sent to it, then deleted from the
  identity file (the backups you made before keep it).
- **Metadata in files**: photos, PDFs and office documents lose EXIF
  (GPS, camera, serial numbers), XMP, IPTC, colour profiles, document
  properties (author, company, revision) and zip times before they're
  sent or sealed, from a copy; folders go without times, owners or
  permissions. Audio, video, HEIC and TIFF are sent as they are, and
  reported. Not hidden: file names, sizes, and what's in the pixels or
  the text ([send.md](send.md#files-go-without-their-metadata)).
- **Traffic metadata** isn't hidden from the relay: sizes (padded), timing,
  and which mailboxes are used on a given day ([below](#what-the-relay-sees)).
- **Disappearing messages** are a courtesy, not a defence.
- **Your address**: neither the relay nor the other person sees it: it's
  reached through your VPN, or over Tor when none is set up. Only if you
  opt in to a direct connection does the relay see it.
- **Received files** are marked as downloaded from the internet (Mark of
  the Web on Windows, `com.apple.quarantine` on macOS), so the system
  warns before running them.
- **What others send reaches your terminal as plain text**: messages,
  names, file names and reactions lose escape sequences, C1 controls and
  bidirectional overrides, so they can't set your clipboard or window
  title, hide text or fake a prompt. The same goes for `cloak fetch` and
  `cloak search` output, and for cloak-code.

## What the relay sees

The relay (and Cloudflare, which runs the hosted one) sees:

- **Addresses**: the VPN exit or Tor exit you come from; your own address
  only if you opt in to connecting directly. Cloudflare sees it in any
  case; the relay's own code keeps nothing about callers at all, not even
  a hash of their address: no limit is per caller
  ([floods, below](#floods)), and no channel or mailbox object is ever
  handed an address.
- **Channel numbers** of code sessions (the number in `7-otter-tulip`, not
  the words). Contacts meet on a 256-bit channel (64 hex digits) only the
  two of them can compute, new every UTC day.
- **Mailbox names**: values only the two contacts (or the group) can
  compute, new every UTC day. It can't link one day's name to the next by
  the name, and each mailbox is reached from its own VPN endpoint or Tor
  circuit, so not by address either. Timing still says something: when
  a device checks its mailboxes, and that a mailbox's new name appears
  around when another's old one goes. Watchers move to the next day's
  mailbox at a random time in the last 2 hours of the day and leave the
  old one at a random time in the first 2 hours of the next; fetches wait
  a random 3 to 60 seconds after a notification; checks come in random
  order with pauses. That makes linking harder, not impossible. The
  hosted relay stores mailbox IDs only as hashes.
- **Sizes and timing**: every item's padded size (Padmé, at most about 12%
  more, at least 512 bytes), and every live frame's, padded to one of
  eight sizes (256, 512, 1024, ... 32768 bytes, or 65535): a chat line of
  up to about 230 bytes, a reaction, a typing notice and a receipt all
  look the same. A file's total is visible to within its last frame,
  unless it's sent with `cloak send --pad` (padded to a Padmé size: files
  of nearly the same size can't be told apart). When frames go is visible
  too, unless the chat uses cover traffic ([below](#cover-traffic)).
- **Which items are collected**, and when.

It can **drop, delay or withhold** items (numbers make drops visible, except
the newest), refuse service, and withhold prekeys so items go to the
long-term key. It can't read, change or forge anything.

### Floods

Most of cloak's users share VPN and Tor exits, so limits by address would
punish whoever shares an exit with a flooder, while the flooder moves to
the next exit. So the relay (the hosted one and `cloak relay`, from the
same code) limits nothing per caller, and keeps no per-caller key:

- **Proof of work, only under load.** While the relay is calm it asks
  nothing. Once requests arriving (answered or not), bytes passed, storage
  or paired channels pass a threshold (30 requests a second over 10
  seconds, 64 MB a second, 75% of the storage limit, 1000 paired
  channels), it answers each new WebSocket with `429` and a challenge:
  fresh, single-use, good for 2 minutes, MACed by the relay, with a
  difficulty. cloak finds a nonce that gives the SHA-256 of the
  challenge and the nonce that many leading zero bits, and asks again,
  without you noticing (about 256 hashes at the start, a million at the
  most). Like Tor's onion services, the difficulty starts higher the
  worse the load (8 bits, 2 more each time it doubles), rises by 2 bits
  each second the overload lasts, up to 20, holds for 30 seconds after
  it passes, then eases off 2 bits every 5 seconds. cloak does at most
  24 bits, and says so if a relay asks for more.
- **Each mailbox** takes at most 30 items and 64 MB a minute, from
  everyone together (10 items and 32 MB under load), so a mailbox whose
  name leaked can't be flooded from many places. Sizes are capped as
  before.
- **Live channels** are metered: one passes at most 16 GB and lasts at
  most 24 hours (2 GB and 6 hours if opened under load), and waits 10
  minutes for its receiver (3 under load). At most 2000 channels are
  paired at once (500 under load). A channel still waiting costs the relay
  nothing and isn't capped, so squatting numbers gets a flooder nowhere.
- **Codes can't be burned** by joining first: if the key exchange fails
  (a mistyped code, or a stranger trying codes), the sender has the relay
  drop that receiver and waits for the next, up to 3 per code. Each
  try is one guess at the code's words, so someone guessing has 3 in
  about 1.7 million, where before a wrong guess ended the transfer.

What this doesn't stop: a flooder with real computing power. SHA-256
puzzles cost a GPU far less than a phone, and at the most (20 bits) one
fast core still opens a connection or two a second; the limits above
bound what each connection can take. A flood of requests that don't do
the work is refused cheaply, but each refusal still counts against
Cloudflare's daily request limit on the free plan, past which the hosted
relay refuses everything until the next day.

cloak before 0.8 can't do the work: while the relay is calm it works as
before; under load it's refused, and says "the relay is over its daily
limit: try again later". The `429` it gets says, for anyone who looks,
that proof of work needs cloak 0.8 or later.

### Cover traffic

`cloak chat --cover` (or "Cover traffic in live chats" in the desktop
app, off by default) sends a dummy frame at random moments, a Poisson
process (about once a second on average, `--cover 5` for every 5
seconds; random gaps, at most ten times the average). Your own messages
wait for the next such moment instead of going at once, so the relay,
or anyone watching the connection, sees the same random stream whether
you type or not. A dummy is the same size as a short message, encrypted
the same way, and the other side drops it unread.

What it does and doesn't hide, plainly:

- It hides **when you type** and how much (up to a line of about 230
  bytes per frame), and when the other person reads, in a live chat.
- It doesn't hide **that you're online in a chat**, with whom (the
  relay sees the channel), or for how long: the stream is there for as
  long as the chat is. Longer messages are still bigger frames.
- It **costs bandwidth**: 256 bytes per frame on each side's
  connection, plus WebSocket and TLS framing: about 300 bytes a second
  each way at the default, about 1 MB an hour. Messages wait up to a
  few seconds before going (at most ten times the average gap).
- It needs both sides on cloak 0.8 or later; with an older one, the
  chat says so and messages go as usual, without it. It's for live
  chats only: mailbox messages and files don't get it. Its bytes count
  towards a channel's allowance (16 GB), which at the default it would
  take years to use up.

## cloak code and agents

`cloak code` (the coding agent), `cloak fetch` and `cloak search`, and
`cloak mcp` (agent tools for any MCP client) all sit on the same network
as the rest of cloak. Details: [code.md](code.md),
[agents.md](agents.md), [agent-tools.md](agent-tools.md).

**Protects against**

- A model provider, a search engine or a site learning your address: cloud
  models, web tools, MCP servers and the commands' own connections go
  through your VPN, or Tor when you have none; each site on its own exit.
- Commands, hooks and MCP servers connecting around the VPN, reading your
  keys or changing what runs later (git hooks, `.git/config`, editor and
  agent settings): they run sandboxed, with their network held to
  cloak-code's proxy.
- An agent reaching your own machine or network (`127.0.0.1`, your LAN,
  cloud metadata addresses), in any spelling and after every redirect.
- Your credentials reaching the model: secrets are used by name, their
  values replaced in anything a tool returns (plain, base64, hex and other
  wrappings); `[privacy] placeholders` swaps common personal data out of
  what goes to a cloud model; `/audit sent` shows what each request
  carried.
- Your machine telling itself apart: commands, hooks, MCP servers and
  the browser tool see a neutral identity (time zone, language, user and
  host name: `[identity]`), and in the full Linux sandbox no `/sys` and no
  devices unless you allow them ([code.md](code.md#devices-the-gpu-and-others)).
- Data leaving after the session read something untrusted: a page, a
  search, a file from outside "taints" the session, and from then on
  anything that could carry data out (a URL with data in it to a new
  host, sending a message) asks first.

**How**

- Routes: the same rule as everywhere ([above](#the-rule-nothing-in-the-clear-unless-you-ask));
  directly only by the options in its table.
- The sandbox: on Linux, user, mount, PID, IPC, UTS and network
  namespaces, Landlock and seccomp; on macOS, `sandbox-exec` with a
  deny-by-default profile; the network inside is loopback only, with a
  proxy outside that sends each connection through cloak's route. Where
  the network can't be held (Windows, Linux without user namespaces and
  Landlock 4, `--no-sandbox`), commands, hooks, MCP servers and CLI
  agents don't run unless the system-wide cloak VPN covers everything or
  you pass `--direct-commands`.
- An egress profile per agent (cloak code is the agent `code`): which
  hosts, by which route, how much; each connection decided and recorded in
  an encrypted, chained audit log (`cloak agent log`, `/audit`).
- Everything kept is in the vault: API keys, secrets, sessions,
  checkpoints, approvals, memory, the audit log, settings.

**Doesn't protect against**

- A cloud provider reading your prompts and the code you show it, and
  knowing your account: an API key or a subscription (claude-cli,
  codex-cli, gemini-cli) identifies you whatever the route. The VPN or Tor
  hides your address, not who you are to them.
- Prompt injection: hidden text is left out of what the model reads and
  fetched content is marked untrusted, but visible text can still mislead
  a model. The guard sees what cloak-code's own tools send, not inside a
  command's HTTPS: approve commands that reach the network as you'd
  approve sending the data yourself.
- Windows: the sandbox is a job object, with no file isolation and no
  hold on the network.
- The Linux fallback without user namespaces: commands can read your
  files and see your processes.
- The claude, codex and gemini CLIs' own transcripts (plain JSON in their
  folders) and a `--debug-file` (plain text): cloak doesn't encrypt them.
- Files git hooks run from the work tree outside the protected folders
  (pre-commit's local hooks, `lefthook.yml`): review changes to them.

## Settings on disk

The vault encrypts everything cloak keeps in your settings folder
(credentials, WireGuard configs, cloak-send's files, the desktop app's
history and choices, cloak-code's sessions, keys and settings, agents'
files) with a master key in the system keychain
([configuration.md](configuration.md#the-vault-encrypted-settings)), and
a key per purpose derived from it. What's left unencrypted, and why, is
listed below and by `cloak vault status`.

- **Protects against**: a copy of the settings folder or a disk image
  without your login (with the key in the keychain); a copy of one file
  (with a key file); one encrypted file passed off as another (each is
  bound to its name; files from 0.7, which weren't, are all rewritten
  bound to their names the first time the folder is used, and a 0.7 file
  found after that is refused); a plaintext settings file slipped into the folder
  (not used until `cloak vault seal`). The system VPN only gets the key
  to the VPN's files, not your identity or history.
- **Doesn't protect against**: malware running as you (it can ask the
  keychain, or read the key file); root; a key file copied along with the
  folder (servers, containers, `CLOAK_KEYCHAIN=off`); putting back an
  older copy of the folder (each file is authentic, just old: a counter
  to tell would have to live outside the folder, since one inside rolls
  back with it). `cloak doctor` warns when the key is a file.
- The desktop app's message history can be turned off; if it can't be
  opened, the app keeps nothing and says why, rather than start afresh
  over it.
- The system VPN's credentials in `/etc/cloak` are encrypted with a key
  file next to them: readable by root, as they would be anyway.
- **Crash dumps.** What's in memory (the vault's key, decrypted sessions
  and messages) would be in a core dump. Every cloak program (`cloak`,
  the daemon, the desktop app, `cloak-code` and the other standalone
  ones) turns them off first thing by setting its core size limit to 0:
  no core file, and systemd-coredump (Arch, Debian, Fedora's default
  without abrt) keeps nothing. Other crash collectors that the kernel
  hands crashes to through a pipe make their own decision and may not
  honour the limit: Ubuntu's apport (reports in `/var/crash`) and
  Fedora's or RHEL's abrt (`/var/spool/abrt`) can keep a report with the
  process's memory in it. See which one you have with
  `cat /proc/sys/kernel/core_pattern` (a line starting with `|` names
  it). To cover them, turn the collector off (`sudo systemctl disable
  --now apport`, or `enabled=0` in `/etc/default/apport`; `sudo
  systemctl disable --now abrt-ccpp` or `abrtd`), or for abrt add
  cloak's programs to `IgnoredPaths` in
  `/etc/abrt/abrt-action-save-package-data.conf`. On macOS
  ReportCrash still writes a report, with the stack but not the memory.
  The process stays "dumpable" (a non-dumpable one can't set up the
  namespaces `cloak run` and the sandbox use), so your other processes
  running as you can still attach a debugger to it, as to any of yours. On Windows nothing is done: Windows Error
  Reporting can keep a minidump if it's set up to. Memory isn't locked
  (`mlock`), so it can still reach swap: use encrypted swap.
  `CLOAK_CORE_DUMPS=1` leaves dumps on, to debug a crash.

### A passphrase, a duress passphrase, and wiping

`cloak vault lock` replaces the keychain entry (or `vault.key`) with
`vault.lock`: the master key, encrypted under a passphrase you type
(scrypt, N = 2^17, r = 8, p = 1; a vault locked at the earlier 2^16
moves up the next time you set or clear the duress passphrase, the only
time both slots are sealed anew). A new passphrase estimated under 60
bits gets a warning. cloak, its commands and the desktop
app ask for it once per run (commands also read `CLOAK_VAULT_PASSPHRASE`;
the desktop app ignores it, so it can't undo an idle lock). That
protects the folder against someone with your login but not the
passphrase. Lose it and nothing opens; there's no way back but a
backup (`cloak backup`).

`cloak vault duress` adds a **duress passphrase** (a locked vault only;
it must be at least 8 characters and quite unlike the real one, so a
typo never triggers it). Typed instead of the real one, at any prompt,
it:

1. destroys the real master key (`vault.lock` is rewritten without it)
   and every file it encrypted: identity, contacts, groups, VPN
   credentials, history, cloak-code's keys, agents' credentials and
   memory. They are moved aside at once (a rename, out of every place
   the vault reads), then overwritten with random bytes and removed in
   the background; what a process didn't finish is overwritten at the
   next unlock or wipe;
2. makes a new, empty vault locked with the duress passphrase, and
   opens that: cloak works as if just installed, with no contacts.

Nothing on screen differs: the same prompt, about the same time taken
(both passphrase slots are always tried, and the overwriting happens
afterwards, in the background), no message. Heavy disk activity just
after an unlock can still be seen by someone watching closely. The
settings folder does differ for a while: the files are set aside in a
folder named `.shred-` and random hex, numbered `0`, `1`, `2`..., until
the background overwrite finishes (or, if it was cut short, until the
next unlock or wipe). Someone who looks in the folder (or images the
disk) in that time sees that a duress wipe just happened, and how many
files there were. `vault.lock` always
holds two slots of the same size in random order, the unused one random
bytes, so the file doesn't tell whether a duress passphrase is set.

Be honest with yourself about its limits:

- **The binary is public.** Anyone who knows cloak knows it has a
  duress passphrase, and that an empty cloak on a phone or laptop that
  clearly had one in use is suspicious. It hides which passphrase you
  gave, not that duress exists.
- **It can't reach copies.** A disk image, a backup or a copy of the
  folder made before stays readable with the real passphrase. On SSDs
  and copy-on-write file systems overwriting may not reach the old
  blocks; it's the key's destruction that counts (the files are
  useless without it, once no copy of `vault.lock` or the keychain
  entry is left).
- **Others still have what you sent.** Contacts keep their messages;
  the relay keeps undelivered items for a while. What's on the other
  side isn't touched.
- What was never encrypted stays: the system VPN's `vpn.toml` (it must,
  for `sudo cloak down`), instructions and plugins you wrote or
  installed, Tor's public directory cache, and anything you saved
  outside the folder (received files). The table below lists it all.

`cloak wipe --now` (desktop: Settings, "Wipe everything now", or
Ctrl+Shift+Delete) does the same destruction without a decoy, at once:
it asks you to type `wipe` unless `--yes`, and needs `--now` so it's
never run by mistake. It removes the keychain entry too.

**Wiping never strands your network.** The system VPN's own settings
and kill switch live in `/etc/cloak` (Windows: `%ProgramData%\cloak`),
which neither wipes. A running VPN keeps going until it stops; after
that it can't connect without its credentials, and if the kill switch
is on it holds the internet as on any failure. `sudo cloak down` (in an
Administrator terminal on Windows: `cloak down`) lifts it, and needs
nothing that was wiped; `cloak wipe` says so when the kill switch is
on, and `cloak wipe --now --vpn-down` stops the VPN first. Uninstalling
still releases everything, as before.

### Everything cloak writes, and whether it's encrypted

Every file and folder any cloak program writes: `cloak` and its commands
(`cloak-vpn`, `cloak code`, `cloak fetch`, `cloak agent`, `cloak send`),
the desktop app and the Python package (which uses the same folders as
the command line). "Settings" is your settings folder
(`~/.config/cloak`; `%APPDATA%\cloak` on Windows; `CLOAK_CONFIG_DIR`
moves it), "cache" is `~/.cache/cloak` (`%LOCALAPPDATA%\cloak`;
`CLOAK_CACHE_DIR`). `cloak vault status` lists what's unencrypted on this
computer now, with the reason, and flags anything that shouldn't be.

**In your settings folder: encrypted.**

| Path | What's in it | Encrypted |
|---|---|---|
| `*.env`, `wireguard/*/*.conf` | VPN credentials and options, WireGuard configs | yes (VPN key) |
| `vpn-changes.json` | The desktop app's changes to the system VPN's settings while it's off (allowed and blocked sites) | yes (VPN key: the VPN reads it when the app starts it) |
| `send/identity.json`, `contacts.json`, `groups.json`, `prekeys.json`, `seen.json`, `sent.json`, `timers.json`, `rotations.json` | Your identity, contacts, groups and messaging state | yes |
| `send/desktop-history.enc` | The desktop app's message history | yes (history key) |
| `send/desktop.json` | The desktop app's choices (relay, routes, notifications, history on or off) | yes (settings key) |
| `send/pasted/` | Pictures you pasted into the desktop app to send | yes |
| `code.toml` | cloak-code's settings: providers, rules, MCP servers, hooks | yes (settings key) |
| `keybindings.json` | cloak-code's keys | yes (settings key) |
| `plugins/plugins.json` | Which plugins and marketplaces you added, and which are on | yes (settings key) |
| `code/keys/`, `code/secrets/` | API keys, secrets, MCP sign-in tokens | yes |
| `code/sessions/`, `code/checkpoints/`, `code/history` | Conversations, file snapshots for `/rewind`, prompt history | yes |
| `code/approvals/`, `code/specs/`, `code/schedules/`, `code/trusted-*`, `code/seen-instructions`, `code/*-notice-seen` | Per-project rules, spec approvals, schedules (prompt and settings) and their runs, what you trusted, which notices you saw | yes |
| `agents/*.json`, `agents/*.log` | Agent profiles, their credentials and memory (cloak-code's too), the audit log (each line sealed) | yes (agents key) |
| `vault.lock` | The master key, under your passphrase (`cloak vault lock`) | yes (scrypt) |

**In your settings folder: not encrypted, on purpose.**

| Path | What's in it | Why not |
|---|---|---|
| `vault.key` | The master key, where there's no keychain (servers, containers, `CLOAK_KEYCHAIN=off`) | It is the key. `cloak vault lock` replaces it with `vault.lock` |
| `AGENTS.md`, `rules/`, `commands/`, `skills/`, `output-styles/`, `agents/*.md` | Instructions, slash commands, skills, styles and agent definitions | You write them (or ask for them with `#`, `/agents`), in your editor; cloak only reads them. Notes for cloak's own memory are encrypted |
| `hooks/` | Hook scripts | Programs, run by their path |
| `plugins/NAME/`, `plugins/.markets/` | Plugins and marketplaces you installed | Published code, run by its path |
| `tor/` | Arti's state and directory cache | Written by the Tor library: Tor's public directory and the guard relays it chose, no keys or history of yours |
| `agents/*.lock` | Empty files writers take turns with | They hold nothing |

**Elsewhere for your user: not encrypted.**

| Path | What's in it | Why not |
|---|---|---|
| cache `servers/` | Server lists from VPN providers' APIs | Public lists; their names say which providers you use |
| cache `blocklists/` | Blocklists as downloaded | Public lists |
| `~/.config/systemd/user/cloak-code-ID.{timer,service}`, `~/Library/LaunchAgents/local.cloak.code.ID.plist`, `%LOCALAPPDATA%\cloak\code\tasks\` | The system's timers for `cloak code schedule` | The system starts them before anything is unlocked. They hold the schedule's id and how to run it; the prompt and settings are encrypted (`code/schedules`) |
| `$XDG_RUNTIME_DIR/cloak/` (else a private folder in the temp folder) | The background sessions' socket | A socket, no content; the sessions are kept in memory |
| `cloak-code-…` in the temp folder | A session's sockets and, for the claude, codex and gemini CLIs, their private home: copies of the CLI's own sign-in and settings | Those CLIs read them; the originals are their own plain files in your home. Removed when the session ends |
| `cloak-code-prompt-…`, `cloak-vault-…` in `$XDG_RUNTIME_DIR` (memory on most Linux systems; the temp folder elsewhere) | The prompt in your editor (Ctrl+G); a file being edited with `cloak vault edit` or `/keybindings` | Your editor reads them. Private folder, removed (or overwritten and removed) when the editor exits |
| `cloak-code-browser-…`, `cloak-web-…` in the temp folder | The browser profile for cloak-code's browser and `cloak web --render` | The browser writes it; a fresh one each time, removed after |
| `cloak-tunnel-…` in the temp folder (Linux) | The DNS settings (`resolv.conf`) for the program `cloak run` starts; its network namespace's own files are in memory | The program's resolver reads it: the tunnel's DNS address, nothing of yours. Removed when it ends |
| `cloak-desktop-vpn.log` in `$XDG_RUNTIME_DIR` | What the system VPN printed while the desktop app started it | For the error the app shows; private to you |
| `~/.claude/`, `~/.codex/`, `~/.gemini/` | The claude, codex and gemini CLIs' own files (sign-in, their transcripts) | Theirs, not cloak's; `--ephemeral` keeps the transcripts out |
| Wherever you say | Received files (and `.NAME.part` while arriving), `cloak backup` files (encrypted with the backup's passphrase), `--debug-file` logs, `cloak curl -o` output | You asked for them there, to use them |
| Wherever you say | `/export` transcripts | Sealed with age (to your export key in the vault, a key you name, or a passphrase); plain only with `--plain`, which asks first |

**In a project, written by cloak-code: not encrypted.** These are part of
the project, for you, your editor and git: `AGENTS.md` and
`AGENTS.local.md` (`/init`, `#`; a line in `.git/info/exclude` keeps the
local one out of git), `.cloak/specs/NAME/*.md` (`/spec`),
`.cloak/agents/NAME.md` (`/agents`), `.cloak/worktrees/` (`-w`, with a
`.gitignore`), and the files the model edits. Nothing else: sessions,
checkpoints, history and approvals for the project are in the vault.

**The system VPN's (root's): not encrypted, but for credentials.**

| Path (Linux; see [configuration.md](configuration.md#the-system-wide-vpns-folders) for macOS and Windows) | What's in it | Why not |
|---|---|---|
| `/etc/cloak/*.env` | The system VPN's credentials | Encrypted, with `/etc/cloak/vault.key` next to them (root has no keychain) |
| `/etc/cloak/vpn.toml`, `KILL-SWITCH-HELP.txt` | The system VPN's settings; how to get unstuck | `sudo cloak down` and recovery must work with nothing unlocked: never the passphrase or the keychain |
| `/run/cloak-vpn/state.json`, `pid`, the socket | The kill switch's record (what to undo) | The same: lifting the kill switch needs it, and nothing else |
| `/run/cloak-vpn/log`, `runtime.json` | What the running VPN logs (it names sites), its current changes | Root's (and `control_group`'s) only, in memory (`/run`), gone at reboot |
| `/var/lib/cloak-vpn/runtime.json` | Changes kept across restarts (allowed and blocked sites) | The boot service reads it before anyone logs in |
| `/var/cache/cloak` | Blocklists | Public lists |
| service units, the program's copy | The boot service | The system starts them |

What stays plain holds as little as it can: the timers hold no prompt,
the kill switch's record holds only what to undo, and the system VPN gets
the key to its own files only.

### What a locked cloak protects

With `cloak vault lock`, the master key is only in `vault.lock`, under
your passphrase. Everything marked encrypted above is then unreadable
without it, and with it gone (duress, `cloak wipe`) for good, including
your settings, which say which providers, models and servers you use.

- **Every program asks, or refuses and says how.** The command line asks
  on the terminal, scripts give `CLOAK_VAULT_PASSPHRASE`, the desktop app
  shows its unlock screen (and ignores the variable). Anything else (a script with no terminal, a
  scheduled run) refuses with a message naming both.
- **Nothing falls back to plaintext.** A setting you saved by hand in
  plaintext (or one from an older cloak) is encrypted the first time a
  program reads it, over the plain copy (which is overwritten); if it
  can't be, because the vault is locked and nobody gave the passphrase,
  the program stops there rather than use it unencrypted or write
  anything plain. `cloak vault lock` encrypts any such file first.
  `--ephemeral` writes nothing: it reads plaintext settings as they are
  and leaves them.
- **Duress and wipe take the settings too.** Each file the vault
  encrypted, and any of the settings above still in plaintext, is
  overwritten and removed.
- **Unblocking never needs it.** Lifting the kill switch (`sudo cloak
  down`, uninstalling) reads only the system VPN's own plain files above.

Its limits:

- **Names, sizes and times show.** Someone with the folder sees
  `ivpn.env`, how many sessions there are and when they changed, though
  not what's in them.
- **What's open is open.** While a program runs with the vault open, its
  key is in that program's memory: the desktop app, a background
  session, a system VPN started with your settings (which has the VPN
  key only).
- **Scheduled runs wait for you.** A timer can't open a locked vault, so
  `cloak code schedule` runs fail while it's locked (putting the
  passphrase in a timer would defeat it).
- **Plaintext before it's encrypted.** A settings file you save by hand
  is plaintext until a cloak program reads it; the copy `cloak vault
  edit` gives your editor is plaintext while it's open (in memory on most
  Linux systems, on disk elsewhere). Overwriting old plaintext may not
  reach every copy on an SSD or a copy-on-write file system.
- **The table's plain parts.** Instructions and plugins you write,
  Tor's state, public caches, other CLIs' files and the system VPN's
  settings aren't covered, for the reasons given.

## The desktop app

The app (Tauri) uses the same code and folders. On top of the above:

- It never opens links in your browser (a link opened from it would go
  out without the VPN), and its window can't navigate away from the app.
- Received files are marked as downloaded (as above). Its Open button
  only opens pictures, audio, video, plain text and PDF (png jpg jpeg gif
  webp bmp heic heif avif tif tiff txt log pdf mp3 m4a aac wav flac ogg
  oga opus mp4 m4v mov webm mkv avi). Markdown and Office documents
  without macros (md docx xlsx pptx odt ods odp) can load pictures,
  templates or links from the internet as they open, which would go out
  without the VPN and tell the sender when and from where you opened
  them, so they're opened only while the system-wide VPN covers the
  machine (kill switch on, default route a connected VPN, no direct
  rules); otherwise they're shown in their folder, with a note saying
  why. Anything else (web pages, programs, SVG, RTF, CSV, older Office
  formats) is shown in its folder instead. PDF viewers don't load remote
  content by themselves, though a link you click in one goes out
  directly.
- Notifications name the sender, never the content: no message, file
  name or size, reaction, or group name ("sam sent you a file", "A group
  message from sam"). The same goes for `cloak receive --watch --notify`.
- Without a VPN it reaches the relay over Tor. "Connect to the relay
  directly when no VPN is set up" (off) opts in to a direct connection;
  "Never connect without your VPN" keeps it offline instead (no Tor, no
  direct).
- Starting the system VPN asks for an administrator's password; the app
  hands it the key to the VPN's files only, through a pipe.

### Locking the desktop app

With a passphrase set, the app locks after a while without input (15
minutes by default; off, 1, 5, 15 or 60), when the computer sleeps or
its screen or session locks (logind on Linux, the workspace and screen
lock notifications on macOS, the session and power notifications on
Windows), and when you press Lock now (Ctrl+L, ⌘L). Locking:

- wipes the vault's master key from memory (it was the only copy; the
  keys made from it are never kept), so no file of the vault opens until
  the passphrase is given again. The history it had decrypted is saved,
  then overwritten in memory and dropped;
- leaves the window only the unlock screen and a count of new messages:
  no conversation, name or file;
- stops reading your contacts' and groups' mailboxes (what they send
  waits on the relay, encrypted); live chats on a code keep their
  connections, and what they bring is sealed on arrival to an X25519 key
  whose secret half is encrypted with a vault key (XChaCha20-Poly1305),
  so it opens only after unlocking;
- makes notifications generic: not even the sender.

The duress passphrase works on this unlock screen too. The cloak-sim
scenario `duress` checks that after the idle lock the process holds no
vault key and nothing of the vault reads or is written until the
passphrase is given (`idle_lock_forgets_key`).

Its limits: the app keeps running, so its identity key (which keeps live
chats going and isn't a vault key) stays in memory, as does whatever the
window's web engine or the allocator kept of what was on screen; someone
who can read the app's memory while it's locked can get those. Overwriting
is best effort for the same reason. Without a passphrase there's nothing
to lock: the key would be read from the keychain again, so the idle lock
needs one. A Linux system without logind locks on idling only.

### Screen capture

"Hide cloak from screen capture" (on by default with a passphrase, else
off) keeps the window out of screenshots, screen recordings and screen
sharing on Windows (`SetWindowDisplayAffinity` with
`WDA_EXCLUDEFROMCAPTURE`) and macOS (the window's sharing type set to
none). **Linux has no such control**: on X11 any program can read any
window, and Wayland's screen sharing can't leave one window out, so the
setting does nothing there. Everywhere, malware with system or
administrator access, a program that hooks the system's drawing, or a
camera pointed at the screen can still capture it, and assistive
technology still reads the window.

## Releases and the supply chain

- Release binaries and desktop installers are built by GitHub Actions
  from the tagged commit, with build provenance attestations, and
  `SHA256SUMS` signed with Sigstore ([building.md](building.md#verifying-a-download)).
- Builds aim to be reproducible: locked dependencies, fixed paths, no
  symbols, archive times and modes normalized. Each release builds the
  Linux x86_64 archive twice, on separate runners in different folders
  with different umasks, and fails if they differ by a byte.
- Workflows have least privilege; build jobs can only read. Every action is
  pinned to a commit. `cargo deny` checks advisories, licenses and sources.
- Crates and wheels are published with trusted publishing: no stored
  tokens.
- **Not yet**: macOS notarization and Windows code signing (you'll see
  warnings), an independent audit.

Code cloak-code runs for you that others publish:

- Plugins from git are pinned to the commit installed and a hash of their
  files; nothing updates by itself, and `/plugin update` shows what
  changed and asks. With `[plugins] trusted_keys`, a commit or tag must
  carry a signature by one of those keys, checked by `gpgv` or
  `ssh-keygen -Y verify` against only those keys; git itself never runs
  a signing program for cloak.
- A project's MCP server launched by `npx`, `uvx` and the like without an
  exact version is flagged when it asks for approval; a different
  version in `.mcp.json` asks again. cloak doesn't check a package's
  hash: the registry decides what a version holds.

### The warrant canary

Once a month the maintainer signs a short statement,
[canary.txt](https://cloak-rs.com/canary.txt): no warrants, subpoenas,
national security letters or gag orders received; no searches or
seizures; no requests to add a backdoor or weaken the code, the release
builds, the signing keys or the relay; no user data disclosed; the
signing key still under the maintainer's sole control. It carries the
latest Bitcoin block and a few headlines, so it can't have been written
in advance, and the date the next one is due.

It's signed with the key `3996EED660E2695DB052258D6A6E2EF9D8801F24`,
published at [pubkey.txt](https://cloak-rs.com/pubkey.txt) (also
`site/pubkey.txt` in the repository). To check it:

```sh
cloak fetch --raw https://cloak-rs.com/pubkey.txt > pubkey.txt
cloak fetch --raw https://cloak-rs.com/canary.txt > canary.txt
gpg --import pubkey.txt
gpg --verify canary.txt      # "Good signature", key 3996EED6...8801F24
```

Compare the fingerprint gpg prints with the one above, and the date in
the statement with today's. If a statement is late (more than a month
after the last), missing, or isn't signed by this key, assume something
is wrong. CI warns when the published one is over 35 days old or its
signature doesn't check.

A canary can't prove a negative: someone coerced into publishing a false
statement can still publish one. It only says what the maintainer is
willing to sign.

### Post-quantum tunnels

WireGuard's key exchange is Curve25519. A large enough quantum computer
could break it, and traffic recorded today could be decrypted then
("harvest now, decrypt later"). WireGuard mixes an optional 32-byte
preshared key (PSK) into every handshake; if that key is agreed on with a
post-quantum KEM, the tunnel stays secret as long as either holds.

With `--quantum-resistant`, cloak does this with Mullvad, the way its app
does: once a tunnel is up, a gRPC call to the relay's tunnel config
service (`10.64.0.1:1337`, inside the tunnel) registers a fresh WireGuard
key for this tunnel only and sends a fresh ML-KEM-1024 public key; the
relay answers with a ciphertext; the PSK is the decapsulated secret, and
the tunnel switches to the fresh key and the PSK with a new handshake.
Every later handshake (WireGuard rekeys every two minutes) uses them, and
a tunnel started again does it all again with new keys. Servers that
don't offer it are left out, and if the exchange fails the server counts
as down: nothing falls back to Curve25519 alone. Routes that have it say
`post-quantum` in `cloak status` and `--list-endpoints`.

The relay keeps the fresh key and your account's key apart: a handshake
with the account's key unloads the fresh one. Once a tunnel has switched,
it holds only the fresh key, so it never makes another handshake with the
account's key.

The protocol is checked against Mullvad's published sources (the
`ephemeralpeer.proto` service definition and its client,
`talpid-tunnel-config-client`): the address (port 1337 at the relay's
gateway, `10.64.0.1` in Mullvad's live relay list), the
gRPC method, the messages and their field numbers, the KEM's name, and how
several KEMs' secrets combine. Mullvad's app (since 2025.7) sends
ML-KEM-1024 and HQC-256 together; the relays accept any of ML-KEM-1024,
HQC-256, Kyber1024 and Classic-McEliece-460896f-round3, alone or mixed
(only Kyber1024 and ML-KEM-1024 never together), so
cloak sends ML-KEM-1024 alone, as the spec allows. Mullvad's app reads the
gateway address from its relay list; the list cloak reads doesn't carry
it, so cloak uses `10.64.0.1`, the address the list gives. What remains
is a live test against a real relay, so it's opt-in for now. If a relay
refuses, the exchange fails (and the server isn't used) rather than going
ahead without it. Once it's been seen working with Mullvad, it becomes the
default there.

Other providers: IVPN documents a post-quantum preshared key you set up by
hand. You make Kyber1024 and Classic-McEliece-348864 key pairs, register
the public keys with IVPN's WireGuard config generator, and the PSK it
returns is SHA-256 of the two shared secrets joined. cloak doesn't
automate this, but a PSK made that way works as `IVPN_PRESHARED_KEY` and
protects cloak's IVPN tunnels against a future quantum computer too
(one key per registration, not a fresh one per tunnel;
[providers.md](providers.md#ivpn)). Windscribe sends each user's
preshared key over TLS with a post-quantum key exchange (X25519MLKEM768),
which protects the key's delivery but isn't an exchange in the tunnel.
None of the other providers cloak supports documents a post-quantum
exchange that a client outside its own app can use. A `--wg-config`
file's `PresharedKey` protects that tunnel the same way if it was made
with enough randomness and never sent over a classical channel, but it's
a static key, not an exchange.

## Not protected

Plainly, cloak does not protect you against:

- Your VPN provider (it sees your address and your destinations) or Tor
  exit relays (they see destinations and unencrypted content).
- Anyone who watches both ends of a connection and matches timing.
- Identification above the network: accounts, cookies, browser
  fingerprints, the content you send. cloak-code's placeholders
  (`[privacy] placeholders`) swap common personal data out of what goes to
  a cloud model, by pattern and checksum; names it isn't told about,
  unusual formats and context get through, and the real values go into
  what the model's tools send, web fetches and searches included
  ([code.md](code.md#placeholders-for-personal-data-privacy)).
- Malware on your machine, or someone with root or administrator access.
- Screenshots of the desktop app on Linux, and anywhere by malware with
  system access or a camera (see [Screen capture](#screen-capture)).
- A device stolen or compromised while it's unlocked and in use; and,
  until you change your identity key (`cloak identity rotate`), that key
  once stolen (a stolen device can be unlinked, but keeps the key).
- Metadata in audio, video, HEIC and TIFF files (reported, not removed),
  file names, and what the content itself gives away.
- The relay seeing sizes (padded to a few buckets), timing (unless a live
  chat uses cover traffic) and mailbox use; that you're online and with
  whom, even with cover traffic.
- Someone who forces you to unlock and knows cloak well: a duress
  passphrase leaves an empty cloak, which is itself a sign, and a
  `.shred-` folder in the settings until its files are overwritten. It
  can't reach copies made before.
- Traffic you route around the VPN, by any of the options above.
- UDP (QUIC, WebRTC, games, calls) and ICMP through the VPN: not carried.

## Cryptography reference

Standard, widely used libraries only; no cryptography of cloak's own
design beyond how these are combined.

### VPN

- **WireGuard** (Noise `IKpsk2`, Curve25519, ChaCha20-Poly1305, BLAKE2s),
  via boringtun. Providers' preshared keys (IVPN, Windscribe, AirVPN) are
  used when given.
- **Post-quantum PSK** (`--quantum-resistant`, Mullvad): ML-KEM-1024
  (FIPS 203, the pure-Rust [`ml-kem`](https://crates.io/crates/ml-kem)
  crate, checked against the C2SP accumulated test vectors and OpenSSL);
  a fresh key pair and a fresh ephemeral WireGuard key per tunnel; PSK =
  the KEM's 32-byte shared secret (the XOR of the secrets, as Mullvad
  combines several KEMs); exchanged over gRPC (HTTP/2) inside the tunnel.
- **Bootstrap DNS**: DNS over HTTPS (RFC 8484, POST) over TLS 1.2/1.3
  (rustls), the resolvers' certificates checked against the system's
  roots for the names built in; queries carry EDNS(0) padding to 128
  bytes (RFC 8467).
- **Multihop**: a second WireGuard session inside the first.
- **Obfuscation**: `tcp` is Mullvad's udp-over-tcp framing (a 2-byte
  big-endian length before each datagram), not encryption.

### cloak send

| Piece | Construction |
|---|---|
| Code to key | SPAKE2 (`spake2` crate, Ed25519 group, symmetric mode) on the code |
| Code sessions | Noise `NNpsk0_25519_ChaChaPoly_SHA256` with the SPAKE2 key as PSK (`snow` crate) |
| Contact sessions | Noise `KK_25519_ChaChaPoly_SHA256`; the lower key initiates. The channel is HKDF from the pair's shared secret, per UTC day: all 32 bytes, as 64 hex digits |
| Post-quantum, live | After either handshake: ML-KEM-768 (FIPS 203, `ml-kem` crate) inside the session; both directions rekeyed with HKDF-SHA256(salt = handshake hash, ikm = ML-KEM secret, info = `cloak-send pq rekey`); the responder confirms under the new keys (`cloak-send pq ok`). A side without it is refused |
| Shared names | HKDF-SHA256(salt `cloak-send pair v1`) over the contacts' X25519 Diffie-Hellman and both keys, expanded per name: channel ‖ day, mailbox ‖ from ‖ to ‖ day, prekey box ‖ owner ‖ reader ‖ week. Each part of the info, the label included, is length-prefixed (u32, big-endian) |
| Mailbox items | A random content key (XChaCha20-Poly1305, AAD `cloak-send item v5`; v4 items from 0.7 still read) for the content in chunks; the content key carried in 9 slots, always (unused ones empty, all the same size), each a one-way Noise message (prologue `cloak-send mailbox v4`): `Kpsk0` to a prekey, or `K` to the long-term key. The slots are themselves encrypted (XChaCha20-Poly1305, AAD `cloak-send slots v4`) under a key from the pair's shared secret, so the relay can't see which kinds there are. SHA-256 over the content. No signature: deniable |
| Prekeys | X25519 + ML-KEM-768 pairs, sealed in a box only the pair can find and open (XChaCha20-Poly1305, key from the shared secret). Up to 10 one-time per contact and device, plus one weekly. Slot PSK = HKDF-SHA256(salt `cloak-send prekey v2`, ikm = DH(E, P) ‖ DH(sender, P) ‖ ML-KEM secret, info = `cloak-send prekey psk` ‖ both long-term keys ‖ P ‖ E) |
| Groups | Per epoch: a random 32-byte secret (mailbox names, sender tags). Per sender device: a chain key ratcheted with HKDF-SHA256 (salt `cloak-send group ratchet`; message key = HKDF(chain, "msg"), next = HKDF(chain, "next")) and an Ed25519 signing key, bound to the member (signed `cloak-send group sender v1` ‖ SHA-256(epoch secret) ‖ epoch number ‖ member); new ones after 7 days or 500 links, and on restore. Frames: XChaCha20-Poly1305 (AAD `cloak-send group v2`), signed |
| Padding | Live frames (with the 16-byte tag) to a power of two from 256 to 32768 bytes, or 65535; `--pad` pads a file's total to a Padmé size with padding in its last frame and dummy frames; items to Padmé sizes, at least 512 bytes, their chunks padded inside (format v5, AAD `cloak-send item v5`; v4 still read). Each side says in its handshake payload which version it speaks (`cloak-send caps ` ‖ 2); dummy frames (cover traffic, `--pad`) only go to a side that does |
| Key changes | A one-to-one item from the old key: old key, new key, time (Unix seconds, u64 big-endian), and per key a proof = HKDF-SHA256 from that key's shared secret with the recipient (as for shared names), info `cloak-send rotate` ‖ old ‖ new ‖ time (length-prefixed). Taken only when sender verified (through a prekey), within 7 days 2 hours (plus a day) of its time. The old key is kept as long, then deleted |
| Cover traffic | Dummy frames (kind 12, empty, 256 bytes on the wire) at exponential gaps (mean 1 s by default, 0.2 s to 60 s; a gap at most 10× the mean); real frames wait for the next one |
| Vault passphrase | `vault.lock`: `CLOAKL1\n`, the scrypt cost (log2 N), then two slots in random order, each salt (16) ‖ nonce (24) ‖ XChaCha20-Poly1305(kind ‖ master key), the key scrypt(passphrase, salt, N, r = 8, p = 1), the header the associated data. The unused slot is random bytes of the same size |
| Safety number | SHA-256(`cloak-send safety number` ‖ lower key ‖ higher key), the first 32 bytes as eight 4-byte numbers mod 100,000: eight groups of five digits (about 133 bits) |
| Checksums | SHA-256 of the whole file, checked before it gets its name |
| Sealed files | age: X25519 recipients from contact keys, `mlkem768x25519` (age 0.13's hybrid) when every recipient's is known (seed: HKDF-SHA256 of the identity secret, salt `cloak-send age pq v1`), or scrypt with a passphrase |
| Backups | age with scrypt (a passphrase) |

### At rest

| What | Construction |
|---|---|
| Settings vault | One 256-bit random master key per folder, in the OS keychain (service `cloak`) or `vault.key` (0600). A key per purpose (VPN, Send, History, Code, Agents, Settings): HKDF-SHA256 of the master key, info `cloak vault v2: vpn` / `send` / `history` / `code` / `agents` / `settings`. Each file: XChaCha20-Poly1305, random 24-byte nonce per write, header `CLOAKV2\n`; the header and the file's name in its folder are the associated data |
| Desktop history | `send/desktop-history.enc`, a vault file under the History key |
| cloak-code's `/export` | age: to the export key in the vault with its post-quantum hybrid (ML-KEM-768 + X25519, `age1pq1...`), or to a recipient you name (post-quantum, or classic X25519); scrypt for a passphrase; ChaCha20-Poly1305 payload |
| Relay proof of work | Challenge `1.<bits>.<issued ms>.<16 random bytes, hex>.<MAC>`, the MAC the first 16 bytes of HMAC-SHA256 (relay key; `cloak relay challenge v1\0` and the rest); work: SHA-256(`cloak relay work v1\0` ‖ challenge ‖ `\0` ‖ nonce, u64 little-endian) with `bits` leading zero bits. The relay key: random, made by the relay (in its storage on the hosted one; new at each start of `cloak relay`) |
