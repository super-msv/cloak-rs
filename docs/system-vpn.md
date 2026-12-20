# The system-wide VPN (`cloak up`)

`cloak up` (or `cloak-vpn up`) puts the whole machine behind the pool:
every program, every user, every new site through a VPN server picked for
it, with no setup in each program. It also answers DNS, blocks ads and
trackers, routes by rules, and shows every connection live. This page also
covers the VPN options every cloak tool shares: multihop across providers
and getting past networks that block VPNs.

- [Start and stop](#start-and-stop)
- [The config file](#the-config-file)
- [Rules](#rules)
- [Blocklists](#blocklists)
- [Changing things while it runs](#changing-things-while-it-runs)
- [monitor](#monitor)
- [Who may control it](#who-may-control-it)
- [How it works, per system](#how-it-works-per-system)
- [The kill switch](#the-kill-switch)
- [Choosing servers](#choosing-servers) (all tools)
- [Multihop across providers](#multihop-across-providers) (all tools)
- [Networks that block VPNs](#networks-that-block-vpns) (all tools)
- [Checking for leaks](#checking-for-leaks)
- [Limits](#limits)

## Start and stop

```sh
sudo cloak setup         # once: the VPN credentials, in /etc/cloak
sudo cloak up            # runs in the background
cloak status
cloak monitor            # watch every connection live
sudo cloak down          # stop it, and lift the kill switch: traffic goes out directly
```

On Windows, run the same commands without `sudo` from an Administrator
terminal, and keep `wintun.dll` (the WireGuard project's signed network
driver) next to `cloak.exe`.

Out of the box, with no config file, everything goes through the VPN with
the credentials in `/etc/cloak/*.env`, ads, trackers and malware are
blocked, the kill switch is on, IPv6 and UDP other than DNS are blocked, and
your local network (printers, NAS, the router) stays reachable.

`cloak down` stops it and puts the network back as it was: from then on
your traffic goes out directly, outside the VPN, until you start it again.
It's also the way to lift the kill switch when the VPN can't start (see
[The kill switch](#the-kill-switch)).

Just the blocking and the monitor, without a VPN:

```sh
sudo cloak up --default direct     # or default = "direct" in the config
```

To start it at boot:

```sh
sudo cloak service install     # starts it now, and at every boot
sudo cloak service status
sudo cloak service uninstall   # stops that
```

It first copies the `cloak` program you run it from to a folder only root
can change, and registers that copy, so nobody else can swap the program
root runs at boot:

| | Program copied to | Service | Boot-time kill switch |
|---|---|---|---|
| Linux | `/usr/local/libexec/cloak` | systemd unit `/etc/systemd/system/cloak-vpn.service` | `/etc/systemd/system/cloak-vpn-killswitch.service`, before `network-pre.target` |
| macOS | `/Library/PrivilegedHelperTools/cloak` | launchd daemon `/Library/LaunchDaemons/cloak-vpn.plist` | `/Library/LaunchDaemons/cloak-vpn-killswitch.plist` (`RunAtLoad`) |
| Windows | `%ProgramFiles%\cloak` (with `wintun.dll`) | Windows service `cloak-vpn` | not needed: the filters themselves survive a restart |

**Run `sudo cloak service install` again after every upgrade**, so the
copy is the new version. `cloak service uninstall` stops the service and
removes the files above and the copy (and, on Windows, the kill switch's
filters).

The boot-time kill switch (`cloak service hold`, run by that unit or job)
puts the kill switch up before the network comes up, so nothing leaks
between boot and the VPN being ready; `cloak up` takes over from it. It
does nothing with `kill_switch = false`. On macOS, launchd has no way to
order it strictly before the network, and it's loaded from the next boot
on. On Linux, [`contrib/cloak-vpn.service`](../contrib/cloak-vpn.service)
is a unit to adapt by hand if you prefer.

The desktop app can start and stop it for you too; see
[desktop.md](desktop.md#the-system-wide-vpn).

## The config file

`/etc/cloak/vpn.toml` (`%ProgramData%\cloak\vpn.toml` on Windows; another
with `--config` or `CLOAK_VPN_CONFIG`). Every setting is optional.
`cloak config-example` prints a commented one, `cloak check` validates
yours, and `cloak reload` applies changes to the running VPN.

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

Every key:

| Key | Default | What it does |
|---|---|---|
| `default` | `"vpn"` | Where connections no rule matches go: a profile, `"direct"` (your own address) or `"block"` |
| `kill_switch` | `true` | Block anything that tries to leave around cloak. See [The kill switch](#the-kill-switch) |
| `block_ipv6` | `true` | Refuse IPv6 (cloak's system VPN carries IPv4), so programs fall back to IPv4 at once. `false`: IPv6 is routed into cloak's device anyway, where it's dropped (it fails, more slowly, instead of leaking) |
| `udp` | `"block"` | UDP other than DNS (games, calls, QUIC): `"block"` (programs fall back to TCP where they can) or `"direct"` (works, but from your own address, around the VPN; Linux only) |
| `direct_stun` | `false` | With `udp = "direct"`, let STUN and TURN (UDP ports 3478, 5349 and 19302–19309) out too. Browsers use them (WebRTC) to find your address, so websites then learn your real one. Off: they stay blocked, and calls fall back to TURN over TCP |
| `control_group` | none | A group whose members may use the control commands without root (Linux and macOS) |
| `env_dir` | `/etc/cloak` | The folder of `*.env` credential files |
| `[block] enabled` | `true` | Blocking on or off |
| `[block] lists` | `["ads", "threats"]` | Blocklists: presets, URLs (https only) or files |
| `[block] allow` | `[]` | Never blocked, whatever the lists say |
| `[block] deny` | `[]` | Always blocked |
| `[block] refresh_hours` | `24` | How often lists are downloaded again (through the VPN) |
| `[block] cache_dir` | per system, see [configuration.md](configuration.md#the-system-wide-vpns-folders) | Where lists are kept; refused if others can change it |
| `[block] download_direct` | `false` | Lists download through a VPN profile. With none connected (a `default = "direct"` setup), they wait, retrying every 5 minutes, and the cached copies are used. `true`: download them from your own address instead |
| `[dns] mode` | `"auto"` | How the system is pointed at cloak's DNS: `"auto"` (systemd-resolved if it runs, else `/etc/resolv.conf`), `"resolved"`, `"resolv.conf"` or `"none"`. Linux |
| `[dns] bootstrap` | `["quad9", "mullvad", "cloudflare"]` | How cloak looks up the names it needs before a tunnel exists (providers' APIs, servers' names): DNS over HTTPS to these resolvers, at addresses built in, around the kill switch. Same values as [`--bootstrap-dns`](cli.md#choosing-servers); `["system"]` sends them in plain DNS to `direct_servers` instead. Doesn't change how programs' names are resolved (inside the tunnel) |
| `[dns] direct_servers` | the system's | Servers that resolve names for `"direct"` connections (default: the system's own from `/etc/resolv.conf`, else 9.9.9.9 and 1.1.1.1) |
| `[network] interface` | `cloak0` (Linux), `utun` (macOS, numbered by the system), `cloak` (Windows) | The TUN device |
| `[network] subnet` | `10.89.0.0` | The TUN device's /24: cloak answers on `.1`, the system uses `.2` |
| `[network] mtu` | `1500` | The TUN device's MTU |
| `[network] routes` | `"all"` | `"all"`, or `"cloak"`: only names resolved through cloak go through it, everything else is left alone (macOS and Windows; needs `kill_switch = false`) |
| `[network] mark` | `0xc10a` (49418) | Firewall mark on cloak's own traffic, and the routing table number (Linux) |
| `[network] rule_priority` | `31000` | Priority of cloak's two routing rules (Linux) |
| `[network] runtime_dir`, `state_dir` | per system | Control socket and state; kept changes |
| `[profiles.NAME]` | one profile `vpn` with default options | A VPN pool with its own options: any [VPN option](cli.md#vpn-options) without the dashes, `-` as `_` (`country = ["ch"]`, `sticky = 600`, `entry = "ivpn:ch"`, `obfuscate = "tcp"`, `ivpn_multihop = true`) |
| `[[rule]]` | none | See [Rules](#rules) |

## Rules

Rules are tried in order; the first that matches decides where a connection
goes: to a **profile** (a VPN pool with its own options), **direct** (your
own connection) or **block** (refused). Whatever no rule matches goes to
`default`.

Every condition a rule gives must match; within one, any value may:

| Condition | Matches |
|---|---|
| `hosts` | The name the program looked up: `github.com` (and its subdomains), `=github.com` (only that), `*.github.com` (subdomains only), `telemetry.*` |
| `programs` | The executable: a file name (`firefox`) or a full path (`/opt/app/bin/app`) |
| `users` | User names or uids (Linux and macOS) |
| `units` | The program's systemd unit, wildcards allowed: `docker.service`, `app-firefox-*.scope` (Linux) |
| `ips` | The destination IPv4 address or range, for connections made to an IP rather than a name: `203.0.113.7`, `192.0.2.0/24` |
| `ports` | Destination ports: `22`, `"8000-8100"` |
| `route` | Where it goes (required) |
| `name` | A label for `explain` and the monitor |

Rules are checked as the connection is attempted, so a blocked one is
refused outright. `cloak explain HOST [PORT] [--program NAME] [--uid UID]`
says where a connection would go, and which rule or list sent it there.

The program behind a connection is looked up only when a rule or the
monitor needs it: from `/proc` on Linux, libproc on macOS, the IP Helper
API's TCP table on Windows.

## Apps

`cloak app` gives one app a route of its own, ahead of every rule:

```sh
cloak app firefox --profile ch          # Firefox always exits in Switzerland
cloak app flatpak:com.spotify.Client --block
cloak app /opt/game/bin/game --direct   # around the VPN: you opt in, by name
cloak app firefox --vpn                 # back to the default profile
cloak app firefox --remove              # back to following your rules
cloak app list                          # yours and the config file's
cloak app running                       # what's running now, and its route
cloak app firefox                       # where this one goes
```

An app is named by a path, a name on your `PATH`, an installed Flatpak, a
running program's name, a macOS `.app` bundle, or an id: `flatpak:ID`,
`snap:NAME` (Linux) or `bundle:ID` (macOS). On Windows, it's the
executable's path. When it's added, the VPN records the SHA-256 of the
program's file, so:

- **A blocked app stays blocked when renamed or copied**: it matches by
  its path, its id *or* its contents.
- **A direct app must be the very program you chose**: it matches by its
  path or id, and only while its contents are what they were. After an
  update (or if something else is put in its place) it goes through the
  VPN again, `cloak app list` says `CHANGED since you added it`, and adding
  it again lets it out.
- **Flatpaks and snaps are recognised by their sandbox**, not by what they
  claim: a flatpak's id comes from its cgroup scope and must agree with
  its `/.flatpak-info`; a snap's from its scope and its path under
  `/snap/NAME/`.

```text
$ cloak app list
firefox          through the VPN, profile `ch` [/usr/bin/firefox] (config file)
spotify          blocked: nothing it sends gets out [flatpak:com.spotify.Client] (config file)
steam            DIRECT, from your own address, around the VPN (you opted in) [/usr/bin/steam]
```

`--direct` prints a warning in yellow, the monitor shows direct apps in
yellow and blocked ones in red, and `cloak status` has an `apps:` line.
In the config file, the same as `[[app]]` sections:

```toml
[[app]]
name = "firefox"
path = "/usr/bin/firefox"
route = "ch"

[[app]]
name = "spotify"
id = "flatpak:com.spotify.Client"
route = "block"
```

`sha256` may be given too (64 hex digits); an app needs a `path`, an `id`
or a `sha256`. Changes made with `cloak app` last across restarts, like
`set`. The desktop app has the same as System VPN → Settings → Apps, with a
picker of running apps.

The order, for each connection: blocked and never-blocked hosts, then
blocked apps, then other apps (yours, then the config file's), then rules
(yours, then the config file's), then `default`. A pause sends what would
go through the VPN direct; whatever is blocked stays blocked.

## Blocklists

Blocking works on lookups: a blocked name looks like it doesn't exist
(NXDOMAIN), and so does every subdomain of it. It's on by default with `ads`
and `threats`. `cloak run --block` uses the same lists for one program.

| Preset | Blocks |
|---|---|
| `ads` | Ads, trackers, telemetry, malware ([HaGeZi Pro](https://github.com/hagezi/dns-blocklists)). The recommended start |
| `ads-light` | A smaller list that almost never breaks sites (HaGeZi Light) |
| `ads-strict` | More aggressive than `ads`; occasionally breaks a site (HaGeZi Pro++) |
| `ads-ultimate` | The most aggressive; expect some breakage (HaGeZi Ultimate) |
| `oisd` | Ads and trackers, tuned for no false positives ([OISD](https://oisd.nl) big) |
| `threats` | Malware, phishing, scams, cryptojacking (HaGeZi Threat Intelligence) |
| `fake` | Fake shops, fake news and other scam sites (HaGeZi Fake) |
| `popups` | Pop-up and pop-under ad networks (HaGeZi) |
| `doh` | Encrypted DNS (DoH) servers, so apps can't get around the blocking |
| `gambling`, `porn`, `social` | Those kinds of sites |
| `native-apple`, `native-amazon`, `native-windows`, `native-samsung`, `native-xiaomi`, `native-huawei`, `native-tiktok`, `native-lg`, `native-roku` | Each device maker's built-in tracking |
| `google`, `facebook`, `amazon`, `microsoft`, `apple` | That whole company, every service of it ([jmdugan/blocklists](https://github.com/jmdugan/blocklists)) |

Groups: `default` (`ads`, `threats`), `gafam` (`google`, `apple`,
`facebook`, `amazon`, `microsoft`), `native` (every `native-*`).
`cloak blocklists` prints the list.

Any `https://` URL of a domain list or hosts file, or a local file, works
too. The system VPN takes list files only from its own config (not from
`cloak block add` run by a `control_group` member), and refuses `http://`
lists. Lists are downloaded through the VPN and kept in the cache folder;
with no VPN profile connected they wait (cached copies are used meanwhile)
unless `[block] download_direct = true`.

Host patterns everywhere (`allow`, `deny`, `--block-host`, rules):
`example.com` covers it and its subdomains, `=example.com` only that name,
and `*` is a wildcard.

## Changing things while it runs

| Command | Does |
|---|---|
| `cloak set --country ch` | Exit in Switzerland from now on. Options that choose servers work: `--provider mullvad`, `--entry ivpn`, `--obfuscate tcp`, `--strategy random`, `--sticky 0`, `--tor`, the providers' filters (`--ivpn-multihop`, `--mullvad-country`…); `--profile NAME` changes just one profile |
| `cloak set --route direct` | Change where unmatched connections go |
| `cloak reset` | Back to the configured settings |
| `cloak pause [vpn\|blocking\|all] [10m]` | Pause the VPN (connections go out directly) or blocking, for a while or until `resume` |
| `cloak resume [vpn\|blocking\|all]` | End a pause |
| `cloak allow example.com [--for 1h]` | A site is broken? Unblock it, for good or for a while |
| `cloak deny example.com` / `unlist example.com` | Your own denylist; take a host off either list |
| `cloak block on\|off` | Turn blocking on or off |
| `cloak block add gafam` / `remove gafam` / `refresh` | Change the lists, or fetch them again |
| `cloak status [--json]` | Profiles, countries, blocking, counters |

Changes made with `set`, `block`, `allow` and `deny` last across restarts
(in the state folder) and come before the config file; `reset` undoes
`set`. Pauses and `allow --for` end when the VPN stops.

`cloak pause vpn` sends connections out from your own address until you
resume: that's the one control command that turns the VPN off without
stopping it.

`set` only chooses servers: `--country`, `--provider`, `--entry`,
`--obfuscate`, `--provider-weight`, `--strategy`, `--sticky`,
`--no-shuffle`, `--tor`, `--tor-over-vpn` and the providers' filters
(the options ending in `-country`, `-entry-country`, `-port`,
`-multihop`, `-secure-core`, `-free-only`, `-owned-only`, `-p2p`,
`-port-forward-only`). Anything else would let whoever may control it
point root at credentials or files of their choosing: credentials go in
`/etc/cloak/*.env` (as root), other options in the config's
`[profiles]`, and `--wg-config` or `--proton-dir` must point inside
`env_dir`.

## monitor

```sh
cloak monitor                  # everything
cloak monitor github ssh       # lines mentioning github or ssh
cloak monitor 'BLOCKED'        # just what's being blocked
cloak monitor '!firefox'       # all but firefox
cloak monitor --json | jq .    # for scripts
```

A live, scrolling list of every connection and blocked lookup: the time,
the program that made it, where it went, which VPN server and country
carried it, or which rule or list blocked it, with the daemon's status.
Filters work like grep: words match anywhere, `*` is a wildcard, `!word`
hides lines. Press `/` to change the filter, space to freeze the view, `c`
to clear, `q` to quit. Piped, it prints plain lines instead.

## Who may control it

The running VPN listens on a Unix socket in its runtime folder (Linux,
macOS) or a named pipe (Windows). Root (an administrator on Windows) may
always use it. On Linux and macOS, members of `control_group`, and the user
given with `up --control-user` (what the desktop app passes), may too.
`control_group` and `--control-user` aren't supported on Windows: they're
ignored with a warning. On Windows, `cloak` refuses a control pipe that
wasn't made by SYSTEM or an administrator, so another program can't pose
as the VPN.

The daemon's log, `state.json` and `runtime.json` are readable by root
only (and by `control_group`, when it's set); on macOS the service's log
`/var/log/cloak-vpn.log` is 0600. The runtime folder can be entered by
everyone but not listed, and holds a world-readable `pid` file next to
the socket, so every user's `cloak` can tell whether the VPN is running
(for the [kill switch notice](#when-the-kill-switch-blocks-the-internet)).
The desktop app's settings view, while the VPN is off, needs
`control_group` membership to read them.

Anyone who may control it can pause it, change its routes, see every
connection in the monitor, and change blocklists. Give it only to people
you'd trust with root's view of the network.

## How it works, per system

All three:

- A TUN device gets the traffic. The same userspace TCP/IP stack as
  `cloak run` (cloak-netstack, on smoltcp) turns packets into connections.
- DNS is answered by cloak with placeholder addresses (from 198.18.0.0/15),
  so cloak knows the name behind every connection, and the VPN's own
  resolver looks it up inside the tunnel.
- cloak's own WireGuard and direct sockets are kept out of its own route.
- Everything it changes is recorded in `state.json` in the runtime folder
  first, so `cloak down` can undo it even after a crash.
- Commands it runs (nft, ip, networksetup, …) run with a clean
  environment, found on the system's own path: nothing from a user's
  settings files reaches them.

**Linux.** A TUN device (`cloak0`) gets the default route through policy
routing, as `wg-quick` does: a routing table of its own, and rules that send
everything without cloak's firewall mark there. cloak's sockets carry the
mark, so they go out normally. The main table is consulted with
`suppress_prefixlength 1`, so `/1` routes a network pushes to take the
internet around the VPN (the TunnelVision attack, over DHCP) are ignored;
cloak warns about other pushed routes, and `cloak doctor` checks for
them. An nftables table (`inet cloak_vpn`) is the kill switch, in its
`output` chain (this machine) and its `forward` chain (containers and VMs
it routes for), so both are covered, and stay blocked after a crash.
With `block_ipv6 = false`, IPv6 is routed into `cloak0` too, which only
carries IPv4, so it fails instead of leaking. DNS goes to cloak through
systemd-resolved when it runs, otherwise by mounting a new
`/etc/resolv.conf` over the old one.

**macOS.** A utun interface gets routes for the two halves of the address
space (`0.0.0.0/1`, `128.0.0.0/1`), so the real default route stays. cloak's
own sockets are pinned to the physical interface, and follow it when it
changes (Wi-Fi to Ethernet). DNS is set with `networksetup` for every
network service that's on. The kill switch is a pf anchor,
`com.apple/cloak-vpn`, which the stock `pf.conf` already loads. pf can't
tell cloak's own packets apart, so it passes exactly what cloak talks to,
by address, port and protocol, as cloak connects: the direct DNS servers
in the sub-anchor `com.apple/cloak-vpn/dns` (before the rule that blocks
DNS to anyone else), VPN servers and direct connections in
`com.apple/cloak-vpn/allow`, reloaded as they change.

**Windows.** A Wintun adapter gets routes for the two halves of the
address space and the lowest-metric DNS server. cloak's sockets are pinned
to the real network's interface. The kill switch is a set of persistent
filters in the Windows Filtering Platform, in cloak's own sublayer
(`{6c0a7e1d-2b5f-4c3a-9e8d-c10ac10a0001}`), as Mullvad's are: the adapter
goes when cloak exits, the filters don't, even across restarts, until
cloak starts again or `cloak down` removes them.

## The kill switch

With `kill_switch = true` (the default), only these may leave the computer
other than through cloak:

| | Linux (nftables) | macOS (pf) | Windows (WFP) |
|---|---|---|---|
| cloak's own traffic | by firewall mark | by exact address, port and protocol, as cloak connects (VPN servers, direct DNS servers, direct connections) | by program (cloak itself) |
| Loopback | yes | yes | yes |
| DNS (port 53) to anyone but cloak | refused, even on the LAN (for containers too) | refused, even on the LAN, except to the direct DNS servers | refused |
| The local network (10/8, 172.16/12, 192.168/16, 169.254/16, multicast, broadcast) | yes | yes | yes |
| DHCP, from the client's port 68 to 67 | yes | yes | yes |
| IPv6 link-local, multicast, ULA (`fc00::/7`) | yes | yes | yes |
| Everything else | refused | refused | refused |

With `block_ipv6 = true` (the default), IPv6 is refused except link-local
and multicast, whether or not the kill switch is on.

cloak's own way past it is only for its providers and servers: the
providers' APIs are asked directly only when no tunnel exists yet (the
first start, or a start while the kill switch holds), through cloak's own
path around the kill switch, with names looked up by cloak itself from
the configured (or the system's) DNS servers, not by the system's
resolver. Once a profile is up, reconnects ask the provider through the
VPN.

**It holds from boot, and through crashes and restarts**, on every
system. With the service installed and `kill_switch = true`, the
boot-time block puts it up before the network starts. If cloak crashes,
stops on an error, or the computer shuts down with it on, it stays: the
network stays blocked until cloak is running again (a service restart:
systemd's `Restart=`, launchd's `KeepAlive`, the Windows service's
recovery), or until `cloak down` (or `cloak service uninstall`) lifts
it. On Windows that includes reboots. If cloak can't start again, the
kill switch stays on and the error says how to lift it. `cloak status`
says when it's held with no VPN running.

### When the kill switch blocks the internet

Nothing leaks, and nothing works either: that's what a kill switch is
for, but whoever's network seems broken needs to know why. So:

- **Every `cloak` command**, and the standalone programs (`cloak-vpn`,
  `cloak-code`, `cloak-web`, `cloak-agents`, `cloak-curl`,
  `cloak-tunnel`), first prints a notice when the kill switch is
  holding the network without a working VPN ("the VPN isn't running", or
  "can't connect" with the reason), with the commands that fix it. A
  one-line "the kill switch is on (the VPN is up)" is shown only by
  `cloak` alone, `cloak help` and `cloak status`.
- **`cloak help kill-switch`** (or `cloak help offline`) explains it all
  offline, with the commands that lift it without cloak. The same text
  is written to `KILL-SWITCH-HELP.txt` next to `vpn.toml` (`/etc/cloak`,
  `%ProgramData%\cloak`) by `cloak service install`, `cloak service hold`
  and `cloak up`. On Windows, `cloak-vpn-unblock.ps1` goes next to it: it
  removes cloak's WFP filters with nothing but PowerShell (they survive
  reboots and uninstalling cloak, and no built-in Windows command removes
  them).
- **`cloak down`** says that traffic now goes out directly.
- **The desktop app** shows a banner, a warning on its tray icon and a
  notification. Its installers lift the kill switch when the app is
  removed (the `.deb`/`.rpm` pre-remove script, the Windows uninstaller),
  if the app started the VPN; a macOS app dragged to the Trash has no
  such hook.

The full text, and the raw commands for each system, are in
[troubleshooting.md](troubleshooting.md#internet-blocked-the-kill-switch).

**Not covered by the kill switch**: other machines on your LAN (they're
reachable on purpose), and traffic you send around the VPN yourself.
Every way to do that is an opt-in, by name:

| Opt-in | What goes out directly |
|---|---|
| `kill_switch = false` | Anything, whenever the VPN isn't working |
| `udp = "direct"` (+ `direct_stun = true`) | UDP other than DNS (+ STUN and TURN) |
| `default = "direct"`, `cloak up --default direct` | Connections no rule matches |
| A rule with `route = "direct"` | What the rule matches |
| `cloak pause vpn` | Everything, until `cloak resume` |
| `[block] download_direct = true` | Blocklist downloads, when no profile is connected |

(`block_ipv6 = false` isn't one: IPv6 is then routed into cloak, and
dropped there.)

## Choosing servers

These options work the same for `cloak curl`, `run`, `socks`, `connect`,
the send commands, Python, and profiles of the system VPN (full table in
[cli.md](cli.md#choosing-servers)).

- **One exit per site, by default.** Each site (`example.com` with all its
  subdomains) keeps the endpoint it first got until it's gone unused for
  `--sticky` seconds (default 1200, 20 minutes). Different sites get
  different endpoints, so they can't link your visits to each other by IP,
  and each site sees one visitor at one address, as it would from anyone
  else. `--sticky 0` gives every connection a fresh pick instead, which
  stands out: one visitor from many addresses at once is rare.
- Sites are told apart by their registrable domain, with a built-in list
  of common suffixes (`co.uk`, `com.au`, `github.io`, …); under a suffix it
  doesn't know, sites share an endpoint.
- **Strategies** pick the endpoint for a new site: `round-robin` (default),
  `sequential` (stay on one until it fails), `random`, or
  `provider-weighted` (a provider first, evenly or by `--provider-weight
  ivpn=2,proton=1`, then a random endpoint in it, so a provider with 7,000
  routes doesn't swamp one with 40).
- `--country us,ch` keeps endpoints that exit in those countries, across
  providers. Endpoints of unknown country (plain `--wg-config` files) are
  left out then. An unknown code gets an error listing the countries
  available.
- Servers are shuffled unless `--no-shuffle`.
- **Server lists are cached.** Each provider's public server list is
  fetched once and kept ([configuration.md](configuration.md#caches)).
  A copy older than 12 hours is used and refreshed through the tunnels in
  the background; one older than 3 days is refreshed through the tunnels
  before the pool is ready (keeping the old copy if that fails). So the
  providers' APIs see your real address only on the very first run.
  Logins and keys (NordVPN's credentials, PIA's token and key
  registration) are never cached: without multihop they're fetched
  directly each run, from a provider you're a customer of anyway.
- **Failover.** A server that doesn't complete the WireGuard handshake
  (5 s), or stops passing traffic, is benched for 5 minutes and the
  connection is retried on another, up to 5 servers. Problems on the
  destination's side (a name that doesn't exist, a refused port) are not
  blamed on the VPN.
- **Lazy tunnels.** A tunnel starts the first time it's needed and closes
  after two idle minutes, so thousands of endpoints cost nothing until
  used.

Each provider also has its own filters (`--ivpn-country`,
`--proton-secure-core`, `--mullvad-owned-only`, …); see
[cli.md](cli.md#providers) and [providers.md](providers.md).

## Multihop across providers

IVPN, Mullvad and Proton (Secure Core) offer their own multi-hop, but then
one company runs both servers and could see both ends. `--entry` splits the
route between two providers: you connect to the entry provider, and your
tunnel to the exit provider runs inside that tunnel (WireGuard in
WireGuard).

```sh
cloak curl --entry ivpn:ch https://api.ipify.org        # enter via IVPN in Switzerland
CLOAK_ENTRY=ivpn cloak run -- firefox                   # same, any IVPN server
```

Both providers need their credentials set. The entry provider's servers
then serve only as entries; every other configured provider supplies the
exits, and `--country`, `--provider` and the strategy pick among those
exits as usual. In a system VPN profile it's `entry = "ivpn:ch"`. The
desktop app saves it in `options.env` for every tool.

| Who | Sees |
|---|---|
| Your network, ISP | Encrypted UDP to the entry server, as with one hop |
| Entry provider | Your address; encrypted UDP to the exit server, but not what's inside |
| Exit provider | The entry server's address, not yours; the sites you visit (and their contents, unless HTTPS) |
| Sites you visit | The exit server's address |

So neither provider alone sees who you are and where you go. Both together
(or someone watching both servers' traffic) could match them up by timing.
If the entry and exit are the same provider, cloak warns: that company
sees both ends, and its own multi-hop does the same job with less
overhead.

The exit providers' own API calls (their server lists, NordVPN's
credentials, PIA's login and key registration) go through the entry
tunnel too, so the exit provider doesn't see your address there either.

Each packet carries a second WireGuard header, so the inner tunnel's MTU
is 80 bytes smaller, and traffic takes the longer path through both
servers. One entry tunnel is shared by all the exits in use; if it fails,
another entry server is tried.

## Networks that block VPNs

Some networks (offices, hotels, some countries) block WireGuard: by its
port, by blocking UDP altogether, or by recognising its packets.
`--obfuscate` (`CLOAK_OBFUSCATE`) changes what your tunnel looks like on
the wire:

| Mode | Providers | What the network sees |
|---|---|---|
| `port` | IVPN, Windscribe (UDP 443); Mullvad (UDP 53) | WireGuard on a port networks leave open, the one QUIC (443) or DNS (53) uses. Gets past port blocks; a filter that looks at the packets still recognises WireGuard |
| `tcp` | Mullvad | One TCP connection to port 443 with WireGuard inside, using Mullvad's [udp-over-tcp](https://github.com/mullvad/udp-over-tcp) (each datagram preceded by its length). Gets past networks that only let TCP out. It isn't TLS, so a filter that reads into the connection can tell it's not HTTPS |

```sh
cloak curl --provider mullvad --obfuscate tcp https://api.ipify.org
CLOAK_OBFUSCATE=tcp CLOAK_ENTRY=mullvad cloak run -- firefox   # exits at other providers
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

- **Mullvad's Shadowsocks mode** wraps WireGuard in Shadowsocks. Its ports
  are only in Mullvad's app relay list, not in the server list cloak reads.
- **Mullvad's QUIC mode** sends WireGuard as HTTP/3 datagrams (MASQUE). It
  needs an HTTP/3 client with datagram support, which cloak doesn't have.
- **AmneziaWG** changes WireGuard's headers, so it needs servers that run
  AmneziaWG, and none of the supported providers do.
- **Proton's Stealth, NordVPN's obfuscated servers, Surfshark's
  NoBorders** are the providers' own protocols (or OpenVPN only), not
  documented for other clients.

## Checking for leaks

`cloak doctor` checks, with the system VPN up, that it's running and not
paused, that its kill switch is on, that the system's DNS points at cloak
(and repeats the DNS leak test through the system's own resolver), that
an IPv6 connection outside the tunnel doesn't get out, that no route your
network pushed takes the internet around the VPN, what `udp = "direct"`
lets out, and (Linux) whether containers and VMs are covered. The desktop app runs
the same checks with System VPN → Check for leaks. See
[troubleshooting.md](troubleshooting.md#cloak-doctor).

`cloak doctor --leaks` is a leak test of its own that needs no outside
"what's my IP" site. Each check is `PASS`, `WARN`, `FAIL` or `SKIP`, with
how to fix each failure; the exit status is 1 if any failed, and `--json`
gives the same as JSON. Every check says whether it used the network:

| Check | How | Network |
|---|---|---|
| System VPN | Running, not paused, its default route | no |
| cloak curl, run, tunnel and socks | Asks cloak's own echo endpoint (`--echo URL`, by default the hosted relay's `/ip`) through the VPN pool, and compares the address with this computer's interfaces | through the VPN only |
| The system VPN | The same, for a connection the system VPN routes (only when it would go through a profile) | through the VPN only |
| DNS | Each resolver the system uses, and the interface its route takes | no |
| DNS sockets | Every open connection to port 53/853 and the program that has it (`/proc` on Linux, `netstat` elsewhere); cloak's own are fine | no |
| IPv6 | Public IPv6 addresses, and whether the IPv6 route takes the tunnel or the kill switch refuses it | no |
| WebRTC | Whether STUN (UDP 3478) can leave around the VPN (`udp = "direct"` with `direct_stun`) | no |
| Kill switch | Linux: in a throwaway user and network namespace, loads the very nftables table and routes cloak writes for your settings, sends test packets (TCP 443, QUIC, STUN, DNS to a public resolver and the router, IPv6) and counts those that leave by the fake uplink, with the tunnel up and after it's deleted. Nothing touches the real system | no |
| Firewall | The system VPN's rules are all in place: its nftables table (Linux), its pf anchor (macOS) or its WFP filters (Windows) | no |

`--offline` skips the two exit checks, so nothing at all is sent. A
failure's fix is offline too, and every report ends with the way out of a
blocked internet.

```text
$ cloak doctor --leaks --offline
Looking for leaks; this takes a few seconds (nothing is sent)...
cloak doctor --leaks: 9 checks, 1 failed

WARN  System VPN: not running, so only what you start with cloak (curl, run, tunnel, socks) goes through the VPN; other programs, DNS, IPv6 and WebRTC aren't covered
      fix: `sudo cloak up` covers the whole system
SKIP  cloak curl, run, tunnel and socks: not tested: --offline
SKIP  The system VPN: not tested: --offline
SKIP  DNS: without the system VPN, programs outside cloak use the system's resolvers directly (cloak curl, run, tunnel and socks look names up inside the tunnel)
PASS  DNS sockets: no program is talking to a DNS server directly right now (62 connections looked at)
PASS  IPv6: this computer has no public IPv6 address, so none can leak
SKIP  WebRTC: without the system VPN, browsers outside cloak use STUN directly
FAIL  Kill switch (tested in a throwaway namespace with your settings): with the tunnel gone, a web connection (TCP 443), QUIC (UDP 443), WebRTC's STUN (UDP 3478), DNS to a public resolver, DNS over TCP, DNS to the router went out directly; with it up, DNS to the router went around it
      fix: kill_switch = true in vpn.toml (the default), then restart the VPN
SKIP  Firewall: the system VPN isn't running, so there are no rules to check

Network: nothing was sent; everything was looked at on this computer.
Internet blocked? `sudo cloak down` lifts the kill switch (traffic then goes out directly, around the VPN); `cloak help kill-switch` explains it all, offline.
```

(That config had `kill_switch = false`; with the default, the kill switch
line is `PASS` and the exit status 0.)

## Limits

- **TCP only, IPv4 only.** UDP other than DNS is blocked (or sent direct
  with `udp = "direct"`, Linux only). ICMP isn't carried, so `ping`
  doesn't work. IPv6 is refused so programs fall back to IPv4.
- **The kill switch holds until cloak runs again or `cloak down`**, on
  every system (on Windows across reboots too). That's the point, but it
  means no internet until then:
  [what to do](troubleshooting.md#internet-blocked-the-kill-switch).
- **A `--wg-config` file whose `Endpoint` is a host name** can't be
  looked up while the kill switch holds: use the server's IP address.
- **macOS and Windows are newer.** They're tested in CI on real machines,
  but have seen less use than Linux. `units` rules and `udp = "direct"` are
  Linux only; `users` rules work on Linux and macOS; `control_group` is
  ignored on Windows.
- **Containers and VMs** with their own network stacks are routed through
  it and covered by the kill switch (IPv4; IPv6 too with
  `block_ipv6 = false`, refused with the default), but their programs
  can't be told apart by `programs` or `users` rules. DNS to resolvers on
  your LAN is refused for them too: use cloak's `10.89.0.1`.
- **A VPN hides your address, not your identity.** Programs keep their own
  TLS fingerprints, cookies and logins.
