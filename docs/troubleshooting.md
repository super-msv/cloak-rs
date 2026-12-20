# Troubleshooting

- [Internet blocked? The kill switch](#internet-blocked-the-kill-switch)
- [cloak doctor](#cloak-doctor)
- [The VPN or the destination?](#the-vpn-or-the-destination)
- [Common errors](#common-errors)
- [cloak run](#cloak-run)
- [The system-wide VPN](#the-system-wide-vpn)
- [cloak send](#cloak-send)
- [cloak code](#cloak-code)
- [cloak fetch, search and mcp](#cloak-fetch-search-and-mcp)
- [Seeing more](#seeing-more)

## Internet blocked? The kill switch

The system-wide VPN (`cloak up`) has a kill switch: while it's on, nothing
on the computer reaches the internet except through the VPN. It stays on
whenever the VPN isn't working: from boot until the VPN is up (when it's
installed as a service), after the VPN crashed or failed to start, and
after shutting down with it on. That's on purpose, so nothing leaks, but
it means that until the VPN works again (or you turn the kill switch off),
websites, mail and updates can't get through. Your local network (router,
printers) still works.

**Every `cloak` command says so first**, with the fix, while it's
happening:

```text
! The cloak kill switch is on, and the VPN isn't running: nothing can reach
! the internet. If your network seems broken, this is why. To fix it:
!   Start the VPN:                 sudo cloak up
!   Or turn the kill switch off:   sudo cloak down   (traffic then goes out directly)
!   Everything about it, offline:  cloak help kill-switch   (or /etc/cloak/KILL-SWITCH-HELP.txt)
!   If the cloak command itself doesn't work: sudo nft delete table inet cloak_vpn
```

When the VPN is running but can't connect, it says "the VPN can't connect"
instead, with the reason and `cloak status`. `cloak status` itself says
when the kill switch is holding the network.

To get out, in this order:

1. **Start the VPN**: `sudo cloak up` (Windows: `cloak up` in an
   Administrator terminal). Once it's up, everything works again, through
   the VPN.
2. **Or turn the kill switch off**: `sudo cloak down` (Windows: `cloak
   down`). This stops the VPN and lifts the kill switch; your traffic then
   goes out directly, outside the VPN, until you start it again.
3. **If `cloak up` keeps failing**: `cloak status` and the log say why
   (`sudo cat /run/cloak-vpn/log` or `journalctl -u cloak-vpn` on Linux;
   `sudo cat /var/run/cloak-vpn/log` or `/var/log/cloak-vpn.log` on macOS;
   `%ProgramData%\cloak\run\log` on Windows). `sudo cloak check` checks
   `vpn.toml`, `sudo cloak setup` enters your provider's details again.
4. **To stop it coming back at boot**: `sudo cloak service uninstall`, or
   keep the service and set `kill_switch = false` in `/etc/cloak/vpn.toml`.
5. **Last resort, if the `cloak` command itself is missing or broken**,
   with the system's own tools:

   | | Commands |
   |---|---|
   | Linux | `sudo nft delete table inet cloak_vpn`<br>`sudo umount /etc/resolv.conf` ("not mounted" is fine)<br>`sudo systemctl disable --now cloak-vpn.service cloak-vpn-killswitch.service` |
   | macOS | `sudo pfctl -a com.apple/cloak-vpn -F all`<br>`sudo networksetup -setdnsservers Wi-Fi empty` (and so for each service `networksetup -listallnetworkservices` lists)<br>`sudo launchctl bootout system /Library/LaunchDaemons/cloak-vpn-killswitch.plist`<br>`sudo launchctl bootout system /Library/LaunchDaemons/cloak-vpn.plist` |
   | Windows (Administrator terminal) | `powershell -ExecutionPolicy Bypass -File "%ProgramData%\cloak\cloak-vpn-unblock.ps1"`<br>`sc.exe config cloak-vpn start= disabled` |

   On Windows the kill switch is a set of Windows Filtering Platform
   filters, which stay across restarts and even after cloak is uninstalled;
   no built-in Windows command removes them, so the script (written next
   to `vpn.toml`) does. `sc.exe config cloak-vpn start= auto` undoes the
   second line.

All of this works without the internet: `cloak help kill-switch` (also
`cloak help offline`) prints it, and the same text is in
`KILL-SWITCH-HELP.txt` next to `vpn.toml` (`/etc/cloak` on Linux and
macOS, `%ProgramData%\cloak` on Windows), written by `cloak service
install` and `cloak up`. Here it is in full for each system, exactly as
printed:

<details>
<summary>Linux: <code>cloak help kill-switch</code></summary>

```text
cloak's kill switch: when your internet is blocked
==================================================

WHAT IT IS
  The system-wide VPN (`cloak up`) has a kill switch. While it's on, nothing
  on this computer can reach the internet except through the VPN, so nothing
  leaks out if the VPN stops. The local network (your router, printers)
  still works.

WHY YOUR INTERNET IS BLOCKED
  The kill switch stays on whenever the VPN isn't working: from the moment
  the computer starts until the VPN is up (when it's installed as a
  service), after the VPN crashed or failed to start, and after shutting
  down with it on. Until the VPN works again, or you turn the kill switch
  off, websites, mail and updates can't get through.

  What it's doing now:      cloak status

1. START THE VPN
    sudo cloak up
  Once it's up, everything works again, through the VPN.

2. OR TURN THE KILL SWITCH OFF
    sudo cloak down
  This stops the VPN and lifts the kill switch: your traffic then goes out
  directly, outside the VPN, until you start it again.

IF `cloak up` KEEPS FAILING
  - Read why:               cloak status
    and its log:            sudo cat /run/cloak-vpn/log    (as a service: journalctl -u cloak-vpn)
  - Check the VPN settings: sudo cloak check
    (the settings file is /etc/cloak/vpn.toml)
  - Enter your VPN provider's details again: sudo cloak setup
  - Until it's fixed, turn the kill switch off: sudo cloak down

STOP IT COMING BACK AT BOOT
    sudo cloak service uninstall
  or keep the service and set   kill_switch = false   in /etc/cloak/vpn.toml

LAST RESORT: IF THE cloak COMMAND ITSELF DOESN'T WORK (missing or broken)
  These lift the kill switch with the system's own tools:
    sudo nft delete table inet cloak_vpn
    sudo umount /etc/resolv.conf    ("not mounted" is fine)
    sudo systemctl disable --now cloak-vpn.service cloak-vpn-killswitch.service

This text is also in /etc/cloak/KILL-SWITCH-HELP.txt.
```

</details>

<details>
<summary>macOS: <code>cloak help kill-switch</code></summary>

```text
cloak's kill switch: when your internet is blocked
==================================================

WHAT IT IS
  The system-wide VPN (`cloak up`) has a kill switch. While it's on, nothing
  on this computer can reach the internet except through the VPN, so nothing
  leaks out if the VPN stops. The local network (your router, printers)
  still works.

WHY YOUR INTERNET IS BLOCKED
  The kill switch stays on whenever the VPN isn't working: from the moment
  the computer starts until the VPN is up (when it's installed as a
  service), after the VPN crashed or failed to start, and after shutting
  down with it on. Until the VPN works again, or you turn the kill switch
  off, websites, mail and updates can't get through.

  What it's doing now:      cloak status

1. START THE VPN
    sudo cloak up
  Once it's up, everything works again, through the VPN.

2. OR TURN THE KILL SWITCH OFF
    sudo cloak down
  This stops the VPN and lifts the kill switch: your traffic then goes out
  directly, outside the VPN, until you start it again.

IF `cloak up` KEEPS FAILING
  - Read why:               cloak status
    and its log:            sudo cat /var/run/cloak-vpn/log    (as a service: /var/log/cloak-vpn.log)
  - Check the VPN settings: sudo cloak check
    (the settings file is /etc/cloak/vpn.toml)
  - Enter your VPN provider's details again: sudo cloak setup
  - Until it's fixed, turn the kill switch off: sudo cloak down

STOP IT COMING BACK AT BOOT
    sudo cloak service uninstall
  or keep the service and set   kill_switch = false   in /etc/cloak/vpn.toml

LAST RESORT: IF THE cloak COMMAND ITSELF DOESN'T WORK (missing or broken)
  These lift the kill switch with the system's own tools:
    sudo pfctl -a com.apple/cloak-vpn -F all
    sudo networksetup -setdnsservers Wi-Fi empty    (and so for each service `networksetup -listallnetworkservices` lists)
    sudo launchctl bootout system /Library/LaunchDaemons/cloak-vpn-killswitch.plist
    sudo launchctl bootout system /Library/LaunchDaemons/cloak-vpn.plist

This text is also in /etc/cloak/KILL-SWITCH-HELP.txt.
```

</details>

<details>
<summary>Windows: <code>cloak help kill-switch</code></summary>

```text
cloak's kill switch: when your internet is blocked
==================================================

WHAT IT IS
  The system-wide VPN (`cloak up`) has a kill switch. While it's on, nothing
  on this computer can reach the internet except through the VPN, so nothing
  leaks out if the VPN stops. The local network (your router, printers)
  still works.

WHY YOUR INTERNET IS BLOCKED
  The kill switch stays on whenever the VPN isn't working: from the moment
  the computer starts until the VPN is up (when it's installed as a
  service), after the VPN crashed or failed to start, and after shutting
  down with it on. Until the VPN works again, or you turn the kill switch
  off, websites, mail and updates can't get through.

  Run these commands in an Administrator terminal: open the Start menu,
  type "terminal" (or "PowerShell"), right-click it, "Run as administrator".

  What it's doing now:      cloak status

1. START THE VPN
    cloak up
  Once it's up, everything works again, through the VPN.

2. OR TURN THE KILL SWITCH OFF
    cloak down
  This stops the VPN and lifts the kill switch: your traffic then goes out
  directly, outside the VPN, until you start it again.

IF `cloak up` KEEPS FAILING
  - Read why:               cloak status
    and its log:            C:\ProgramData\cloak\run\log
  - Check the VPN settings: cloak check
    (the settings file is C:\ProgramData\cloak\vpn.toml)
  - Enter your VPN provider's details again: cloak setup
  - Until it's fixed, turn the kill switch off: cloak down

STOP IT COMING BACK AT BOOT
    cloak service uninstall
  or keep the service and set   kill_switch = false   in C:\ProgramData\cloak\vpn.toml

LAST RESORT: IF THE cloak COMMAND ITSELF DOESN'T WORK (missing or broken)
  These lift the kill switch with the system's own tools:
    powershell -ExecutionPolicy Bypass -File "C:\ProgramData\cloak\cloak-vpn-unblock.ps1"
    sc.exe config cloak-vpn start= disabled
  The script removes cloak's firewall filters (the Windows Filtering
  Platform sublayer {6c0a7e1d-2b5f-4c3a-9e8d-c10ac10a0001}), which otherwise stay even across restarts
  and after cloak is uninstalled. The second line stops the cloak-vpn
  service starting at boot (`sc.exe config cloak-vpn start= auto` undoes it).

This text is also in C:\ProgramData\cloak\KILL-SWITCH-HELP.txt.
```

</details>

The desktop app shows the same: a banner, a warning on the tray icon and
a notification while the kill switch blocks the internet. Its installers
lift the kill switch when the app is removed (the `.deb` and `.rpm`
pre-remove script, the Windows uninstaller), if the app started the VPN;
a macOS app dragged to the Trash has no such hook, so run `sudo cloak
down` (or the commands above) first.

What the notice can't do:

- The separate `cloak-curl` and `cloak-tunnel` programs don't show it.
- A normal user who can't ask a running daemon (the control socket is
  root's, and they aren't in `control_group`) gets no notice from it.
- While the daemon is still starting, it says "the VPN isn't running".

## cloak doctor

```console
$ cloak doctor
ok    System VPN: running; connections no rule matches go to `vpn`
ok    Kill switch: on, so nothing gets out around the VPN if it stops
ok    Address through the VPN: sites see 203.0.113.45
ok    DNS for cloak curl, run and socks: looked up by Example Hosting AB (Sweden) (these should be your VPN's)
ok    System DNS: goes to the system VPN (10.89.0.1), which looks names up through the VPN
ok    DNS for other programs: looked up by Example Hosting AB (Sweden) (these should be your VPN's)
ok    IPv6: blocked; a test connection outside the tunnel didn't get out (no answer)
ok    Routes: the network doesn't route any of the internet around the VPN
ok    Settings: encrypted, with the key in your system's keychain
ok    Settings: only you can read them
ok    Versions: every cloak program found is 0.7.0, like this one
ok    messaging reaches the relay through your VPN, each mailbox from its own endpoint
```

Each line is `ok`, `warn` or `fail`; the exit status is 1 if any check
failed, and `--json` gives the same as JSON (each check with an `id`). It
checks:

- **Your address** as sites see it through the VPN (from api.ipify.org).
  `--compare-direct` also fetches it directly, without the VPN, to make
  sure they differ and to name your own internet provider. That is the
  only time it reveals your real address to anyone.
- **DNS**: a random name under bash.ws (a DNS leak echo, no account) is
  looked up through the VPN, and the echo says which DNS servers asked for
  it. They should be your VPN's; with `--compare-direct`, one from your own
  provider is a fail. With the system VPN up, it also checks that the
  system's DNS points at cloak, and repeats the test through the system's
  own resolver (only when the system VPN would carry it into the VPN).
- **IPv6**, with the system VPN up: whether it blocks IPv6 or has the kill
  switch on, and one IPv6 connection outside the tunnel, which should not
  get out.
- **The system VPN** (`system-vpn`, `kill-switch`): running, not paused,
  connected, its kill switch on.
- **UDP** (`udp`), when `udp = "direct"`: a warning that games, calls and
  QUIC show your address; a fail with `direct_stun = true`, since any
  website can then learn your address through WebRTC.
- **Containers and VMs** (`forwarding`, Linux): when the computer forwards
  traffic or has network bridges, says whether the kill switch covers them.
- **Routes** (`routes`): routes your network pushed that take part of the
  internet around the VPN (TunnelVision). A warning with the kill switch
  on (it still blocks them), a fail without.
- **Your settings**: encrypted, the key in the keychain (not a file next to
  them), nobody else able to read them.
- **Versions**: other cloak programs on your `PATH`, and the running
  system VPN, should match this one.
- **Messaging** (`messaging`): how `cloak send` and the other messaging
  commands would reach the relay: through your VPN or over Tor (ok),
  directly because `CLOAK_SEND_DIRECT` is set (warn), or not at all (fail,
  with how to fix it).

Parts of cloak that aren't installed or set up are skipped or reported as
such. It takes the VPN options too, to test other settings than the saved
ones. It uses your providers' public server lists like every cloak tool:
from the cache when there is one, refreshed through the VPN
([configuration.md](configuration.md#caches)). The desktop app runs the
same checks with System VPN → Check for leaks.

## The VPN or the destination?

cloak keeps two kinds of failure apart: **the VPN** being broken, and
**the destination** being broken. Only the first moves on to another
server.

| What happened | `cloak curl` says | Exit | Server benched? |
|---|---|---|---|
| No endpoint completed a handshake or passed traffic | `VPN problem: no working VPN tunnel could be established` | 97 | yes, each failed one for 5 min |
| The name doesn't exist (NXDOMAIN or no address) | `could not resolve host: the name doesn't exist (looked up through the VPN)` | 6 | no |
| The destination refused the connection | `the destination refused the connection (the VPN is working)` | 7 | no |
| The destination never answered, but the tunnel did | `the destination did not respond (the VPN is working)` | 28 | no |

Over Tor the same errors name Tor: `Tor problem: couldn't connect to the
Tor network`, `(Tor is working)`, `(looked up by the Tor exit)`.

How it tells:

- Names are looked up with a DNS query to the VPN's resolver through the
  tunnel, and the answer code is kept. NXDOMAIN means the name doesn't
  exist; no answer at all means the tunnel is dead.
- If the resolver itself reports an error (SERVFAIL), one other endpoint
  gets a try before the name is blamed.
- When a connection times out, cloak checks whether the tunnel still
  carries traffic by asking the VPN's resolver something. If it does, the
  destination is the one not answering.
- A name that turned out not to exist is remembered for a minute, so
  retries don't hammer every server.

## Common errors

**"no WireGuard handshake reply"**: wrong key or address for that provider,
or UDP to the server is blocked on your network. Try another `*_PORT`
(`--ivpn-port 443`), or [`--obfuscate`](system-vpn.md#networks-that-block-vpns).

**"the server answered the handshake but its reply did not verify"**: a
preshared key is missing or wrong. IVPN needs one (`IVPN_PRESHARED_KEY`),
and so do Windscribe and AirVPN configs that have one.

**"no VPN configured"** (or `NoEndpoints`): no provider has credentials
where this program looks. Run `cloak setup`, or check the settings folder
with `cloak vault`. The system VPN reads `/etc/cloak`, not your folder:
`sudo cloak setup`.

**"no endpoint exits in XX; available: …"**: no server in that country
among your providers. The message lists the ones there are.

**"the entry provider X is not configured"**: `--entry` needs that
provider's credentials too.

**"… is encrypted, and its key isn't here"** or **"the key to the
encrypted settings … isn't available"**: the keychain is locked, or this
is another login (or root). Unlock the keychain, or run as the user who
wrote the files. The system VPN gets the key from the desktop app; to use
a user's folder by hand, see `cloak up --key-from`.

**A settings file you wrote by hand is ignored**: once a folder is
encrypted, a plaintext file put there isn't used until you encrypt it with
`cloak vault seal` (anyone could have put it there). `cloak vault edit
FILE` writes it encrypted in the first place.

**"FILE is readable by other users; run: chmod 600 FILE"**: what it says.

**"ignoring KEY (only cloak's and VPN providers' settings belong here)"**:
settings files only set cloak's and the providers' variables
([configuration.md](configuration.md#settings-files-env)).

**"Tor problem: couldn't connect to the Tor network"** on a network that
blocks Tor (some countries, offices and schools): use bridges. Get some
from https://bridges.torproject.org (or by email to `bridges@torproject.org`
from a Gmail or Riseup address, or from @GetBridgesBot on Telegram)
and add each with `--tor-bridge "LINE"`, or put them all in
`CLOAK_TOR_BRIDGES` in a settings file (lines separated by `;`). Where
plain bridges are blocked too, use obfs4, webtunnel or snowflake bridges
and install the transport program ([which one, and
how](cli.md#bridges-and-pluggable-transports)).

**"the bridge `…` needs a program for the obfs4 transport, and none is
set"** or **"… isn't installed there"**: install lyrebird (obfs4,
webtunnel and snowflake) or snowflake-client (snowflake), then name it with
`--tor-transport obfs4=/path/to/lyrebird` or `CLOAK_TOR_TRANSPORTS`.

**"… this build can't run"** or **"this build has no pluggable
transports"**: a build from source without `--features tor-pt`. Use a
release build, or `cargo install cloak-cli --features tor-pt`. Plain
bridges work in every build.

**"… is a Tor onion address: it can only be reached over Tor, so cloak
never looks it up with DNS. Use --tor"**: onion addresses only exist
inside Tor. Add `--tor` (or `--tor-bridge`). The system-wide VPN never
reaches them: use `cloak run --tor` or `cloak socks --tor`.

**A site shows a CAPTCHA or blocks you**: VPN and Tor exits are shared and
known. Try another country or provider, `cloak curl --impersonate chrome`
(in builds with it), or `--direct-host` for that site if you accept that it
sees your address.

**A site sees a different address on each request**: you're running with
`--sticky 0`, or the site spans several registrable domains (its pages on
one, its API on another), which get separate exits.

**The first run is slow**: cloak fetches each provider's server list once
and caches it; later runs start from the cache.

## cloak run

**"Firefox (or Chrome, VS Code…) isn't on the VPN"**: these keep a single
instance. Starting another one hands the job to the copy already running,
outside the namespace. cloak warns when a program exits at once without
making a connection. Start it with its own profile:
`cloak run -- firefox --no-remote --profile "$(mktemp -d)"`, or use
[`contrib/cloak-firefox`](../contrib/cloak-firefox).

**Notifications, the keyring, "open with" or opening links don't work
inside `run`**: the program can't reach D-Bus, systemd's user manager,
Docker, Podman, containerd, snapd, GnuPG's dirmngr or gvfsd, because each
of them could make connections for it outside the VPN.
`--allow-socket PATH` (repeatable) lets one through, if you accept that.
Your display and sound still work.

**A permission error creating the namespace**: `cloak run` needs
unprivileged user namespaces. On Debian and Ubuntu:
`sysctl kernel.unprivileged_userns_clone=1`; on Ubuntu 24.04 and later,
AppArmor's `kernel.apparmor_restrict_unprivileged_userns` restricts them.
Or use `cloak socks`, or the system VPN with a `programs` rule.

**localhost and the LAN aren't reachable inside `run`**: by design.
Inside the namespace, `localhost` is the namespace's own, and everything
else goes through the VPN. `--direct-host my-nas.lan` lets named hosts out
directly.

**ssh inside `run` complains about `/etc/ssh` permissions**: cloak gives
the program its own copy of `/etc/ssh`, so this shouldn't happen; if it
does, use `ProxyCommand cloak-tunnel connect %h %p` instead.

## The system-wide VPN

**No network after boot or a crash, and cloak isn't running**: the kill
switch is holding it, as [above](#internet-blocked-the-kill-switch).
`cloak status` and the log say why the VPN didn't start; `sudo cloak up`
starts it, or `sudo cloak down` lifts the kill switch.

**A `--wg-config` file doesn't connect while the kill switch holds**:
its `Endpoint` names a host, which can't be looked up while nothing gets
out. Use the server's IP address in the file instead.

**A site is broken by blocking**: `cloak allow example.com --for 1h`, or
`cloak pause blocking 10m`. `cloak monitor BLOCKED` shows what's being
blocked, and `cloak explain HOST` says which list or rule did it.

**Games, calls or video meetings don't work**: they use UDP, which is
blocked by default. `udp = "direct"` (Linux) lets it out around the VPN,
or a rule sending those programs `direct`. Calls in a browser still fall
back to TURN over TCP, since STUN stays blocked unless `direct_stun =
true` (which lets websites learn your address).

**An IPv6-only site doesn't load**: IPv6 is refused so nothing leaks
around the VPN.

**Blocklists aren't updated**: they download through the VPN. With no VPN
profile connected (`default = "direct"` and no rule to a profile), they
wait and the cached copies are used; `[block] download_direct = true`
fetches them from your own address instead.

**A container can't resolve names**: under the kill switch, DNS to
resolvers on your LAN is refused for containers too. Point them at cloak's
`10.89.0.1`.

**"--KEY can't be changed with `set`"**: `set` goes over the control
socket, which `control_group` members can use too, so it only changes
which servers are used: `--country`, `--provider`, `--entry`,
`--obfuscate`, `--provider-weight`, `--strategy`, `--sticky`,
`--no-shuffle`, `--tor`, `--tor-over-vpn`, and the providers' filters
(`--ivpn-country`, `--mullvad-multihop`, `--proton-secure-core`, …).
Credentials go in `/etc/cloak/*.env`, other options in the config's
`[profiles]`, and `--wg-config` or `--proton-dir` must point inside
`/etc/cloak`.

**"… can be changed by other users; choose another block.cache_dir"** or
**"… belongs to another user"**: the system VPN refuses folders anyone
else could change. Remove the folder and it makes it again, or fix its
owner and mode.

**The service runs an old version after an upgrade**: `cloak service
install` copies the program to a place only root can change and runs that
copy, so run `sudo cloak service install` again after every upgrade.

**Logs**: `/run/cloak-vpn/log` (Linux), `/var/run/cloak-vpn/log` and
`/var/log/cloak-vpn.log` for the service (macOS), `%ProgramData%\cloak\run\log`
(Windows), or `journalctl -u cloak-vpn` for the systemd service. They're
readable by root (and `control_group`) only. `cloak up --foreground -v`
logs to the terminal.

## cloak send

**"note: no VPN set up (`cloak setup`), so reaching the relay over Tor
(--direct connects directly)"** (with `-v`): with no VPN set up, messaging
goes over Tor. The first time, Tor takes a while to start.

**"Tor isn't working (…); to connect to the relay directly instead (it
then sees your address, never your content), pass --direct or set
CLOAK_SEND_DIRECT=1 …"**: Tor couldn't be reached (some networks block
it). Set up a VPN (`cloak setup`), or accept that the relay sees your
address: `--direct`, `CLOAK_SEND_DIRECT=1`, in the desktop app the setting
"Connect to the relay directly when no VPN is set up", in Python
`direct=True`.

**"your VPN settings couldn't be decrypted … so not connecting"**: see
the encrypted-settings errors above. `--tor` goes over Tor meanwhile.

**"not forward secret"** or **"sender unverified"** next to an item: it
came to your long-term key, not to a prekey. Expected right after pairing
or linking a device, or after a week without collecting; see
[send.md](send.md#forward-secrecy-and-who-sent-it).

**"some messages may be missing"**: a numbered item never arrived. The
relay dropped it (a full mailbox loses its oldest items) or held it back.
Ask them to send it again, live with `--wait` if it matters.

**Nothing arrives, though they sent it**: is the desktop app (or another
`cloak receive`) running for the same identity? Whichever collects first
gets it.

## cloak code

**A warning about the sandbox at the start, or commands that won't
run.** The full Linux sandbox needs unprivileged user namespaces.
Where they're off, cloak-code falls back to Landlock and seccomp and says
so; where even that can't hold a command's network to cloak's proxy
(Linux without Landlock 4, Windows, `--no-sandbox`), commands, hooks and
MCP servers don't run. Turn user namespaces on (the warning names the setting: `sudo sysctl
kernel.unprivileged_userns_clone=1`, or on Ubuntu 24.04 and later, which
restricts them with AppArmor, `sudo sysctl
kernel.apparmor_restrict_unprivileged_userns=0`), or cover the whole
machine with `sudo cloak up`, or allow commands around the VPN with
`--direct-commands`. `/sandbox` and `/doctor` say which sandbox is in use
and why.

**The claude (or codex) CLI won't start.** The same cause: the CLI runs
only where a sandbox keeps it to cloak's proxy, or the system VPN covers
it, or you allowed it to go direct. The
same fixes, or use the provider's API instead (`cloak code login
anthropic`).

**A cloud model won't connect.** It goes only through your VPN, or Tor
when no VPN is set up; if neither works, nothing is sent. `cloak doctor`
checks the VPN; with Tor, the first start takes a little while to reach
the Tor network. `--direct` sends it straight from this machine if you
choose to.

**Offline mode won't turn on.** Offline
mode needs a model on this machine that answers: start Ollama (or
llama.cpp, LM Studio, vLLM) and pull a model, for example `ollama pull
qwen3-coder`.

**A host was refused.** A host your allow list doesn't name is asked
about; with `-p`, or in a background agent, nobody can answer, so it's
refused. `/audit denied` lists the refusals and `a` lets one through, or
`cloak agent profile set code --allow HOST` allows it for good.

**An MCP server "needs sign-in".** `/mcp login NAME` signs in (OAuth);
where its sign-in server can't register apps, set `client_id` for it in
`code.toml`.

**After a crash or a power cut, where's my work?** It's saved as it goes:
your message as soon as it's sent, then each reply and tool result.
`cloak code -c` carries on the session last active in that folder and says
which (its title, how many messages, when). If it's not the one you
meant, `cloak code -r` lists them all.

**"The last turn stopped after 7 steps (the computer or cloak-code
stopped)"**: that turn was cut off; what it did up to there is kept.
Type "continue" to pick it up. A tool call that never finished shows as
`interrupted: no result`: it may or may not have run, so check (a file
it was writing, a command's effect) before asking for it again.

**Empty `.idea`, `.vscode`, `.claude`, `.cloak`, `.husky` or `.git/hooks`
folders appeared in a project**: older versions' sandbox made them as
placeholders and could leave them after a session was killed. `/doctor`
lists the empty ones no session holds and gives the `rmdir` that removes
them (it only removes empty folders). cloak-code doesn't remove them
itself: it can't tell them from folders you made.

## cloak fetch, search and mcp

**"refused" for a URL.** Addresses on this machine and your own network
(loopback, private, link-local, cloud metadata), in any spelling, are
refused, before and after every redirect. `--allow-local` lets them in.
For an agent, its profile decides: `cloak agent check URL --agent NAME`
says what would happen and which setting would allow it.

**A search engine shows `blocked` or `backing_off`.** It asked for a
CAPTCHA or limited the rate, so it's left alone for a while (a minute,
then longer) while the others answer. cloak never switches exits to get
past one. Results still come from the other engines.

**A page comes back nearly empty.** It's filled in by JavaScript:
`--render always` renders it in a Firefox or Chrome you have installed.

**An MCP client says over HTTP that a tool was refused.** Over HTTP the
server can't ask you anything, so every question is answered no. Run it
over stdio for tools that ask.

## Seeing more

`-v` on any command shows each decision with the endpoint involved.
`RUST_LOG=cloak_reqwest=debug` (or `cloak_send=debug`, `cloak_vpn=debug`)
shows more. `cloak curl -v` prints the endpoint each request used, and
`--list-endpoints` the whole pool.
