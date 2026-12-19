# Configuration: files, folders and environment variables

Where cloak keeps everything, on each system, and every environment variable
it reads.

- [Your settings folder](#your-settings-folder)
- [Settings files (`*.env`)](#settings-files-env)
- [The vault: encrypted settings](#the-vault-encrypted-settings)
- [What's in the settings folder](#whats-in-the-settings-folder)
- [The system-wide VPN's folders](#the-system-wide-vpns-folders)
- [Caches](#caches)
- [Environment variables](#environment-variables)

## Your settings folder

`cloak curl`, `run`, `socks`, `connect`, the send commands, `cloak
fetch` and `search`, `cloak code`, `cloak mcp` and `cloak agent`, the
Python package and the desktop app all use one folder, the first of:

1. `$CLOAK_CONFIG_DIR`, if set and not empty.
2. Windows: `%APPDATA%\cloak` (usually `C:\Users\NAME\AppData\Roaming\cloak`).
3. `$XDG_CONFIG_HOME/cloak`, if `XDG_CONFIG_HOME` is set.
4. `~/.config/cloak`, on Linux and on macOS alike.

The system-wide VPN runs as root and uses its own folder instead
([below](#the-system-wide-vpns-folders)).

## Settings files (`*.env`)

At startup, each cloak program reads every file ending in `.env` in the
settings folder, in name order, and sets each variable that isn't set
already. So the command line wins over the environment, and the
environment wins over the files.

The format is `KEY=VALUE` lines:

```sh
# ~/.config/cloak/ivpn.env
IVPN_PRIVATE_KEY   = <PrivateKey>
export IVPN_PRESHARED_KEY="<PresharedKey>"
IVPN_ADDRESS       = 172.21.0.2
```

Spaces around `=`, a leading `export`, single or double quotes around the
value, blank lines and `#` comments are all fine. Keys are letters, digits
and `_`.

**Only cloak's own variables are taken from these files**: names starting
with `CLOAK_`, `IVPN_`, `MULLVAD_`, `PROTON_`, `NORDVPN_`, `SURFSHARK_`,
`WINDSCRIBE_`, `AIRVPN_`, `OVPN_`, `AZIREVPN_` or `PIA_`. Anything else
(`PATH`, `LD_PRELOAD`, …) is ignored with a warning, because it would reach
every program cloak starts, as root for the system VPN. `CLOAK_CONFIG_DIR`,
`CLOAK_VPN_CONFIG` and `CLOAK_KEYCHAIN` are ignored too: where settings come
from is for the caller to say, not a file.

The program `cloak run` starts, the editor `cloak vault edit` opens and the
programs the desktop app opens don't get the variables the files set: your
credentials stay out of their environment.

On Linux and macOS, cloak warns about a settings file that other users can
read (`chmod 600` fixes it).

`cloak setup` writes these files for you. To change one later, use
`cloak vault edit FILE` (the files are encrypted, below).

## The vault: encrypted settings

Everything cloak keeps in the settings folder is encrypted on disk:

- the `*.env` files (credentials and options),
- the WireGuard configs that `cloak setup` copied under `wireguard/`,
- cloak-send's `identity.json`, `contacts.json`, `groups.json`,
  `seen.json`, `sent.json`, `prekeys.json` and `timers.json` under `send/`,
- the desktop app's message history (`send/desktop-history.enc`), its
  choices (`send/desktop.json`), pictures you pasted to send
  (`send/pasted/`) and its changes to the system VPN while it's off
  (`vpn-changes.json`),
- cloak-code's settings (`code.toml`, `keybindings.json`, the plugins'
  list `plugins/plugins.json`) and everything under `code/` (keys,
  secrets, sessions, checkpoints, history, approvals, schedules),
- cloak-agents' files under `agents/`.

What stays unencrypted, and why (instructions you write, plugins you
install, Tor's public directory cache, the key file itself where there's
no keychain), is in
[security.md](security.md#everything-cloak-writes-and-whether-its-encrypted);
`cloak vault status` lists it for your computer.

How:

- One random 256-bit **master key** per folder. Each kind of file has its
  own key, derived from it with HKDF-SHA256: one for VPN credentials and
  WireGuard configs (`*.env`, `*.conf`, `vpn-changes.json`), one for
  cloak-send's files, one for the desktop app's history, one for
  cloak-code's files, one for agents', one for settings (`code.toml`,
  `keybindings.json`, `send/desktop.json`, `plugins/plugins.json`). The
  system VPN is handed the VPN key only, so it can't open your identity,
  your messages or your settings.
- Each file is encrypted with XChaCha20-Poly1305 (a random 24-byte nonce
  per write). The file starts with `CLOAKV2\n`, and the encryption is
  bound to that header and to the file's name in its folder, so one
  encrypted file can't be swapped for another: it's refused.
- The master key is kept by your system: the Secret Service on Linux
  (GNOME Keyring, KWallet), the Keychain on macOS, the Credential Manager
  on Windows, under the service name `cloak` and the account
  `vault <folder path>`.
- Where there's no keychain (most servers, containers, root), the key is
  the file `vault.key` in the settings folder, readable only by you.
  `CLOAK_KEYCHAIN=off` (or `0`, `no`, `false`) asks for a key file anyway.
- Plaintext files from before the vault are encrypted the first time a
  cloak program runs as you. After that, **a plaintext file put in the
  folder isn't used** until you encrypt it with `cloak vault seal`:
  anyone who could write there could have put it there.
- Settings you may edit by hand are the exception: a `code.toml`,
  `keybindings.json` or `send/desktop.json` you save there in plaintext
  (or one from an older cloak) is encrypted the next time a program reads
  it, over the plain copy, and read encrypted from then on. That's one
  way: nothing writes it plain again. `cloak vault edit code.toml`
  changes it in your editor. With the vault locked and no passphrase
  given, the program stops instead. (`cloak code --ephemeral`, which
  writes nothing, reads it as it is.)
- Files are written to a temporary file first and renamed into place,
  with mode 0600 on Linux and macOS, and on Windows with access for you,
  SYSTEM and Administrators only.

```sh
cloak vault status           # locked or not, how many files are encrypted, what isn't and why
cloak vault status --json    # the same for scripts (--unlock: also whether a duress passphrase is set)
cloak vault edit ivpn.env    # change one in $VISUAL or $EDITOR (created if it's missing)
cloak vault edit code.toml   # your cloak-code settings, the same way
cloak vault show ivpn.env    # print one
cloak vault seal             # encrypt the plaintext files you put there
cloak vault lock             # keep the key under a passphrase instead (asked once per run)
cloak vault passphrase       # change it; `cloak vault lock --off` goes back to the keychain
cloak vault duress           # a second passphrase that destroys everything and opens an empty vault
cloak wipe --now             # destroy the key and every encrypted file, at once
```

With `cloak vault lock`, `vault.lock` holds the key under your passphrase
and the keychain entry (or `vault.key`) goes. Every command that needs it
asks once (`CLOAK_VAULT_PASSPHRASE` gives it without asking), and so does
the desktop app when it starts. Forget the passphrase and nothing opens.
The duress passphrase and `cloak wipe` are explained, limits included, in
[security.md](security.md#a-passphrase-a-duress-passphrase-and-wiping).
Neither touches the system VPN's settings, so a kill switch can always be
lifted with `sudo cloak down`.

What it protects against, and what not, is in
[security.md](security.md#settings-on-disk). In short: with the key in the
keychain, a copy of the folder (a backup, a synced folder, a stolen disk
image without your login) doesn't give away your credentials or identity.
With a key file, it only protects against a copy of a single file.

If the key is missing (a locked keychain, another login) while encrypted
files are there, cloak refuses to make a new key, and the send commands and
the desktop app refuse to connect to the relay at all: they can't tell
whether a VPN was meant to be used.

Not covered: putting back an older copy of a file, or of the whole folder
(from a backup, say). Each file is authentic, just old, and a counter that
could tell would have to live outside the folder (it would roll back with
it); someone who can write to the folder can change what runs cloak
anyway.

Files from 0.7 (`CLOAKV1`) are read and written again in the new format
automatically; cloak before 0.8 can't read the new format, so update
every cloak program you use together.

### Handing the key to the system VPN

Root has no keychain of its own and can't open yours. When the desktop app
starts the system VPN with your settings folder (`cloak up --credentials
DIR`), it hands over the key to the VPN's files only (not the master key)
through `--key-from -` on the VPN's standard input (on macOS, a private
pipe): never on disk, never in the process list.

## What's in the settings folder

| Path | What | Encrypted |
|---|---|---|
| `PROVIDER.env` (`ivpn.env`, `mullvad.env`, `proton.env`, `nordvpn.env`, `surfshark.env`, `windscribe.env`, `airvpn.env`, `ovpn.env`, `azirevpn.env`, `pia.env`) | Credentials, as `cloak setup` saves them. Any other `*.env` name works too | yes |
| `wireguard.env`, `wireguard/NAME/*.conf` | WireGuard configs from other providers: `cloak setup` copies them under `wireguard/` and points `CLOAK_WG_CONFIG` at them | yes |
| `options.env` | Settings for every provider at once, saved by the desktop app: `CLOAK_ENTRY` and `CLOAK_OBFUSCATE` | yes |
| `vault.key` | The vault's key, when there's no keychain | (it is the key) |
| `send/identity.json` | Your long-term key for cloak send | yes |
| `send/contacts.json`, `send/groups.json` | Contacts and groups | yes |
| `send/prekeys.json` | Your prekeys' secrets, and contacts' prekeys kept for later | yes |
| `send/seen.json`, `send/sent.json` | Items already collected, and numbering of what you send | yes |
| `send/timers.json` | Disappearing-message timers | yes |
| `send/desktop.json` | The desktop app's settings (relay, theme, notifications, …) | yes (a plaintext one from before is encrypted when the app starts) |
| `send/pasted/` | Pictures pasted into the desktop app, to send | yes |
| `send/desktop-history.enc` | The desktop app's message history, under the vault's history key. Older versions' history (with its own key, `desktop-history.key` or keychain service `cloak-desktop`) is moved in by the app | yes |
| `vpn-changes.json` | The desktop app's changes to the system VPN while it's off, handed to it when the app starts it | yes (with the VPN's key) |
| `code.toml`, `keybindings.json` | cloak-code's settings and keys ([code.md](code.md#settings)) | yes (plaintext saved by hand is encrypted when next read) |
| `code/` | cloak-code's keys, secrets, sessions, checkpoints, history, approvals, schedules | yes |
| `plugins/plugins.json`, `plugins/NAME/` | cloak-code's list of plugins (each pinned to its commit and a hash of its files); the plugins themselves | the list yes; the plugins no (published code, run by path) |
| `code/export-key` | the age key `/export` seals to (made on first use) | yes |
| `AGENTS.md`, `rules/`, `commands/`, `skills/`, `output-styles/`, `hooks/`, `agents/NAME.md` | Instructions, commands, skills, styles, hooks and agent definitions you write for cloak-code | no (yours to edit; cloak only reads them) |
| `agents/*.json`, `agents/*.log` | cloak-agents' profiles, credentials, memory, audit log | yes |
| `tor/` | Arti's state and the cached Tor directory | no (not secret: Tor's public directory and your choice of guard relays) |

The `.backup` files `cloak backup` writes are wherever you put them,
encrypted with your passphrase.

## The system-wide VPN's folders

`cloak up` runs as root (SYSTEM on Windows) and keeps its own settings and
state, made so only administrators can change them. It refuses to use a
folder anyone else could change.

| | Linux | macOS | Windows |
|---|---|---|---|
| Config file | `/etc/cloak/vpn.toml` | `/etc/cloak/vpn.toml` | `%ProgramData%\cloak\vpn.toml` |
| Credentials (`env_dir`) | `/etc/cloak/*.env` | `/etc/cloak/*.env` | `%ProgramData%\cloak\*.env` |
| Runtime: control socket (pipe on Windows), `pid`, `state.json`, `runtime.json`, `log` | `/run/cloak-vpn` | `/var/run/cloak-vpn` | `%ProgramData%\cloak\run` |
| Kept changes (`set`, `block`, `allow`, `deny`) | `/var/lib/cloak-vpn` | `/Library/Application Support/cloak-vpn` | `%ProgramData%\cloak\state` |
| Blocklist cache | `/var/cache/cloak` | `/Library/Application Support/cloak-vpn/cache` | `%ProgramData%\cloak\cache` |
| Kill switch help (offline) | `/etc/cloak/KILL-SWITCH-HELP.txt` | `/etc/cloak/KILL-SWITCH-HELP.txt` | `%ProgramData%\cloak\KILL-SWITCH-HELP.txt`, `cloak-vpn-unblock.ps1` |
| Boot service | `/etc/systemd/system/cloak-vpn.service` and `cloak-vpn-killswitch.service` | `/Library/LaunchDaemons/cloak-vpn.plist` and `cloak-vpn-killswitch.plist` (log `/var/log/cloak-vpn.log`) | Windows service `cloak-vpn` |
| The program the service runs (a copy) | `/usr/local/libexec/cloak/cloak` | `/Library/PrivilegedHelperTools/cloak/cloak` | `%ProgramFiles%\cloak\cloak.exe` |

The runtime folder can be entered by everyone but not listed; the log,
`state.json` and `runtime.json` in it are readable by root only (and by
`control_group`, when set), and the `pid` file by everyone (so every
user's `cloak` can tell whether the VPN runs). The config file's
`env_dir`, `block.cache_dir`, `network.runtime_dir` and
`network.state_dir` move these. `CLOAK_VPN_CONFIG` or `--config` picks
another config file. The credentials in `/etc/cloak` are encrypted like
yours, with the key in `/etc/cloak/vault.key` (root has no keychain).

`sudo cloak setup` writes the system VPN's credentials. With
`cloak up --credentials DIR` it reads a user's settings folder instead
(what the desktop app does); then the paths in `CLOAK_WG_CONFIG` and
`PROTON_CONFIG_DIR` must stay inside that folder, or they're ignored.

## Caches

| What | Where |
|---|---|
| Providers' public server lists | `$CLOAK_CACHE_DIR/servers`, else `$XDG_CACHE_HOME/cloak/servers`, else `~/.cache/cloak/servers` (Windows: `%LOCALAPPDATA%\cloak\servers`). Used as they are for 12 hours; older, used and refreshed through the tunnels in the background; older than 3 days, refreshed through the tunnels before the pool is ready (the old copy is kept if that fails). Logins and keys (NordVPN's credentials, PIA's token) are never cached |
| `cloak run --block` lists | Windows: `%LOCALAPPDATA%\cloak\blocklists`; elsewhere `$XDG_CACHE_HOME/cloak/blocklists`, else `~/.cache/cloak/blocklists`, else the system's temporary folder. Refreshed after a day. `CLOAK_CACHE_DIR` doesn't move these |
| System VPN lists | see the table above, refreshed every `block.refresh_hours` (24) |
| Tor directory | `tor/` in the settings folder |

## Environment variables

Every option in [cli.md](cli.md) with an `[env: …]` has its variable; the
VPN options' variables are listed there. These are the rest, and the
general ones:

| Variable | Used by | What it does |
|---|---|---|
| `CLOAK_CONFIG_DIR` | everything except the system VPN | The settings folder ([above](#your-settings-folder)). Not taken from `.env` files |
| `CLOAK_KEYCHAIN` | everything | `off` (or `0`, `no`, `false`): keep the vault's key in `vault.key` instead of the keychain. Not taken from `.env` files |
| `CLOAK_VPN_CONFIG` | `cloak up` and the other system VPN commands | The config file (`--config`). Not taken from `.env` files |
| `CLOAK_CACHE_DIR` | everything but the system VPN | Where server lists are cached (`servers/` in it) |
| `CLOAK_COUNTRY`, `CLOAK_PROVIDER`, `CLOAK_STRATEGY`, `CLOAK_STICKY`, `CLOAK_ENTRY`, `CLOAK_OBFUSCATE`, `CLOAK_WG_CONFIG` | curl, run, socks, connect, send commands, Python | [Choosing servers](cli.md#choosing-servers) |
| `CLOAK_TOR`, `CLOAK_TOR_OVER_VPN` | the same, not Python | [Tor options](cli.md#tor-options) |
| `CLOAK_TOR_BRIDGES`, `CLOAK_TOR_TRANSPORTS` | everything that uses Tor (`--tor`, and Tor chosen because no VPN is set up), Python included | Bridges and pluggable transport programs, `;` between several ([bridges](cli.md#bridges-and-pluggable-transports)). Setting them doesn't turn Tor on |
| `CLOAK_BLOCK`, `CLOAK_BLOCK_HOST`, `CLOAK_ALLOW_HOST`, `CLOAK_DIRECT_HOST` | `cloak run` | [Blocking and routing](cli.md#blocking-and-routing-options-run) |
| `CLOAK_IMPERSONATE` | `cloak curl`, Python | `chrome`, `firefox` or `none` |
| `CLOAK_SOCKS_LISTEN`, `CLOAK_SOCKS_AUTH` | `cloak socks` | Listen address, and `user:password` |
| `CLOAK_RELAY` | send commands, Python | The relay URL (default `wss://relay.cloak-rs.com`) |
| `CLOAK_SEND_DIRECT` | send commands, Python | `1`: reach the relay directly, as `--direct` / `direct=True` (the relay then sees your address) |
| `CLOAK_SEND_FETCH_DELAY` | send commands, Python | The most to wait, in seconds, between the relay saying something arrived and fetching it (default: a random 3 to 60 s in the background; an open chat fetches within 0 to 3 s, never more than this). `0`: at once |
| `CLOAK_RELAY_LISTEN` | `cloak relay` | Listen address (default `127.0.0.1:4000`) |
| `CLOAK_PASSPHRASE` | `cloak seal -p`, `cloak open`, `cloak backup`, `cloak restore` | The passphrase, instead of asking for it |
| `IVPN_*`, `PROTON_*`, `MULLVAD_*`, `NORDVPN_*`, `SURFSHARK_*`, `WINDSCRIBE_*`, `AIRVPN_*`, `OVPN_*`, `AZIREVPN_*`, `PIA_*` | as above | Provider credentials and filters: [cli.md](cli.md#providers) |
| `RUST_LOG` | everything | Log filter, e.g. `RUST_LOG=cloak_reqwest=debug` (`-v` sets a useful one) |
| `CLOAK_VAULT_PASSPHRASE` | everything that opens the vault | The vault's passphrase when it's locked ([security.md](security.md#a-passphrase-a-duress-passphrase-and-wiping)); the desktop app ignores it. Not taken from `.env` files |
| `CLOAK_CORE_DUMPS` | every cloak program | `1`: leave crash dumps as the system has them (cloak turns them off, so a dump can't hold keys), to debug a crash |
| `CLOAK_IDENTITY_TIMEZONE`, `CLOAK_IDENTITY_LOCALE`, `CLOAK_IDENTITY_COUNTRY`, `CLOAK_IDENTITY_USER`, `CLOAK_IDENTITY_HOSTNAME` | `cloak code`, `cloak fetch`, `cloak search` | The identity commands and the browser present, as `[identity]` in code.toml ([code.md](code.md#the-identity-commands-and-the-browser-show-identity)); `--timezone` and `--locale` for fetch and search |
| `CLOAK_CODE_PROVIDER`, `CLOAK_CODE_MODEL` | `cloak code` | The model provider and model (`--llm`, `--model`) |
| `CLOAK_CODE_DIRECT`, `CLOAK_CODE_DIRECT_COMMANDS` | `cloak code` | `1`: cloud models directly (`--direct`); commands run where their network can't be held to the proxy (`--direct-commands`). Both are opt-ins around the VPN |
| `CLOAK_CODE_OFFLINE` | `cloak code` | `1`: offline mode (`--offline`), nothing leaves this machine |
| `CLOAK_CODE_CLAUDE`, `CLOAK_CODE_CODEX`, `CLOAK_CODE_GEMINI` | `cloak code` | The `claude`, `codex` and `gemini` programs to run (else found on `PATH`) |
| `CLOAK_CODE_BROWSER` | `cloak code` | The browser for the browser tools |
| `CLOAK_CODE_RUNTIME_DIR`, `CLOAK_CODE_DAEMON_IDLE` | `cloak code` | The background daemon's socket folder (default `$XDG_RUNTIME_DIR/cloak`), and how long it waits idle, in seconds |
| `CLOAK_CODE_TIMER_DIR` | `cloak code schedule` | Write the timer files here and register nothing: to look before installing |
| `CLOAK_CODE_ACP_DEBUG` | `cloak code acp` | `1`: log the protocol to standard error |
| `MAX_MCP_OUTPUT_TOKENS` | `cloak code` | The most tokens of one MCP answer the model gets (`[mcp] max_output_tokens`, default 10000) |
| `CLOAK_THEME` | `cloak code`, `cloak chat` | `light` or `dark`: the terminal's background, when `COLORFGBG` doesn't say |
| `CLOAK_AGENT` | `cloak mcp`, `cloak agent` | The agent's profile name (`--agent`, default `default`) |
| `CLOAK_MCP_TOKEN` | `cloak mcp --http` | The bearer token clients must send (else one is made up and printed) |
| `CLOAK_WEB_DIRECT` | `cloak fetch`, `cloak search`, Python `cloak.fetch` | `1`: connect directly, around the VPN and Tor (`--direct`) |
| `CLOAK_WEB_BROWSER` | `cloak fetch`, Python | The Firefox or Chrome that renders pages needing JavaScript |
| `NO_COLOR` | `cloak chat`, `cloak code`, the logo | Turns colour off |
| `XDG_CONFIG_HOME`, `XDG_CACHE_HOME` | everything | Base folders, as above |
| `APPDATA`, `ProgramData`, `ProgramFiles` | Windows | Base folders, as above |
| `VISUAL`, `EDITOR` | `cloak vault edit` | The editor |

Build and test variables are in [building.md](building.md#development).
