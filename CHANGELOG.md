# Changelog

What changed in each release of cloak, newest first. Every crate, the
Python package and the desktop app share one version number.

## 0.8.5 (2026-12-28)

- **Security, D-Bus:** zbus 6.9 fixes RUSTSEC-2026-0724 (a D-Bus message
  with an unknown header field stopped zbus reading its connection).
  Computer use's desktop-portal backend and the desktop app's sleep
  listener on the system bus now use it. The desktop app's notification
  and "show in folder" plugins still use zbus 5 (no fixed release yet),
  on your session bus only.

- **Code:** with `--no-sandbox`, the model was still told its commands
  ran sandboxed, so it said it couldn't restart your services when it
  could. It's now told they run on your machine, in your session, with
  localhost reached directly. With `--direct` (or `--direct-commands`)
  too, commands no longer get cloak's proxy variables, so a server the
  agent restarts connects as one you start from your terminal does.
- **Code:** the built-in `explore` subagent ran on any local model it
  could find (one on your network too) instead of the model you chose.
  It now uses the session's model, like the other built-ins; an agent
  file can still ask for `model: local`.
- **Security, system VPN:** started by the desktop app with your
  settings folder, the system VPN took `CLOAK_CACHE_DIR` from it, so
  something running as you could choose the server lists root uses, in a
  folder it writes to. Root now keeps its own cache, and the server-list
  cache's temporary file is always made new (never through a link).
- **Security, agents:** the `seal` tool asks you before sealing for an
  `age1…` key (it could be anyone's) and records every seal in the audit
  log. In cloak code, a file it seals, sends or opens is checked as
  `read` checks it: outside the project it's risky, and a secret file
  (`~/.ssh`, …) always asks.
- **Security, messaging:** a group member's name, given by whoever added
  them, is cleaned of escape sequences everywhere it's shown
  (`cloak group show` printed it as it came).
- **Canary:** `contrib/check-canary.sh` reads the date from the signed
  text only (a `Date:` line added outside it counted) and refuses one in
  the future.
- **CI:** checks run on pull requests again: they cloned the branch
  named by the run, which a pull request doesn't have.
- **Security, code:** the claude and codex CLIs' sign-ins
  (`~/.claude/.credentials.json`, `~/.codex/auth.json`) are hidden from
  commands like `~/.ssh` is, where the sandbox shows your home folder.
  A provider header named anything (`X-Org`) is scrubbed like a key when
  its value looks like one. `/walkthrough` takes saved secrets out of the
  prompt and commands it shows. Plugins are fetched over https only
  (`http://` URLs are refused, and git won't follow a redirect to http).
  `/taint off` and `/taint on` are in the audit log.
- **Security, agents:** private hosts are recognised as the web tools
  recognise them: names without a dot, a trailing dot, `.corp`,
  `.intranet`, `.home` and the rest, not only `localhost`, `.local`,
  `.internal`, `.lan` and `.home.arpa`. `send_file` checks every file for
  secrets before it goes, not only text files.
- **Privacy, code:** a name or term you listed for placeholders is found
  when it's wrapped onto the next line too.
- **Python:** `e2e_seal` seals for contacts with their post-quantum keys
  when all are known, as `cloak seal` does (it always used X25519).
- **Desktop app:** sealing for someone whose post-quantum key isn't known
  yet says it used X25519 keys, as `cloak seal` does. A message whose
  sender couldn't be verified says so in words, and its notification
  too, not only with an icon.
- **Canary:** `contrib/canary.sh` also strips C1 and bidi control
  characters from the headlines it fetches.
- **Releases:** the nightly tag moves to a commit once that commit's
  files are up, not before they're built.
- **Docs:** the relay's "keeps no logs" says what it means (Workers Logs
  off; Cloudflare still sees connections); reproducible builds are the
  Linux x86_64 build's; stale notes on changing your identity key and a
  relay limit per address are fixed.

## 0.8.4 (2026-12-21)

- **Code:** with `--no-sandbox`, a service an agent started or
  restarted didn't work: its calls to other services on this machine went
  to cloak's proxy and got 403, and `systemd-run --user` had no session.
  Commands now leave this machine out of the proxy (`NO_PROXY`) and get
  your `XDG_RUNTIME_DIR` and session bus; your other variables still
  aren't passed on.
- **Code:** unattended running, for runs you leave overnight:
  `--unattended`, `unattended = true` in code.toml or `/unattended on`.
  Nothing waits for you: permission questions are answered yes, this
  once, plans are approved, the model's questions are left to its
  judgment, and turns aren't cut off at 200 steps. Your deny rules, the
  sandbox and cloak's tunnel still hold.
- **Messaging:** a collect cut short (quitting `cloak receive` or a chat
  at the wrong moment) could lose an offline message without saying so:
  it was marked as arrived before it reached you. What a collect takes is
  now marked only once it's handed over, so such a message is fetched
  again, or else reported missing.
- **VPN:** with the kill switch on, if cloak's DNS (a mount over
  `/etc/resolv.conf`) couldn't be undone while the VPN restarted, its
  record was lost and `cloak down` left DNS pointing at cloak. The record
  now keeps it.
- **Messaging:** an item taken from a mailbox is yours before the relay
  is told to delete it, so a delete that fails can't drop it.

## 0.8.3 (2026-12-21)

- **Computer use** ([computer.md](docs/computer.md)): with `cloak code
  --computer`, any model can see a screen and drive its mouse and
  keyboard.
  - By default a **sandboxed virtual desktop** of its own (Linux, with
    Xvfb or Xephyr): a browser on its own display, its apps in the full
    sandbox with none of your files, their connections only through a
    proxy that follows the session's egress policy over the VPN or Tor.
  - `--computer browser`: the private headless browser only, on any
    system with Chrome or Chromium.
  - `--computer desktop`: your own screen (X11; Wayland through the
    desktop portal on GNOME and KDE, or the compositor's own protocols on
    Hyprland, Sway, river and Wayfire), only after you say yes each
    session, told that every screenshot goes to the model's provider. `[computer] real_desktop =
    "allow"` skips the question for unattended runs, `"never"` refuses it.
  - Anthropic's models get Anthropic's own computer tool, OpenAI's
    `computer-use-preview` its own through the Responses API (nothing
    stored at OpenAI; its safety checks ask you), every other model a
    `computer` function tool with the same actions. Screenshots are scaled
    to 1280×800 and clicks scaled back; only the last few are sent again.
  - The screen counts as untrusted content, and text typed into the
    sandbox goes through the exfiltration guard.
  - `/computer` shows it, switches, pauses, stops or turns it off;
    `[computer]` in your own `code.toml` sets the defaults.
- **`cloak mcp --computer`**: the same sandboxed desktop as an MCP tool,
  for any client, with screenshots as image content; its connections
  follow the agent's profile.
- **Desktop app:** a running agent's computer shows in the sidebar: watch
  its screen live, pause the model, take over with your own clicks and
  keys.

- **Desktop app:** delete a message, from your history or (your own) for
  everyone: the contact's or group's app takes it out of theirs. Only the
  sender's own messages can go that way. Older versions ignore it.
- **Messaging:** two contacts meet again when one side vanished without
  the relay knowing (Ctrl-C, a closed chat, a crash): its leftover
  waiting connection kept the meeting place taken for up to 10 minutes,
  so `send --wait`, `receive --from` and chats took minutes to connect.
  A pairing nobody answers in 20 seconds is let go, a taken meeting
  place is asked for less and less often, and connections close before
  cloak exits.
- **VPN:** a server that doesn't answer the handshake is skipped under all
  its routes at once (a dead multihop entry cost 5 seconds per exit
  behind it).
- **Messaging:** `cloak chat NAME`, `receive --from`, `send --to` and the
  desktop app get going in seconds instead of up to a minute or more:
  - the VPN tunnels of every mailbox to be opened (and of the meeting
    channels) come up all at once beforehand, so opening mailboxes one at
    a time, with pauses, doesn't wait on a tunnel each (the relay sees
    nothing of it; the pauses stay).
  - `cloak chat NAME` comes up as soon as it knows whether they're online
    (it looks for them and watches their mailbox at once), and what they
    left shows up on the screen as it's collected, once: it was collected
    twice before the screen came up. While the chat is on, only today's
    mailbox is looked at when the relay says something came.
  - `cloak receive --from NAME` takes a sender who's waiting
    (`send --wait`) first, and collects what they left after it: an old
    item in the mailbox used to end it, leaving the sender waiting. With
    nothing either way, it collects while it waits on the meeting channel.
  - `cloak send --to NAME` of something bigger than a mailbox takes, to
    someone offline, waits for them (as `--wait` does) and says so,
    instead of failing.
  - A VPN server that didn't answer is remembered for a few minutes in
    the cache folder (its address and public key only), so the next
    command skips it at once instead of waiting for its handshake again.
  - The desktop app warms every mailbox's tunnel at once on a full check,
    and when the relay says something came, looks only in that contact's
    recent mailboxes.
  - `-v` shows seconds since the start on each line, to see where the
    time goes.
- **cloak-send (library):** `mailbox::collect_with` with `Options`
  (`recent`: only the mailboxes that can still get something; `stop`: a
  `Stop` that ends a collect between items, never halfway through one),
  `mailbox::prepare`, `net::prepare_channels`. `Link::wait_for` looks for
  a waiting sender first and returns `Incoming { left, live, more }`
  (both, when there's both), and takes a `waiting` callback.

- **cloak:** `cloak desktop` opens the desktop app (from `CLOAK_DESKTOP`,
  next to `cloak`, on your `PATH`, or where its installers put it), or
  says how to get it.

## 0.8.2 (2026-12-19)

- **cloak code:** `ask_timeout = "5m"` in code.toml (or `--ask-timeout
  5m`): a question nobody answers in that long counts as "no", and the
  run carries on without it, so a blocker in the middle of the night
  doesn't stall an unattended run. A countdown shows under the question.
  Off by default. The model's own questions (and plan approvals) have
  their own `question_timeout` (`--question-timeout`), also off: set
  only `ask_timeout`, and they still wait for you.
- **cloak code:** the codex CLI's standalone install (`~/.local/bin/codex`
  linking into `~/.codex/packages/…`) starts again: the CLI runs by its
  real path, with its package's files readable in its sandbox.
- **cloak code:** a subagent's live view (enter on it in the list) takes
  the whole screen instead of a small panel above the prompt; esc brings
  the session back as it was.
- **cloak code:** the footer and the line after each turn show input
  read from the prompt cache apart (`↑ 6.2k (+12k cached)`): every
  request sends the conversation again, so the cached count grows fast
  and was easy to mistake for the context's size.
- **cloak-web:** a connection that takes as long as the whole request
  is reported as a timeout, not a network error (a request's connect
  limit only applies when it's shorter than the request's own).

## 0.8.1 (2026-12-19)

### Added

- **cloak code:** reading a web page no longer has to stop an unattended
  run. `untrusted = "allow"` in code.toml, `--trust-untrusted`, or
  `/taint off` in a session keeps the taint recorded (`/taint` shows it)
  but stops it making risky actions, the exfiltration guard and messages
  ask; `/taint on` brings the questions back. The default is unchanged,
  and a project's settings can't turn it off.

### Fixed

- **cloak code:** OpenRouter models now get their real context window
  from OpenRouter's model list (1M tokens for DeepSeek, for example)
  instead of a 32k default, so the context meter no longer shows hundreds
  of percent full and compaction waits until it's needed. The list is
  fetched through your VPN without your API key; `context_window` in
  `[providers.openrouter]` still overrides it.

## 0.8.0 (2026-12-19)

cloak becomes a set of privacy and security tools on one private network:
web fetch and search, a coding agent and tools for AI agents join the VPN
tools, messaging and the system VPN, and all of them go through your VPN,
or Tor, unless you ask otherwise.

### Upgrading from 0.7

- **Messaging:** mailbox items are now in format 5, padded inside each
  frame. cloak 0.7 can't read them: everyone you message should update.
  `cloak send --pad` on a live transfer also needs 0.8 on the other side.
- **The relay:** while the hosted relay is under load it asks clients
  for a proof of work; 0.7 clients can't give one and are refused until
  the load passes.
- **cloak code:** saved project rules ("don't ask again" for this project)
  now record which repository they belong to, so each asks again once.
- **cloak code:** `/agents` without an argument now opens the list of this
  session's agents and background commands; `/agents manage` is the old
  picker (details, edit, new).
- **The vault:** files from 0.7 are bound to their names the first time
  0.8 opens the folder; a 0.7 file found after that is refused.

### Browse and fetch

- `cloak fetch` and `cloak search`: pages as clean Markdown, text or HTML
  (PDFs as text), and searches across several engines at once, merged;
  each site and each engine on an exit of its own, no API keys. Pages that
  need JavaScript are rendered in a Firefox or Chrome you have. Search
  returns without waiting for slow engines. Also as `cloak-web`, the
  `cloak.fetch` and `cloak.search` Python functions, and a Rust crate.
- One presented identity: the browser that renders pages shows a neutral
  time zone and language (`--timezone`, `--locale`), not yours.
- Tor bridges (`--tor-bridge`), pluggable transports for obfs4, snowflake
  and webtunnel through lyrebird or snowflake-client you install
  (`--tor-transport`, in release builds), and onion services. `.onion`
  names are never looked up off Tor.
- `cloak curl` and the Python package send a browser's User-Agent, never
  their own.
- `localhost` is this machine (RFC 6761): never looked up, both `127.0.0.1`
  and `::1` tried, so a server listening on IPv4 only is reached.

### Talk and send

- Photos, PDFs and office files are sent without their metadata (GPS
  position, camera, author, company), stripped from a copy that's checked
  to still open; the command says what went (`--keep-metadata` to keep
  it). Folders never carry their owner.
- Every live frame is padded to one of eight sizes; `cloak send --pad`
  pads a whole file to a Padmé size; `cloak chat --cover` sends cover
  traffic, so when you type doesn't show (also in the desktop app).
- `cloak identity rotate`: a new identity key, without pairing again.
- Backups need a passphrase strong enough. Notifications name the
  sender only. A relay on `localhost` is reached only on loopback.
- The relay resists floods without knowing who calls it.

### Run code and agents

- `cloak code`: a coding agent in your terminal. Local models are reached
  directly; cloud models (Anthropic, OpenAI, Gemini, OpenRouter, Bedrock,
  and your installed `claude`, `codex` and `gemini` CLIs) only over your
  VPN or Tor, unless you pass `--direct`. Commands, hooks and MCP servers
  run sandboxed (Linux namespaces, Landlock and seccomp; macOS
  `sandbox-exec`) with their network held to cloak's proxy; where it can't
  be held they don't run unless the system VPN covers everything or you
  pass `--direct-commands`.
- In it: permissions with four modes, secrets by name, checkpoints and
  `/rewind`, subagents, MCP servers (stdio and HTTP, with OAuth), hooks,
  plugins, skills, specs, `/loop`, `/goal`, schedules, worktrees,
  background sessions, headless `-p` and the Agent Client Protocol for
  editors.
- Privacy in cloak code: placeholders for personal data (`/privacy`),
  `/audit sent` and `cloak code audit` to see what each request to the
  model carried, secret output hidden from the model
  (`[privacy] secret_output`), `/export` sealed with age (post-quantum),
  offline mode, `/route`.
- A presented identity (`[identity]`): commands, hooks, MCP servers, CLI
  agents and the browser tool see a neutral time zone, language, user and
  host name. In the Linux sandbox the hardware's identifiers (DMI, disk
  and CPU serials, MAC addresses, the GPU's) are hidden, and devices are
  shown only when you allow them (`[sandbox] allow = ["gpu"]`,
  `/sandbox allow`).
- Background agents by default, a list of agents under the prompt
  (`/agents`), ctrl+b to send a running agent or command to the
  background, and autocompact (`[context] autocompact`, 85% by default).
- Crash recovery: sessions are saved after every step, so a crash or a
  kill loses at most the step in flight; `-c` picks up a turn that was
  cut off.
- Plugins from git are pinned to a commit and a hash of their files;
  `/plugin update` shows what changed and asks; `[plugins] trusted_keys`
  checks signatures. Unpinned `npx` and `uvx` MCP servers are flagged.
- `cloak mcp`: one MCP server for any agent, with private web fetch and
  search, sealing, encrypted memory, and (when turned on) sending and
  opening files. `cloak agent`: profiles of what each agent may reach,
  an encrypted, chained audit log, credentials agents use without seeing
  them, and taint (after reading the web, anything that could carry data
  out asks first). Python: `cloak.agents`.

### Protect the whole machine

- The few names looked up before a tunnel exists (providers' APIs,
  servers' names) go over DNS over HTTPS (Quad9, then Mullvad, then
  Cloudflare), padded; `--bootstrap-dns` chooses others.
- `--quantum-resistant`: a post-quantum (ML-KEM-1024) preshared key
  negotiated inside each tunnel with Mullvad's servers; no fallback.
- `cloak app`: a route per app (a profile, direct or blocked), matched by
  path, contents and Flatpak, Snap or bundle id.
- `cloak doctor --leaks`: a leak test with no outside "what's my IP" site:
  exits, DNS, IPv6, WebRTC, the firewall rules and, on Linux, the kill
  switch itself in a throwaway namespace (`--offline` sends nothing).
- The kill switch holds from boot and through crashes and restarts, and
  every `cloak` command says first when it blocks the internet, with the
  way out. Blocklists are never downloaded directly unless you ask.

### Keep things safe at rest

- The vault covers every file cloak writes for you: settings
  (`code.toml`, the desktop app's choices, keybindings), cloak code's and
  agents' files, the desktop app's pictures and VPN changes, with a key
  per purpose. `cloak vault status` says whether it's locked and lists
  what's left unencrypted, and why.
- `cloak vault lock`: the key under a passphrase. `cloak vault duress`: a
  second passphrase that destroys everything and opens an empty cloak.
  `cloak wipe --now` destroys it all at once.
- `cloak vault edit` (and cloak code's ctrl+g, `/memory`, `/agents`)
  opens nano or vim when `$VISUAL` and `$EDITOR` aren't set, instead of
  failing on a missing `vi`.
- The desktop app has an unlock screen, locks itself after a while idle
  and when the computer sleeps (forgetting the key), and keeps its window
  out of screenshots and screen sharing on Windows and macOS.
- Crash dumps are off in every cloak program, so a crash can't write keys
  to disk (`CLOAK_CORE_DUMPS=1` to debug).

### Trust

- A warrant canary, signed monthly:
  [canary.txt](https://cloak-rs.com/canary.txt), key
  `3996EED660E2695DB052258D6A6E2EF9D8801F24`
  ([pubkey.txt](https://cloak-rs.com/pubkey.txt)); CI warns when it's
  over 35 days old or its signature doesn't check.
- Deterministic simulation tests check the privacy guarantees (nothing in
  the clear, ciphertext only at the relay, and many more), with 500 seeds
  a night in CI.
- The website is rebuilt around what you can do, and
  [llms-full.txt](https://cloak-rs.com/llms-full.txt) has every page and
  document in one file.

### Known issues

- cloak code's browser tool doesn't start Chrome inside the macOS
  sandbox yet.
- On Windows, cloak code's `claude`, `codex` and `gemini` backends get a
  private home without links to your own settings for them yet, so
  they may ask you to sign in again there.

## 0.7.0 (2026-12-18)

### Encrypted settings
- One vault for everything sensitive: VPN credentials, WireGuard configs,
  and cloak-send's identity, contacts, groups, prekeys and timers are
  encrypted at rest (XChaCha20-Poly1305) with a key in the system
  keychain, or a 0600 key file where there is none. Older plaintext
  files are encrypted the first time a new version runs; versions before
  0.7 can't read them afterwards. `cloak vault status|seal|show|edit`.
- The system VPN, running as root, gets the key handed over on its
  standard input (or a private pipe on macOS), never on disk or argv.
- If the settings can't be decrypted (a locked keychain), the app and
  `cloak send` refuse to connect directly rather than falling back.

Security fixes, from an audit of the whole repository
- Settings files set only cloak's and the VPN providers' variables: an
  `LD_PRELOAD` in a user's settings reached the commands the system VPN
  runs as root. Root's commands run with a clean environment.
- The system VPN only follows config paths inside the folder it was
  given, takes blocklist files only from its own config, caps what it
  reads, and refuses http:// lists.
- Kill switch: DHCP only from the client's port, and IPv6 covered when it
  isn't blocked outright (Linux, macOS, Windows).
- Windows: the system folders are locked to SYSTEM and administrators,
  the service runs from Program Files, hand-placed credentials are
  restricted. macOS: root's cache moved out of /Library/Caches.
- Programs cloak starts don't get the VPN credentials in their
  environment. Provider logins ignore proxy settings.
- Received files can't be hidden files or Windows device names, folders
  can't carry links, and the app shows web pages and programs in their
  folder instead of opening them. The app's window can't navigate away.

### Anonymity
- One exit per site by default: each site keeps its server while you use
  it (20 minutes of quiet), different sites use different ones.
  `--sticky 0` rotates on every connection, as before.
- Multihop across providers: `--entry PROVIDER[:COUNTRY]` runs the exit
  provider's tunnel inside a tunnel to another provider, so neither sees
  both who you are and where you go.
- Tor, through Arti: `--tor`, or `--tor-over-vpn` so the Tor guard sees a
  VPN address. Per-site circuits; names are resolved by the Tor exit.
- Looking like a browser: `cloak curl` and cloak-py send Chrome's TLS and
  HTTP/2 fingerprint by default (`--impersonate firefox|none`).
- Networks that block VPNs: `--obfuscate tcp` (Mullvad's UDP-over-TCP on
  443) and `--obfuscate port` (WireGuard on 443 or 53).
- `cloak doctor`: checks the address sites see, DNS, IPv6, the kill
  switch, encrypted settings and versions, without connecting outside the
  VPN unless asked (`--compare-direct`). The app has Check for leaks.

### cloak send, chat and groups
- Forward secrecy for offline messages: prekeys, one per message, deleted
  once read, on every linked device; post-quantum (ML-KEM-768 with
  X25519). Live sessions mix ML-KEM-768 into their keys too.
- Groups: each message has its own key from a ratchet, so a later
  compromise can't read earlier messages.
- Less metadata: mailbox names change every day, contacts meet on
  channels derived from their shared secret, checks happen at random
  times and in random order, and everything is padded (live frames to
  256 bytes, items to Padmé sizes).
- Missing messages are noticed: items are numbered per device.
- Disappearing messages per contact or group (`cloak contacts timer`,
  and in the app).
- `cloak backup` / `cloak restore`: identity and contacts in one
  passphrase-encrypted file; also in the app's settings.
- `cloak seal` is post-quantum once every recipient's key is known.
- Safety numbers are eight groups of five digits.

### Hosted relay
- Per-client limits, counted as data arrives; when full, the biggest
  mailbox gives way first. Mailbox IDs and client addresses are stored
  only as hashes (addresses salted with a secret).

### Desktop app
- Twelve themes, among them Cyberwave and Diva.
- VPN settings (hosts, blocklists, rules, advanced) behind Configure, and
  usable while the VPN is off.
- Settings for multihop and obfuscation, Check for leaks, disappearing
  messages, backup and restore, and a "Never connect directly" option.

### Releases
- Least-privilege workflows with actions pinned by commit, build
  provenance attestations, SHA256SUMS signed with Sigstore, `cargo deny`,
  and reproducible build settings. README: Check a download.

Building from source needs Rust 1.98, and CMake and Clang (NASM on
Windows) for the browser fingerprints; `--no-default-features` skips
them and Tor.

## 0.6.0 (2026-12-18)

- cloak share PORT: share a local port (a dev server, SSH, anything on
  TCP) with a code or --to a contact; they run cloak receive and get it
  on their own localhost (--port to choose). Every connection is a
  stream in one end-to-end encrypted session, with half-close and
  reset, and the sharer only ever connects to the address it named.
  With --to it keeps running, so they can come back.
- cloak seal FILE --to NAME (repeatable, `me` too) or --passphrase, and
  cloak open: standard age files to send any way. Contact keys work as
  age1 keys; cloak contacts shows yours. Output appears only once all
  of it checked out. Python: cloak.seal and cloak.unseal.
- cloak receive --watch (and --notify): messages and files from
  contacts as they arrive. The relay tells a listening socket the
  moment an item lands (it hibernates on Cloudflare, so waiting costs
  nothing); offline chat, receive --from and Python's receive use it
  instead of checking every five seconds.
- Offline chat: cloak chat NAME when they aren't online leaves what you
  type in their mailbox, shows what they leave, and goes live the
  moment they join.
- Mailboxes are best effort: a full mailbox drops its oldest items for
  a new one, and the hosted relay drops the oldest anywhere past 4 GB
  (the free plan has 5); cloak relay --storage MB does the same in
  memory. Senders are told, and the docs say so.

## 0.5.0 (2026-12-18)

Offline delivery: when a contact isn't online, cloak send --to and the
new cloak message leave the item in their mailbox on the relay, for
cloak receive (all contacts, or --from one) and cloak chat to collect.
Each direction between two contacts has its own mailbox, named from
their X25519 shared secret; each item is a one-way Noise K message from
the sender's key to the recipient's, with a checksum, up to 32 MB, kept
7 days. Both relays (cloak relay and the Cloudflare Worker) keep them.

- cloak chat: a new terminal UI: the cloak figure and "CLOAK CHAT" in
  big letters, in the logo's gradient, then names, timestamps, colours,
  line editing and history; plain output when piped.
- Python: cloak.message, cloak.inbox; cloak.send(to=) leaves it in the
  mailbox when they're offline, and cloak.receive(from_=) collects it.
- Waiting for a contact also checks their mailbox meanwhile.
- The website has a section on all this, and an llms.txt.
- The relay deploy workflow tolerates stray whitespace in its secrets
  and reports wrangler's errors.

## 0.4.0 (2026-12-18)

End-to-end encrypted transfers and chat: cloak send, receive and chat,
with a short code (SPAKE2 + Noise), or by name with contacts paired once
(cloak pair, Noise KK, safety numbers). Files, folders, streams and live
chat, through a relay that only passes encrypted bytes, reached through
the VPN.

- cloak-send: a new library crate with the protocol, the relay
  (cloak relay) and the CLI.
- relay-worker: the hosted relay at relay.cloak-rs.com, a Rust
  Cloudflare Worker with a Durable Object per channel.
- Python: cloak.send, cloak.receive, cloak.Chat, cloak.pair,
  cloak.contacts, cloak.forget, cloak.run_relay.
- The release workflow publishes only versions not yet on crates.io.

## 0.3.1 (2026-12-17)

- macOS kill switch: a direct connection could stay blocked until it
  timed out when another one opened at the same moment

## 0.3.0 (2026-12-17)

- cloak on macOS and Windows: the whole stack, including cloak up
  (system-wide), its kill switch and DNS, tested on real machines in CI
- cloak setup: save VPN credentials step by step
- cloak service install: start cloak-vpn at boot on every system
- network.routes = "cloak": only names resolved through cloak use it
- Stable and nightly binaries for Linux, macOS and Windows
- The website moves to cloak-rs.com, with a new look

## 0.2.0 (2026-12-17)
