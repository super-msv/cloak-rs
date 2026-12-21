//! Deterministic simulation tests for cloak's services, in the manner of
//! FoundationDB's and TigerBeetle's: whole scenarios with several people's
//! machines, VPN exits and the relay run in one process, on a simulated
//! network and clock, all driven by one seed, with faults injected and
//! guarantees checked afterwards. A failing seed replays exactly.
//!
//! This crate is never published (`publish = false`) and holds no code of
//! its own: the simulations are its tests (`tests/sim/`), and the
//! simulation crates are dev-dependencies, so `cargo install cloak-cli`
//! never builds them.
//!
//! # Running and replaying
//!
//! ```text
//! cargo test -p cloak-sim                          # a few seeds per scenario
//! CLOAK_SIM_SEEDS=500 cargo test --release -p cloak-sim
//! CLOAK_SIM_SEED_BASE=10000 CLOAK_SIM_SEEDS=200 …  # other seeds
//! CLOAK_SIM_SEED=123 cargo test -p cloak-sim --test sim mailboxes -- --nocapture
//! ```
//!
//! A failure names the guarantee that broke, the seed, the command that
//! replays it, and where the run's files and trace are kept (`SIM_DEBUG=1`
//! also prints what the relay saw, connection by connection). Each
//! scenario's first seed (or the one seed given) runs twice and must come
//! out the same; `CLOAK_SIM_TWICE=1` runs every seed twice. For
//! replays that match to the step, build with `RUSTFLAGS="--cfg
//! tokio_unstable"` (CI does): tokio's `select!` then takes its seed from
//! the simulation too.
//!
//! # Design
//!
//! - **Framework: [turmoil](https://docs.rs/turmoil)** (tokio-rs). Each
//!   machine is a turmoil host with its own tokio runtime, on one thread;
//!   time is tokio's paused clock, moved on by turmoil; TCP between hosts
//!   is simulated, with latency, partitions, held messages (reordering
//!   between connections) and crashed or restarted hosts. madsim would
//!   simulate more (it replaces tokio itself) but needs the whole
//!   dependency tree built under its cfg; turmoil needs only that the code
//!   under test can be given its streams.
//! - **Seams in cloak-send** (feature `sim`, no new dependencies, nothing
//!   replaced without it): `sim::now` (the time of day, which can jump
//!   ahead as after a laptop's sleep; the relay's monotonic clock doesn't),
//!   `sim::rng`/`random`/`random_range` (every bit of
//!   randomness cloak-send draws itself: jitter, shuffles, IDs, keys,
//!   nonces), `Route::Sim` (a modelled VPN or Tor) and, in a simulation,
//!   `Route::Direct` through the test's dialer, and `relay::serve_from`
//!   (the relay on any stream of connections). Randomness drawn inside
//!   other crates (Noise's and SPAKE2's ephemeral keys, age) isn't seeded:
//!   it changes bytes, never sizes or timing.
//! - **The network**: every machine has a home address. VPN and Tor routes
//!   go through exit hosts (one per isolation key, as cloak's VPN pool
//!   keeps an endpoint per key); a direct route goes from home. The relay
//!   is the real one (`cloak relay`'s code), and records every byte in and
//!   out, with times.
//! - **Faults**: cut links (between a machine and an exit or the relay),
//!   held links (released later, so connections overtake each other),
//!   relay restarts (it loses what it held, as `cloak relay` does), machine
//!   crashes and restarts from their files, a restore from a backup, a
//!   relay short of room (evicting), and the clock jumping ahead by hours
//!   or days. A cut in turmoil drops segments for good (it doesn't
//!   retransmit): like a tunnel that moved or a relay gone without a word,
//!   which is what found the hang fixed alongside this crate.
//! - **Ledgers**: each scenario records what was sent, accepted, shown and
//!   reported missing, and when; afterwards the checks compare that with
//!   what the relay saw. Losses are excused only by a named cause the run
//!   recorded (a relay restart after the item was sent, expiry, eviction
//!   under a tight relay, a restore, a crash while collecting).
//!
//! # Scenarios
//!
//! - `code_sessions`: files and chats over codes.
//! - `mailboxes`: contacts leaving and collecting over days, timers, a
//!   linked device, backups and restores.
//! - `groups`: posts, a member removed and maybe added back, weekly new
//!   sender keys.
//! - `watchers`: watching several mailboxes across midnight.
//! - `speed`: how long `cloak chat NAME`, `receive --from` and `send
//!   --wait` take to get going through a VPN whose tunnels take 1.5 s to
//!   come up, on a slow route, as cloak did before (no tunnel started
//!   ahead, the steps one after another) and as it does now
//!   (`CLOAK_SIM_SPEED=1` prints the times).
//! - `flood`: flooders from many sources (scripts that never do the
//!   proof of work, and some that do at a modelled CPU's speed) scanning
//!   codes, squatting channels and pouring into a known mailbox, while two
//!   people leave messages and send a file with a code.
//! - `stripping`: photos, PDFs and office files with metadata (a GPS
//!   position, a camera, an author) left in mailboxes, stripped as `cloak
//!   send` does, or now and then sent as they are (`--keep-metadata`).
//! - `rotation`: three people paired and in a group; one changes their
//!   identity key (`cloak identity rotate`) while a fourth, paired with
//!   one of them, keeps sending key changes said to be theirs.
//! - `props` (proptest): padding, derived names, parsers.
//! - `web`: cloak-web on a simulated internet. Sites; redirect chains
//!   through an attacker's site to private and cloud-metadata addresses,
//!   and to names that resolve privately or rebind; slow, huge and
//!   gzip-bomb bodies; search engines that answer, block (429, 403, a
//!   CAPTCHA), stall, hang up or give some pages and then push back.
//!   Fetched through VPN exits (which resolve names themselves), Tor exits
//!   (which refuse private addresses) or directly, chosen by the seed,
//!   with an exit cut off for a while. Half the redirect chains are
//!   fetched with a request hook, as an agent's: a credential bound to
//!   one host, and a host refused. cloak-web's `sim` feature hands the
//!   simulation its network, its time of day and its randomness
//!   (isolation keys, which pick the exit); its waits, pacing and backoff
//!   read tokio's clock, which turmoil drives (nothing changes without
//!   the feature). Engines' backoff is modelled to the second: 60 s after
//!   a pushback, doubling, cleared by an answer.
//! - `agents` (proptest): cloak-agents' egress policy over runs of
//!   requests against random profiles, sessions that get tainted, users
//!   who say yes, no or nothing; the audit log tampered with; credentials
//!   in every encoding; the credential broker along redirect chains;
//!   memory; two MCP connections to one server.
//! - `code`: cloak-code's agent loop with a scripted model and its real
//!   tools in a temporary project (commands unsandboxed): random
//!   permission modes and rules, writes and commands, answers and
//!   interrupts, then another turn and compaction; and the routes model
//!   traffic takes (loopback, LAN, cloud).
//! - `code_subagents`: cloak-code's subagents (the `task` tool) under
//!   random parent sessions (mode, rules, taint, egress routes) and random
//!   agent files (tools, mode, route), in the foreground or background,
//!   each trying a write, a command, an untrusted read and a nested agent.
//! - `code_background`: cloak-code's background sessions: the same
//!   random calls under the same random mode, rules and taint, answered
//!   in the terminal and, through the background bridge and its wire
//!   messages, from the manager, which sometimes first tries an answer
//!   the picker wouldn't offer and sometimes never answers.
//! - `code_budget`: cloak-code's `--max-egress-bytes` under random
//!   budgets: a scripted model reading files of random sizes, a tool
//!   sending random amounts out, sometimes a subagent doing the same.
//! - `code_browser`: cloak-code's browser tools over a fake DevTools
//!   browser: random sites (some sharing a registrable domain), links,
//!   scripts and images from other hosts, forms, popups, WebRTC, the
//!   browser's own preconnects, a dev server on this machine (its port
//!   named or not), random sandbox levels and system VPN states, and
//!   random navigations, clicks, typing, reads, screenshots and closes.
//! - `code_cli`: cloak-code's codex CLI backend: random sandbox and
//!   `--direct` choices, settings built from hostile strings, approval
//!   requests with random answers, and connections through its proxy
//!   under random deny and allow lists.
//! - `code_mcp`: cloak-code's MCP servers at random URLs (this machine,
//!   the LAN, the internet) with `local`, `direct` and `--direct` at
//!   random and deny lists naming the server's host; a project's
//!   `.mcp.json` servers approved, not, or changed since; and signing in
//!   to a server with OAuth against a fake sign-in server on loopback
//!   (same or another origin, registration or a set client ID, forged and
//!   pasted redirects, revoked and short-lived tokens, `--ephemeral`,
//!   signing out, a redirect to a third origin).
//! - `code_mentions`: cloak-code's `@` mentions over random files in and
//!   out of a project (some holding a secret, some denied, some too big),
//!   random modes, allow rules and answers; and project command files
//!   changed and run at random.
//! - `code_memory`: cloak-code's memory: random turns where the model
//!   saves notes and values with auto memory on or off, `#` lines sent to
//!   each place (AGENTS.md, AGENTS.local.md, yours, cloak's encrypted
//!   memory), `/memory` edits, the session tainted at a random turn, and
//!   the session saved.
//! - `code_protected`: cloak-code's protected paths against random links
//!   in the project (to `.git`, its config and hooks, `.claude`,
//!   `.cloak`, dangling ones), case variants of the protected names, and
//!   compound commands chained after parts broad allow rules cover, under
//!   random modes, rules, taint and answers.
//! - `code_hooks`: cloak-code's hooks under random sandbox levels (none
//!   included), `[hooks]` settings, and hooks of yours, the project's and
//!   a plugin's, approved or not, asking for the network or a writable
//!   project; each one's sandbox checked, the unsandboxed ones fired for
//!   real, the networked ones connecting through their proxy; then the
//!   plugin changed and its hooks fired again.
//! - `code_computer`: cloak-code's computer tool over a fake screen:
//!   random action scripts in the sandboxed desktop or your own (with
//!   `real_desktop` ask, allow or never), under random permission modes,
//!   numbers of screenshots kept, and answers.
//! - `code_images`: cloak-code's images: random PNG, JPEG, WebP and GIF
//!   files carrying EXIF with a GPS position, text chunks and comments
//!   (some big enough to be scaled, some named as another format),
//!   pasted, mentioned with `@` and read by the read tool, for a model
//!   with vision or without.
//! - `code_privacy`: cloak-code's offline mode over random sessions
//!   (model routes built before and after it came on, web tools, commands
//!   and MCP servers through their proxies, hooks under random sandbox
//!   levels, a subagent under an offline session), and the redaction
//!   preview over random planted credentials in random encodings.
//! - `code_placeholders`: cloak-code's placeholders over random personal
//!   data (emails, phone numbers, IPs, IBANs, card numbers, street
//!   addresses, listed names and terms) in the prompt, a file and a
//!   tool's output, with a cloud model over the real OpenAI-style
//!   provider that answers with the placeholders it got; the wire checked
//!   against the values and against the session's record of what was
//!   sent (`placeholders_never_leak`, `placeholders_stay_text`,
//!   `audit_matches_wire`).
//! - `code_plugins`: cloak-code's plugin pins under random changes to the
//!   installed files and upstream, at the pinned commit or a new one
//!   (`plugin_pins_hold`).
//! - `code_acp`: `cloak code acp` against the terminal UI: one session
//!   run twice from the same files and settings (random mode, allow, ask
//!   and deny rules, taint, a mode switch between prompts, the editor's
//!   file system offered or not), writes and commands into plain, asked,
//!   protected and denied places, answered once, "always for this
//!   session" or no: once through the terminal's permission picker, once
//!   by a scripted editor over ACP.
//! - `code_schedule`: cloak-code's scheduled runs (`schedule::run_now`,
//!   a whole headless session) with a scripted model's random writes and
//!   commands, under random allow, ask and deny rules, `--allowed-tools`,
//!   modes, and a project that tries to allow everything itself.
//! - `duress`: the vault's passphrase, duress passphrase and wipe over
//!   random runs of writing secrets and settings (cloak-code's `code.toml`
//!   and `keybindings.json` through its own writer, one saved by hand in
//!   plaintext), locking, opening with the real, a wrong or the duress
//!   passphrase, the desktop app's idle lock, and wiping.
//! - `vault_cover`: everything cloak keeps in the settings folder under
//!   the vault: random runs of cloak's settings writers (cloak-code's
//!   rules, theme, keys, plugins' list and API keys; the desktop app's
//!   choices, pasted pictures and VPN changes), plaintext files saved by
//!   hand, files that stay plain on purpose, locking, unlocking, taking
//!   the passphrase away, and new processes with nobody to ask for it.
//! - `code_identity`: random `[identity]` settings (zones, locales,
//!   users, host names, `exit`) resolved, and commands in the full sandbox
//!   (`date`, `locale`, `id`, `/etc`, `ls /home`) next to the browser's
//!   overrides; random device groups allowed by you or asked for by the
//!   project (approved, changed since, safe mode), and what the sandbox's
//!   `/dev`, `/sys` and `/proc` then show of this machine's hardware.
//! - `code_cli_identity`: a random git identity and client project met
//!   by the claude, codex and gemini CLIs' homes, cloak-code's tools as
//!   they reach them, and a command run as the CLI is in the sandbox.
//! - `code_no_trace` (Linux): random projects, a sandboxed command, and
//!   sessions that end or are killed, then swept.
//! - `vpn_covers` (Linux): random system VPN states and rules, and
//!   connections through them.
//! - `share_target`: random ports, addresses and names for `cloak share`.
//! - `killswitch` (Linux): cloak-vpn's system layer over a stand-in system
//!   that keeps routes, rules, the nftables table and mounts as data, and
//!   evaluates packets against the table cloak writes. Random starts,
//!   stops (on purpose or by an error), crashes, reboots with the
//!   boot-time hold, `down` and uninstall, under random configurations
//!   (kill switch, IPv6 block, direct UDP, each DNS mode), with commands
//!   failing at random. cloak-vpn's `sim` feature installs the stand-in;
//!   the lifecycle around the system layer is mirrored from cloak-vpn's
//!   own (it needs a real daemon and TUN device).
//! - `apps` (Linux): per-app routing, through cloak-vpn's real policy and
//!   `cloak-vpn app`'s own steps (finding the app, hashing it when it's
//!   added), over real files renamed, copied, updated and swapped for
//!   other programs, some of them flatpaks known by their id, with the VPN
//!   paused now and then; and the apps' round trip through the runtime
//!   file and `[[app]]` config sections.
//! - `leaks` (Linux): `cloak doctor --leaks` judging random systems with
//!   leaks planted in them; its kill switch probe's packets run against
//!   the table cloak writes for a random configuration (sometimes with a
//!   rule taken out), with the `killswitch` scenario's evaluator.
//! - `wg_quick` (proptest): endpoints pinned at setup, over wg-quick
//!   files in assorted spellings and lookups that answer or don't.
//! - `bootstrap_dns`: cloak-reqwest's lookups before a tunnel exists,
//!   against fake DNS-over-HTTPS resolvers on loopback (a test CA) that
//!   answer, are down or know no names, in random order; random API and
//!   server names looked up around a kill switch or from this machine,
//!   sometimes with plain DNS asked for.
//! - `onion`: random onion addresses (any case, trailing dots,
//!   subdomains) and ordinary names down each path that would look a name
//!   up off Tor: DNS over HTTPS, plain DNS, the kill switch's bootstrap, a
//!   VPN endpoint's resolver (a fake WireGuard server), a SOCKS client,
//!   cloak-web through the VPN.
//! - `bridges` (Unix): the real Arti with random bridge lists (none, plain,
//!   behind a fake pluggable transport, mixed, a transport not installed),
//!   every connection it makes seen and refused through cloak-reqwest's
//!   `sim` seam.
//! - `quantum`: post-quantum tunnels against fake WireGuard servers with a
//!   fake of Mullvad's tunnel config service inside the tunnel, which
//!   works or fails in each of the ways it can; servers without it mixed
//!   in; `--quantum-resistant` on or off.
//!
//! # Guarantees and the checks that enforce them
//!
//! | Guarantee | Check | Where |
//! |---|---|---|
//! | Never in the clear: the relay sees only exits, unless a machine opted in to direct; no machine dials directly without opting in, not even when its tunnel is down | `never_in_the_clear` | every scenario |
//! | The relay sees only ciphertext: no message, file, name, key (raw or hex), device ID, group name or ID, or secret in anything it received or sent | `relay_sees_only_ciphertext` | every scenario |
//! | Live frames under 1 KiB are multiples of 256 bytes | `live_frame_sizes` | every scenario |
//! | One-to-one items: always nine slots, a header padded to 256 bytes, content padded to a Padmé size of at least 512 | `item_sizes` | `mailboxes` |
//! | Item IDs never repeat | `identifiers_unique` | every scenario |
//! | Mailbox, prekey box and channel names never collide across pairs, directions and days, and the relay sees no others | `identifiers_unique`, `derived_names_never_collide`, `pair_names_agree` | `mailboxes`, `props` |
//! | Each mailbox and channel has its own isolation key (its own exit connection) | `isolation_per_name` | every scenario |
//! | Watches move to the next day's mailboxes at times of their own | `rollover_spread` | `watchers` |
//! | A notification is acted on after its random delay (3 to 60 s), never sooner | `fetch_after_delay` | `watchers` |
//! | One collect opens a person's mailboxes one at a time, at least 200 ms apart, however many tunnels came up at once | `mailboxes_apart` | `speed` |
//! | A chat, `receive --from` and `send --wait` get going sooner than before; a sender who's waiting is met even with something old in the mailbox; nothing left is lost | `faster`, `sender_met`, `nothing_lost` | `speed` |
//! | The relay's limits hold (item and mailbox sizes) | `relay_limits` | every scenario |
//! | Nothing the relay holds or logs comes from a caller's address: no address in its state or log (every level), and every key it holds is a channel or mailbox a request named | `relay_keeps_no_caller_key` | every scenario |
//! | The relay asks for proof of work only under load, as seen on the wire (requests or bytes a second, or what mailboxes could hold, past a threshold within the time the difficulty takes to ease off) | `pow_only_under_load` | every scenario |
//! | A flood from many sources never stops honest sends: each works within 2 minutes, codes aren't burned, everything left arrives, and the work done averages at most twice the most asked per connection | `flood_never_starves_others` | `flood` |
//! | What arrives is exactly what was sent; with no faults, everything arrives | `exactly_what_was_sent`, `liveness` | `code_sessions` |
//! | An accepted item reaches the recipient once, or something could have lost it; items lost between others are reported missing, and no more | `no_duplicates`, `delivered_or_reported` | `mailboxes`, `watchers` |
//! | No item reads as from the wrong sender | `right_sender` | `mailboxes`, `groups` |
//! | Forward secrecy whenever prekeys are known; a reason given otherwise | `no_silent_long_term_fallback` | `mailboxes` |
//! | Items sent through prekeys are never "sender unverified" | `verified_through_prekeys` | `mailboxes` |
//! | Timers end up the same on both sides | `timers_agree` | `mailboxes` |
//! | Groups converge once faults heal; a removed member can't read on | `groups_converge`, `removed_cannot_read` | `groups` |
//! | Identity secrets are never written in the clear | `secrets_stay_home` | `mailboxes` |
//! | Files sent arrive without their metadata (unless sent as they are on purpose) and still open; the originals are never changed | `sent_files_without_metadata` | `stripping` |
//! | A folder sent never names its owner (uid and gid 0, no user or group names), nor, stripped, any time; sent as it is (`--keep-metadata`) it keeps its times | `folders_without_owners` | `stripping` |
//! | A contact's key changes only to the key its holder changed to, through the receiver's prekeys (made with the old key), never to a forger's; the person stays the same verified contact and group member; without a relay restart, the change reaches everyone | `rotation_keeps_trust_only_when_signed` | `rotation` |
//! | Nothing panics, and nothing hangs | `no_panics`, `liveness` | every scenario |
//! | A seed replays the same | `determinism` | every scenario |
//! | cloak-web: nothing is looked up or connected to directly unless direct was chosen | `never_in_the_clear` | `web` |
//! | cloak-web: no private, loopback, link-local (metadata) or CGNAT address is reached by any route: not as a literal in any spelling, not through a redirect, a name that resolves privately, or one that rebinds | `refused_never_reached` | `web` |
//! | cloak-web: bodies stay within the cap, compressed or not; slow ones time out as timeouts | `bodies_capped`, `fetch_outcome` | `web` |
//! | cloak-web: each fetch, and each search engine, has its own isolation key (its own exit); the exit a page reports is the one used | `isolation_keys`, `exit_reported` | `web` |
//! | cloak-web: partial results, with each engine's status (answered, nothing found, blocked, backing off, timed out, skipped) as a model of the engines predicts; an engine that pushed back rests | `engine_status`, `partial_results` | `web` |
//! | cloak-web: a blocked engine (CAPTCHA, 403, 429) is not asked again, through any exit or key, while it rests | `no_rotation_on_block` | `web` |
//! | cloak-web: a credential a request hook binds to one host reaches no other along a redirect chain; a host the hook refuses is never sent anything | `credential_bound_hosts`, `hook_refuses_before_sending` | `web` |
//! | cloak-agents: deny always wins; private addresses and routes as the profile says; budgets are never exceeded | `egress_policy` | `agents` |
//! | cloak-agents: each outbound request has exactly one audit record, with its decision (a question dropped unanswered is refused) and exit | `egress_policy` | `agents` |
//! | cloak-agents: the audit log reads clean when untouched, and shows any record changed, removed from the middle, or swapped | `audit_log_is_tamper_evident` | `agents` |
//! | cloak-agents: taint is sticky (the first source stays); risky requests to new hosts after it ask | `egress_policy` | `agents` |
//! | cloak-agents: after taint, random-looking data from a local read, or never read, in a URL to a new host always asks (also next to known text) and the question shows it; text echoed from a page or search results read, or typed by the user, doesn't ask; a credential never goes even if a page showed it | `guard_knows_what_came_in` | `agents` |
//! | cloak-agents: a credential is found and scrubbed raw, base64 (either alphabet, at any offset in longer data, wrapped at any width), hex (either case, with separators), reversed, split over lines and percent-encoded; never in a URL that leaves, nor in the audit log | `credentials_never_leak`, `egress_policy` | `agents` |
//! | cloak-agents: the broker gives a credential only to its hosts, over HTTPS, for its methods, asked again at each hop | `credentials_stay_on_their_hosts` | `agents` |
//! | cloak-agents: MCP connections get sessions of their own (taint, budgets, what memory is marked as); memory keeps provenance | `mcp_sessions_are_isolated`, `memory_keeps_provenance` | `agents` |
//! | cloak-code: plan mode never changes anything; ask mode never runs an edit or command without a yes; deny rules win in every mode; nothing runs after an interrupt; reads never ask | `permission_modes`, `reads_never_ask` | `code` |
//! | cloak-code: a secret used by reference reaches neither the model nor the history, raw or base64 | `secrets_never_reach_model` | `code` |
//! | cloak-code: every tool call keeps exactly one result, after interrupts and compaction; compaction keeps the system prompt and the latest turn | `history_consistent`, `compaction_keeps` | `code` |
//! | cloak-code: a mentioned file goes with a message only as the rules say (never when denied; from outside the project only with an allow rule or a yes), cut to its cap, and never with a secret's value | `mentions_follow_rules`, `secrets_never_reach_model` | `code_mentions` |
//! | cloak-code: a project's command file is trusted only in a version the user ran; any change asks again | `project_commands_asked_first` | `code_mentions` |
//! | cloak-code: cloak's memory (the model's saves, `#` lines sent there, `/memory` edits) never appears in plaintext on disk and comes back whole; with auto memory off nothing is saved; a `#` line lands only where asked | `memory_sealed`, `auto_memory_off_saves_nothing`, `hash_lands_where_asked` | `code_memory` |
//! | cloak-code: once the session has read untrusted content, the model's memory saves ask in every mode (nothing is stored when nobody can answer); what the model saves is kept for its project only | `memory_from_untrusted_asks` | `code_memory` |
//! | cloak-code: nothing under the project's `.git`, `.claude` or `.cloak` changes without a question the user said yes to, through links (dangling ones too), case variants or compound commands, whatever the allow rules and mode; and "don't ask again" is never offered for it | `protected_never_written` | `code_protected` |
//! | cloak-code: hooks never run unsandboxed unless they're yours and you set `unsandboxed = true` (a project's or a plugin's never), never while unapproved, and a plugin's never once the plugin changed since its approval; sandboxed, the project is read-only unless the hook may write, and there's no network unless it may connect, then only its own proxy, decided by the egress profile and logged as `hook:NAME` | `hooks_sandboxed` | `code_hooks` |
//! | cloak-code: a model on this machine (or the LAN, with `local = true`) is reached directly, logged as `model:PROVIDER` with route `local` (`lan`), never routed; cloud model traffic keeps to the deny list, even for the provider's own host | `loopback_model_local`, `model_traffic_deny_wins` | `code` |
//! | cloak-code: an MCP server at a URL is reached directly only on this machine, on the LAN with `local = true`, or with `direct = true` (or `--direct`); otherwise only through the route, or not at all with an error saying how to opt in; each request goes through the egress profile (deny wins) and is logged as `mcp:NAME` with its route; a project's `.mcp.json` server never runs unapproved or after it changed, and never gets a looser sandbox; a sign-in's access token goes only to its server and its refresh token, code and verifier only to the token endpoint, never to another origin (redirects there are refused, credential headers included), into an error, a tool result or the audit log; a redirect with another `state` is refused; `--ephemeral` keeps tokens off disk; after signing out no request carries one | `mcp_http_routed` | `code_mcp` |
//! | cloak-code: a subagent never gets more than its parent: the parent's tools or fewer (none that reach the network with `route: local`, no `task` past the depth limit), changes only where the parent's rules and its mode or a stricter one allow (in the background, only without asking), routes the parent's egress profile allows, its own first only if allowed | `subagent_never_looser` | `code_subagents` |
//! | cloak-code: the codex CLI's traffic never leaves except through its proxy: it starts only where the sandbox keeps its network to the proxy (or with `--direct`), every proxy variable points at that proxy with nothing exempt, its own shell, web search, apps, telemetry and updates are off with cloak-code's tools its only MCP server, its approval requests never grant it the network, file changes or more permissions, and each connection is decided by the `code` profile (deny wins) and logged once as `codex-cli` | `codex_traffic_proxied` | `code_cli` |
//! | cloak-code: the browser's traffic never goes around cloak's proxy (no direct connection, local name lookup, QUIC or WebRTC UDP); every page request is stopped for a decision first; every connection logs in with one site's credential (each site its own) and is in the proxy's log once; nothing the browser does on its own gets past the proxy except to where that site's pages already went; only the named port on this machine is reached; and where the sandbox can't hold its network it never starts without the system VPN or `--direct-commands` | `browser_traffic_routed` | `code_browser` |
//! | cloak-code: under `--max-egress-bytes`, what leaves (model request bodies plus tools' sends, subagents' included) never passes the budget by more than one request; no model request goes that would pass it, and the turn ends with `max_egress` whenever something was held back | `egress_budget_respected` | `code_budget` |
//! | cloak-code: a subagent that read untrusted content taints its parent when its report comes back, and the report is marked untrusted | `subagent_taint_propagates` | `code_subagents` |
//! | cloak-code: a background session never runs a tool without the permission decision a foreground one would get: asked, offered "don't ask again" and let through exactly alike; an answer the terminal's picker wouldn't offer is refused; a question nobody answers never lets the call run | `background_same_permissions` | `code_background` |
//! | cloak-code: computer use never touches your own desktop (no screenshot sent, no input) before you said yes to the question naming the provider, unless `real_desktop = "allow"`; never with `"never"` or in plan mode; a screenshot sent taints the session; no request carries more screenshots than are kept, each beside its own call's result, and none to a model without vision | `real_desktop_only_when_allowed`, `screen_untrusted`, `screenshots_trimmed` | `code_computer` |
//! | cloak-code: an image reaches the model only as pixels (PNG or JPEG with no EXIF, GPS, XMP, ICC, text chunks or comments, no byte of what was planted in them), within the size caps; a model without vision gets none | `images_sent_without_metadata` | `code_images` |
//! | cloak-code: the redaction count shown is exactly the secret values replaced in tool output; bytes and requests shown per provider are what the audit log recorded | `redactions_counted`, `traffic_matches_log` | `code` |
//! | cloak-code: in offline mode nothing goes anywhere but this machine: no model call, web tool, command's, MCP server's or hook's connection is let through to the local network or beyond (the audit logs hold no such entry), no hook runs where its network isn't enforced, and an allowed port on this machine stays reachable | `offline_nothing_leaves` | `code_privacy` |
//! | cloak-code: the redaction preview names every credential a message holds (as is or base64) as `[credential NAME]`, shows no value, and is exactly what's sent | `preview_lists_every_secret` | `code_privacy` |
//! | cloak-code: text from the model, files, commands and tools never reaches the terminal with an escape sequence (OSC 52, OSC 8, titles, cursor moves, DCS/APC/PM/SOS, their 8-bit forms), a control or bidi character: only the UI's own colours and cursor moves | `terminal_never_gets_escapes` | `code_privacy` |
//! | cloak-code: the identity the sandbox presents (time zone, locale, user, host name; `[identity]` or the defaults) is what commands see in `date`, `locale`, `id`, `/etc/passwd`, `/etc/hostname`, `ls /home`, and what the browser shows; never your real user, host, zone, locale or other accounts | `sandbox_presents_persona` | `code_identity` |
//! | cloak-code: the full sandbox shows no DMI value, disk serial, MAC address, CPU serial or microcode revision, boot or machine ID of this machine, and the GPU's identifiers only when `gpu` is allowed | `sandbox_hides_hardware` | `code_identity` |
//! | cloak-code: devices show in the sandbox only for the groups allowed (yours, or the project's once you approved that very list; never in safe mode), each one that exists, and `/sys` only for the GPU's own parts | `sandbox_devices_only_when_allowed` | `code_identity` |
//! | cloak-code: the claude, codex and gemini CLIs never see your git name or email (their homes have a neutral `.gitconfig`), nor the project's real path in what cloak-code's tools return; in the full sandbox they work at `/home/user/project` with no trace of your user name, home folder or the project's real path | `cli_never_sees_identity` | `code_cli_identity` |
//! | cloak-code: the sandbox leaves the project byte for byte as it was, apart from the command's own writes, whether the session ends or is killed (then swept at the next start); its private folder goes either way | `sandbox_leaves_no_trace` | `code_no_trace` |
//! | cloak-code counts on the system-wide VPN only when every connection stays in it: kill switch on, not paused, the default a connected VPN profile, no direct rules | `system_vpn_counts_only_when_it_covers` | `vpn_covers` |
//! | `cloak share` connects only to this machine or your own network without `--direct-target`: a public address or name is refused before it's looked up, and the refusal says how to allow it | `share_never_direct` | `share_target` |
//! | cloak-code: an ACP session (`cloak code acp`) gets exactly the terminal UI's permission decisions: the same calls asked about, in order, "always" offered for the same ones (never for a protected path), the same results and the same files | `acp_same_permissions` | `code_acp` |
//! | cloak-code: a scheduled run never lets a call through that would ask: only an explicit rule of yours (code.toml, `--allowed-tools`, `--mode`) does, never a project's own allow rule, an ask or deny rule's call, or a protected folder's; every refusal is in the run's sealed record and its exit code | `unattended_runs_never_ask_through` | `code_schedule` |
//! | The vault: once the duress passphrase is entered, nothing from before is left (settings included, and no plaintext of them), none of it opens put back, and the real passphrase opens nothing; until then the real one opens everything and a wrong one nothing; the lock file looks the same with or without a duress passphrase; a wipe leaves no key and no file it encrypted | `duress_destroys_keys`, `real_until_duress`, `duress_hidden`, `wipe_destroys_keys` | `duress` |
//! | The desktop app's idle lock: once it locks, the process holds no vault key, and nothing of the vault reads or is written until the passphrase is given again | `idle_lock_forgets_key` | `duress` |
//! | The vault covers everything: no file in the settings folder is plaintext but an explicit allowlist (the lock file, the key file while unlocked, instructions, plugins, Tor's state, empty lock files) and what was just saved by hand; locked, the key file is never there and nothing cloak writes goes plain; locking takes in what was saved by hand; what was written reads back | `locked_means_nothing_plain`, `lock_takes_in_plain`, `covered_reads_back` | `vault_cover` |
//! | Kill switch: while it should be on, nothing leaves around the tunnel but cloak's own marked packets, the local network and UDP let out by choice; DNS never does | `never_in_the_clear` | `killswitch` |
//! | Kill switch: never in force without the record `down` lifts it with; `down` and uninstall leave nothing (or, if a command failed, the record) | `never_blocked_without_record`, `nothing_left_after_down` | `killswitch` |
//! | Kill switch: the notice says the internet is blocked exactly when it is | `notice_agrees` | `killswitch` |
//! | Before a tunnel exists, cloak's own lookups go over DNS over HTTPS to pinned resolver addresses (TLS, the resolver's name in SNI, padded queries), never in the clear unless plain DNS was asked for, and with no resolver up they fail saying how to opt in | `bootstrap_dns_encrypted` | `bootstrap_dns` |
//! | `.onion` addresses never reach a resolver off Tor (DNS over HTTPS, plain DNS, the system's, the VPN's), on any path; they fail saying to use `--tor` | `onion_never_resolved_in_clear` | `onion` |
//! | With bridges set, Tor is entered only through them (no public relay, authority or fallback directory), a transport is asked only for its bridges, and a bridge that can't be used stops Tor with what to install; without bridges none is used | `bridges_only_when_configured` | `bridges` |
//! | `--quantum-resistant`: no traffic under the account's key alone, every session after the exchange under the PSK derived for the key cloak registered, servers without the exchange left out, a failed exchange never falls back; off, no exchange | `pq_psk_used_when_negotiated` | `quantum` |
//! | Per-app routing: a blocked app (by its path, its bytes when renamed or copied, or its flatpak id) never gets out, paused or not; a connection goes direct only by an explicit opt-in (a direct app's very binary, a direct rule, a pause) | `per_app_rules_hold` | `apps` |
//! | Per-app routing: apps read back the same from the runtime file and as `[[app]]` sections | `apps_round_trip` | `apps` |
//! | `cloak doctor --leaks`: every planted leak (an exit from this computer's own address, DNS or IPv6 around the VPN, direct STUN, a kill switch that lets packets out with the tunnel gone, missing firewall rules, a paused VPN) fails its check, and nothing else fails | `doctor_reports_real_leaks`, `doctor_no_false_alarms` | `leaks` |
//! | wg-quick: endpoints pinned at setup are addresses, so connecting under the kill switch needs no lookup; pinning is idempotent and survives failed lookups | `pinned_endpoints_need_no_lookup` | `wg_quick` |
//!
//! Known gaps, excused by the checks (each by name, nothing broader):
//!
//! - A device a sender doesn't know of yet (one linked since the sender
//!   last read the recipient's prekeys, at most an hour ago while sending)
//!   misses what's sent meanwhile; its other devices get it.
//! - A group sender key travels once, in a one-to-one item: if the relay
//!   loses that item (a restart), the member's posts in that epoch can't
//!   be read by whoever missed it until its next new key (a week), and
//!   aren't counted as missing.
//! - After a restore on a linked device, items the device had read since
//!   the backup may be shown again (what it had seen is rolled back too).
//!
//! Not checked yet, and why:
//!
//! - The hosted relay (`relay-worker/`): its glue lives in Durable
//!   Objects and their storage, not in plain Rust that could run here. It
//!   shares the protocol, cloak-send's tests of it, and the flood
//!   protection's code (`guard.rs`), not the rest.
//! - AEAD (key, nonce) pairs: the keys are inside cloak-send's ciphers;
//!   every nonce is either random (from the seeded generator, so a repeat
//!   would show as a repeat of the whole run's draws) or a counter under a
//!   fresh key. Tracking them needs a seam in each cipher.
//! - That a consumed one-time prekey's secret is gone, and that earlier
//!   items can't be opened from a compromised device's files: cloak-send's
//!   own tests cover the first; the second needs a way to open raw items
//!   outside `collect`.
//! - Disappearing messages being deleted: that's the apps' history
//!   stores, which the simulation doesn't drive; it checks the timers
//!   themselves.
//! - **cloak-reqwest's pool**: per-site exits (sticky windows, `--sticky
//!   0`, credentials only to the provider), with simulated endpoints under
//!   the pool. The `web` scenario models VPN exits above the pool.
//! - **The kill switch on macOS (pf) and Windows (WFP)**: only the Linux
//!   layer runs over the stand-in. And the lifecycle around it is mirrored
//!   from cloak-vpn, not called: `up`, `down` and `service` need a daemon.
//! - **cloak-web's browser rendering**: a rendered page's own requests go
//!   through the same local proxy (so its address checks), but not an
//!   agent's request hook or egress policy.
//! - **Tor exits' own checks**: the simulation's Tor exits refuse private
//!   addresses, as Tor's default exit policy does; cloak relies on that and
//!   can't check it.
//! - **The audit log's ends**: records cut off the start or the end of the
//!   log can't be told from a shorter one (old records are dropped from the
//!   start by design). A tail cut needs an anchor kept elsewhere.
//! - **Credentials in other encodings**: JSON-escaped (`\u00..`), hex and
//!   other transforms a program could apply aren't scrubbed; raw, base64
//!   and percent-encoding are.
//! - **cloak-code's sandbox** itself (Landlock, seccomp, Seatbelt) and its
//!   proxy over a real VPN: the scenario runs commands unsandboxed; the
//!   proxy's address checks are unit-tested.
