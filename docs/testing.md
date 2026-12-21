# Testing

How cloak is tested, and how to run the tests yourself.

- [Everyday tests](#everyday-tests)
- [Simulation tests](#simulation-tests)
  - [Running and replaying a seed](#running-and-replaying-a-seed)
  - [What a run simulates](#what-a-run-simulates)
  - [The guarantees checked](#the-guarantees-checked)
  - [Known gaps, and what isn't checked yet](#known-gaps-and-what-isnt-checked-yet)
  - [What it has found](#what-it-has-found)
- [Adding a guarantee](#adding-a-guarantee)

## Everyday tests

```sh
CLOAK_KEYCHAIN=off cargo test --workspace            # unit, integration and simulation tests
CLOAK_KEYCHAIN=off cargo test --doc --workspace --all-features   # every example in the docs
cargo clippy --workspace --all-targets --all-features -- -D warnings
python3 contrib/check-links.py                       # links and anchors in the documentation
```

`CLOAK_KEYCHAIN=off` keeps tests away from your system keychain.
[building.md](building.md#development) has the rest: the live provider
checks, the Python tests and the docs build.

## Simulation tests

`crates/cloak-sim` runs whole scenarios, in the manner of FoundationDB's
and TigerBeetle's deterministic simulation: several people's machines,
VPN exits, Tor guards and the real relay, all in one process, on a
simulated network and clock, driven by one seed. Faults are injected as
it runs, and afterwards every guarantee below is checked against what
the relay actually saw. A failing seed replays exactly.

They check privacy as well as correctness: that nothing went out in the
clear, that the relay saw only ciphertext, that sizes were padded and
names never collided, not only that messages arrived.

The crate is never published, and the simulation libraries (turmoil,
proptest) are only its dev-dependencies: `cargo install cloak-cli` never
builds them. Its source of truth is the crate's documentation,
[`crates/cloak-sim/src/lib.rs`](../crates/cloak-sim/src/lib.rs); this page
follows it.

### Running and replaying a seed

```sh
cargo test -p cloak-sim                                   # a few seeds per scenario
CLOAK_SIM_SEEDS=500 cargo test --release -p cloak-sim     # many more
CLOAK_SIM_SEED_BASE=10000 CLOAK_SIM_SEEDS=200 cargo test --release -p cloak-sim   # other seeds
CLOAK_SIM_SEED=123 cargo test -p cloak-sim --test sim mailboxes -- --nocapture   # one seed
```

| Variable | What it does |
|---|---|
| `CLOAK_SIM_SEEDS` | Seeds per scenario (default: a few, fewer in a debug build) |
| `CLOAK_SIM_SEED_BASE` | The first seed (default 0) |
| `CLOAK_SIM_SEED` | Run this one seed only |
| `CLOAK_SIM_TWICE=1` | Run every seed twice and check both runs give the same digest |
| `SIM_DEBUG=1` | Also print the trace: what the relay saw, connection by connection, and the web scenario's ops, exits and reports |

A replayed seed (`CLOAK_SIM_SEED`) always runs twice and must give the
same digest both times, so a run that depends on anything but the seed
(the wall clock, real randomness, a map's order) fails at once. Each
passing seed prints its digest, to compare runs in separate processes.

A failure names the guarantee that broke, the seed, the command that
replays it, and where the run's files and trace are kept. Each
scenario's first seed runs twice and must come out the same. For replays
that match to the step, build with `RUSTFLAGS="--cfg tokio_unstable"`:
tokio's `select!` then takes its seed from the simulation too.

In CI (`.github/workflows/simulation.yml`), every push to `main` and every
pull request runs 50 seeds per scenario in a release build with
`--cfg tokio_unstable`; every night, 500 seeds no run has tried before
(starting from the run number), and 2048 cases per property test. A failure's replay command is in the
job's error.

### What a run simulates

- **The network**: [turmoil](https://docs.rs/turmoil) (from the tokio
  project). Each machine is a host with its own tokio runtime; time is
  tokio's paused clock, moved on by the simulation; TCP between hosts has
  latency, partitions, held messages and crashes. Every machine has a home
  address. VPN and Tor routes go through exit hosts, one per isolation
  key, as cloak's VPN pool keeps an endpoint per key; a direct route goes
  from home.
- **The relay**: the real one, `cloak relay`'s code, which records every
  byte in and out, with times.
- **cloak-send's seams** (its `sim` feature; nothing changes without it):
  the time of day (which can jump ahead, as after a laptop's sleep; the
  relay's own clock doesn't), all the randomness cloak-send draws itself
  (jitter, shuffles, IDs, keys, nonces), the route to the relay (a
  modelled VPN or Tor), and the relay on any stream of connections.
  Randomness inside other crates (Noise's and SPAKE2's ephemeral keys,
  age) isn't seeded: it changes bytes, never sizes or timing.
- **Faults**: cut links (between a machine and an exit, or the relay),
  held links released later (so connections overtake each other), relay
  restarts (it loses what it held), machine crashes and restarts from
  their files, restoring a backup, a relay short of room (evicting), and
  the clock jumping ahead by hours or days. A cut link drops what's in
  flight for good, like a tunnel that moved or a relay gone without a
  word.
- **Scenarios**:
  - `code_sessions`: files and chats over codes.
  - `mailboxes`: contacts leaving and collecting over days: prekeys,
    timers, a linked device, backups and restores.
  - `groups`: posts, a member removed and maybe added back, new sender
    keys every week.
  - `watchers`: watching several mailboxes across midnight.
  - `props` (proptest): padding, derived names, parsers.
  - `web`: cloak-web on a simulated internet. Sites; redirect chains
    through an attacker's site to private and cloud-metadata addresses,
    and to names that resolve privately or rebind; slow, huge and
    gzip-bomb bodies; search engines that answer, block (429, 403, a
    CAPTCHA), stall, hang up or give some pages and then push back.
    Fetched through VPN exits (which resolve names themselves), Tor exits
    (which refuse private addresses) or directly, chosen by the seed,
    with an exit cut off for a while. Half the redirect chains are
    fetched with a request hook, as an agent's: a credential bound to
    one host, and a host refused. cloak-web's `sim` feature hands the
    simulation its network (nothing changes without it).
  - `agents` (proptest): cloak-agents' egress policy over runs of
    requests against random profiles, sessions that get tainted, users
    who say yes, no or nothing; the audit log tampered with; credentials
    in every encoding; the credential broker along redirect chains;
    memory; two MCP connections to one server.
  - `code`: cloak-code's agent loop with a scripted model and its real
    tools in a temporary project (commands unsandboxed): random
    permission modes and rules, writes and commands, answers and
    interrupts, then another turn and compaction; and the routes model
    traffic takes (loopback, LAN, cloud).
  - `duress`: the vault's passphrase, duress passphrase and wipe over
    random runs of writing secrets and settings (cloak-code's `code.toml`
    and `keybindings.json` through its own writer, one saved by hand in
    plaintext), locking, opening with the real, a wrong or the duress
    passphrase, and wiping.
  - `vault_cover`: everything cloak keeps in the settings folder under
    the vault: random runs of cloak's settings writers (cloak-code's
    rules, theme, keys, plugins' list and API keys; the desktop app's
    choices, pasted pictures and VPN changes), plaintext files saved by
    hand, files that stay plain on purpose, locking, unlocking, taking
    the passphrase away, and new processes with nobody to ask for it.
  - `killswitch` (Linux): cloak-vpn's system layer over a stand-in system
    that keeps routes, rules, the nftables table and mounts as data, and
    evaluates packets against the table cloak writes. Random starts,
    stops (on purpose or by an error), crashes, reboots with the
    boot-time hold, `down` and uninstall, under random configurations
    (kill switch, IPv6 block, direct UDP, each DNS mode), with commands
    failing at random. cloak-vpn's `sim` feature installs the stand-in;
    the lifecycle around the system layer is mirrored from cloak-vpn's
    own (it needs a real daemon and TUN device).
  - `wg_quick` (proptest): endpoints pinned at setup, over wg-quick
    files in assorted spellings and lookups that answer or don't.

Each scenario records what was sent, accepted, shown and reported
missing, and when. A loss is excused only by a cause the run recorded:
a relay restart after the item was sent, expiry, eviction on a relay
short of room, a restore, or a crash while collecting.

### The guarantees checked

| Guarantee | Check | Where |
|---|---|---|
| Never in the clear: the relay sees only exits, unless a machine opted in to direct; no machine dials directly without opting in, not even when its tunnel is down | `never_in_the_clear` | every scenario |
| The relay sees only ciphertext: no message, file, name, key (raw or hex), device ID, group name or ID, or secret in anything it received or sent | `relay_sees_only_ciphertext` | every scenario |
| Live frames under 1 KiB are multiples of 256 bytes | `live_frame_sizes` | every scenario |
| One-to-one items: always nine slots, a header padded to 256 bytes, content padded to a Padmé size of at least 512 | `item_sizes` | `mailboxes` |
| Item IDs never repeat | `identifiers_unique` | every scenario |
| Mailbox, prekey box and channel names never collide across pairs, directions and days, and the relay sees no others | `identifiers_unique`, `derived_names_never_collide`, `pair_names_agree` | `mailboxes`, `props` |
| Each mailbox and channel has its own isolation key (its own exit connection) | `isolation_per_name` | every scenario |
| Watches move to the next day's mailboxes at times of their own | `rollover_spread` | `watchers` |
| A notification is acted on after its random delay (3 to 60 s), never sooner | `fetch_after_delay` | `watchers` |
| The relay's limits hold (item and mailbox sizes) | `relay_limits` | every scenario |
| Nothing the relay holds or logs comes from a caller's address: no address in its state or log (every level), and every key it holds is a channel or mailbox a request named | `relay_keeps_no_caller_key` | every scenario |
| The relay asks for proof of work only under load, as seen on the wire (requests or bytes a second, or what mailboxes could hold, past a threshold within the time the difficulty takes to ease off) | `pow_only_under_load` | every scenario |
| A flood from many sources never stops honest sends: each works within 2 minutes, codes aren't burned, everything left arrives, and the work done averages at most twice the most asked per connection | `flood_never_starves_others` | `flood` |
| What arrives is exactly what was sent; with no faults, everything arrives | `exactly_what_was_sent`, `liveness` | `code_sessions` |
| An accepted item reaches the recipient once, or something could have lost it; items lost between others are reported missing, and no more | `no_duplicates`, `delivered_or_reported` | `mailboxes`, `watchers` |
| No item reads as from the wrong sender | `right_sender` | `mailboxes`, `groups` |
| Forward secrecy whenever prekeys are known; a reason given otherwise | `no_silent_long_term_fallback` | `mailboxes` |
| Items sent through prekeys are never "sender unverified" | `verified_through_prekeys` | `mailboxes` |
| Timers end up the same on both sides | `timers_agree` | `mailboxes` |
| Groups converge once faults heal; a removed member can't read on | `groups_converge`, `removed_cannot_read` | `groups` |
| Identity secrets are never written in the clear | `secrets_stay_home` | `mailboxes` |
| Files sent arrive without their metadata (unless sent as they are on purpose) and still open; the originals are never changed | `sent_files_without_metadata` | `stripping` |
| A folder sent never names its owner (uid and gid 0, no user or group names), nor, stripped, any time; sent as it is (`--keep-metadata`) it keeps its times | `folders_without_owners` | `stripping` |
| A contact's key changes only to the key its holder changed to, through the receiver's prekeys (made with the old key), never to a forger's; the person stays the same verified contact and group member; without a relay restart, the change reaches everyone | `rotation_keeps_trust_only_when_signed` | `rotation` |
| Nothing panics, and nothing hangs | `no_panics`, `liveness` | every scenario |
| A seed replays the same | `determinism` | every scenario |
| cloak-web: nothing is looked up or connected to directly unless direct was chosen | `never_in_the_clear` | `web` |
| cloak-web: no private, loopback, link-local (metadata) or CGNAT address is reached by any route: not as a literal in any spelling, not through a redirect, a name that resolves privately, or one that rebinds | `refused_never_reached` | `web` |
| cloak-web: bodies stay within the cap, compressed or not; slow ones time out as timeouts | `bodies_capped`, `fetch_outcome` | `web` |
| cloak-web: each fetch, and each search engine, has its own isolation key (its own exit); the exit a page reports is the one used | `isolation_keys`, `exit_reported` | `web` |
| cloak-web: partial results, with each engine's status (answered, nothing found, blocked, backing off, timed out, skipped) as a model of the engines predicts; an engine that pushed back rests | `engine_status`, `partial_results` | `web` |
| cloak-web: a blocked engine (CAPTCHA, 403, 429) is not asked again, through any exit or key, while it rests | `no_rotation_on_block` | `web` |
| cloak-web: a credential a request hook binds to one host reaches no other along a redirect chain; a host the hook refuses is never sent anything | `credential_bound_hosts`, `hook_refuses_before_sending` | `web` |
| cloak-agents: deny always wins; private addresses and routes as the profile says; budgets are never exceeded | `egress_policy` | `agents` |
| cloak-agents: each outbound request has exactly one audit record, with its decision (a question dropped unanswered is refused) and exit | `egress_policy` | `agents` |
| cloak-agents: the audit log reads clean when untouched, and shows any record changed, removed from the middle, or swapped | `audit_log_is_tamper_evident` | `agents` |
| cloak-agents: taint is sticky (the first source stays); risky requests to new hosts after it ask | `egress_policy` | `agents` |
| cloak-agents: after taint, random-looking data from a local read, or never read, in a URL to a new host always asks (also next to known text) and the question shows it; text echoed from a page or search results read, or typed by the user, doesn't ask; a credential never goes even if a page showed it | `guard_knows_what_came_in` | `agents` |
| cloak-agents: a credential is found and scrubbed raw, base64 (either alphabet, at any offset in longer data, wrapped at any width), hex (either case, with separators), reversed, split over lines and percent-encoded; never in a URL that leaves, nor in the audit log | `credentials_never_leak`, `egress_policy` | `agents` |
| cloak-agents: the broker gives a credential only to its hosts, over HTTPS, for its methods, asked again at each hop | `credentials_stay_on_their_hosts` | `agents` |
| cloak-agents: MCP connections get sessions of their own (taint, budgets, what memory is marked as); memory keeps provenance | `mcp_sessions_are_isolated`, `memory_keeps_provenance` | `agents` |
| cloak-code: plan mode never changes anything; ask mode never runs an edit or command without a yes; deny rules win in every mode; nothing runs after an interrupt; reads never ask | `permission_modes`, `reads_never_ask` | `code` |
| cloak-code: a secret used by reference reaches neither the model nor the history, raw or base64 | `secrets_never_reach_model` | `code` |
| cloak-code: every tool call keeps exactly one result, after interrupts and compaction; compaction keeps the system prompt and the latest turn | `history_consistent`, `compaction_keeps` | `code` |
| cloak-code: a mentioned file goes with a message only as the rules say (never when denied; from outside the project only with an allow rule or a yes), cut to its cap, and never with a secret's value | `mentions_follow_rules`, `secrets_never_reach_model` | `code_mentions` |
| cloak-code: a project's command file is trusted only in a version the user ran; any change asks again | `project_commands_asked_first` | `code_mentions` |
| cloak-code: cloak's memory (the model's saves, `#` lines sent there, `/memory` edits) never appears in plaintext on disk and comes back whole; with auto memory off nothing is saved; a `#` line lands only where asked | `memory_sealed`, `auto_memory_off_saves_nothing`, `hash_lands_where_asked` | `code_memory` |
| cloak-code: once the session has read untrusted content, the model's memory saves ask in every mode (nothing is stored when nobody can answer); what the model saves is kept for its project only | `memory_from_untrusted_asks` | `code_memory` |
| cloak-code: nothing under the project's `.git`, `.claude` or `.cloak` changes without a question the user said yes to, through links (dangling ones too), case variants or compound commands, whatever the allow rules and mode; and "don't ask again" is never offered for it | `protected_never_written` | `code_protected` |
| cloak-code: hooks never run unsandboxed unless they're yours and you set `unsandboxed = true` (a project's or a plugin's never), never while unapproved, and a plugin's never once the plugin changed since its approval; sandboxed, the project is read-only unless the hook may write, and there's no network unless it may connect, then only its own proxy, decided by the egress profile and logged as `hook:NAME` | `hooks_sandboxed` | `code_hooks` |
| cloak-code: a model on this machine (or the LAN, with `local = true`) is reached directly, logged as `model:PROVIDER` with route `local` (`lan`), never routed; cloud model traffic keeps to the deny list, even for the provider's own host | `loopback_model_local`, `model_traffic_deny_wins` | `code` |
| cloak-code: an MCP server at a URL is reached directly only on this machine, on the LAN with `local = true`, or with `direct = true` (or `--direct`); otherwise only through the route, or not at all with an error saying how to opt in; each request goes through the egress profile (deny wins) and is logged as `mcp:NAME` with its route; a project's `.mcp.json` server never runs unapproved or after it changed, and never gets a looser sandbox; a sign-in's access token goes only to its server and its refresh token, code and verifier only to the token endpoint, never to another origin (redirects there are refused, credential headers included), into an error, a tool result or the audit log; a redirect with another `state` is refused; `--ephemeral` keeps tokens off disk; after signing out no request carries one | `mcp_http_routed` | `code_mcp` |
| cloak-code: a subagent never gets more than its parent: the parent's tools or fewer (none that reach the network with `route: local`, no `task` past the depth limit), changes only where the parent's rules and its mode or a stricter one allow (in the background, only without asking), routes the parent's egress profile allows, its own first only if allowed | `subagent_never_looser` | `code_subagents` |
| cloak-code: the codex CLI's traffic never leaves except through its proxy: it starts only where the sandbox keeps its network to the proxy (or with `--direct`), every proxy variable points at that proxy with nothing exempt, its own shell, web search, apps, telemetry and updates are off with cloak-code's tools its only MCP server, its approval requests never grant it the network, file changes or more permissions, and each connection is decided by the `code` profile (deny wins) and logged once as `codex-cli` | `codex_traffic_proxied` | `code_cli` |
| cloak-code: the browser's traffic never goes around cloak's proxy (no direct connection, local name lookup, QUIC or WebRTC UDP); every page request is stopped for a decision first; every connection logs in with one site's credential (each site its own) and is in the proxy's log once; nothing the browser does on its own gets past the proxy except to where that site's pages already went; only the named port on this machine is reached; and where the sandbox can't hold its network it never starts without the system VPN or `--direct-commands` | `browser_traffic_routed` | `code_browser` |
| cloak-code: under `--max-egress-bytes`, what leaves (model request bodies plus tools' sends, subagents' included) never passes the budget by more than one request; no model request goes that would pass it, and the turn ends with `max_egress` whenever something was held back | `egress_budget_respected` | `code_budget` |
| cloak-code: a subagent that read untrusted content taints its parent when its report comes back, and the report is marked untrusted | `subagent_taint_propagates` | `code_subagents` |
| cloak-code: a background session never runs a tool without the permission decision a foreground one would get: asked, offered "don't ask again" and let through exactly alike; an answer the terminal's picker wouldn't offer is refused; a question nobody answers never lets the call run | `background_same_permissions` | `code_background` |
| cloak-code: computer use never touches your own desktop (no screenshot sent, no input) before you said yes to the question naming the provider, unless `real_desktop = "allow"`; never with `"never"` or in plan mode; a screenshot sent taints the session; no request carries more screenshots than are kept, each beside its own call's result, and none to a model without vision | `real_desktop_only_when_allowed`, `screen_untrusted`, `screenshots_trimmed` | `code_computer` |
| cloak-code: an image reaches the model only as pixels (PNG or JPEG with no EXIF, GPS, XMP, ICC, text chunks or comments, no byte of what was planted in them), within the size caps; a model without vision gets none | `images_sent_without_metadata` | `code_images` |
| cloak-code: the redaction count shown is exactly the secret values replaced in tool output; bytes and requests shown per provider are what the audit log recorded | `redactions_counted`, `traffic_matches_log` | `code` |
| cloak-code: in offline mode nothing goes anywhere but this machine: no model call, web tool, command's, MCP server's or hook's connection is let through to the local network or beyond (the audit logs hold no such entry), no hook runs where its network isn't enforced, and an allowed port on this machine stays reachable | `offline_nothing_leaves` | `code_privacy` |
| cloak-code: the redaction preview names every credential a message holds (as is or base64) as `[credential NAME]`, shows no value, and is exactly what's sent | `preview_lists_every_secret` | `code_privacy` |
| cloak-code: text from the model, files, commands and tools never reaches the terminal with an escape sequence (OSC 52, OSC 8, titles, cursor moves, DCS/APC/PM/SOS, their 8-bit forms), a control or bidi character: only the UI's own colours and cursor moves | `terminal_never_gets_escapes` | `code_privacy` |
| cloak-code: the identity the sandbox presents (time zone, locale, user, host name; `[identity]` or the defaults) is what commands see in `date`, `locale`, `id`, `/etc/passwd`, `/etc/hostname`, `ls /home`, and what the browser shows; never your real user, host, zone, locale or other accounts | `sandbox_presents_persona` | `code_identity` |
| cloak-code: the full sandbox shows no DMI value, disk serial, MAC address, CPU serial or microcode revision, boot or machine ID of this machine, and the GPU's identifiers only when `gpu` is allowed | `sandbox_hides_hardware` | `code_identity` |
| cloak-code: devices show in the sandbox only for the groups allowed (yours, or the project's once you approved that very list; never in safe mode), each one that exists, and `/sys` only for the GPU's own parts | `sandbox_devices_only_when_allowed` | `code_identity` |
| cloak-code: the claude, codex and gemini CLIs never see your git name or email (their homes have a neutral `.gitconfig`), nor the project's real path in what cloak-code's tools return; in the full sandbox they work at `/home/user/project` with no trace of your user name, home folder or the project's real path | `cli_never_sees_identity` | `code_cli_identity` |
| cloak-code: the sandbox leaves the project byte for byte as it was, apart from the command's own writes, whether the session ends or is killed (then swept at the next start); its private folder goes either way | `sandbox_leaves_no_trace` | `code_no_trace` |
| cloak-code counts on the system-wide VPN only when every connection stays in it: kill switch on, not paused, the default a connected VPN profile, no direct rules | `system_vpn_counts_only_when_it_covers` | `vpn_covers` |
| `cloak share` connects only to this machine or your own network without `--direct-target`: a public address or name is refused before it's looked up, and the refusal says how to allow it | `share_never_direct` | `share_target` |
| cloak-code: an ACP session (`cloak code acp`) gets exactly the terminal UI's permission decisions: the same calls asked about, in order, "always" offered for the same ones (never for a protected path), the same results and the same files | `acp_same_permissions` | `code_acp` |
| cloak-code: a scheduled run never lets a call through that would ask: only an explicit rule of yours (code.toml, `--allowed-tools`, `--mode`) does, never a project's own allow rule, an ask or deny rule's call, or a protected folder's; every refusal is in the run's sealed record and its exit code | `unattended_runs_never_ask_through` | `code_schedule` |
| The vault: once the duress passphrase is entered, nothing from before is left (settings included, and no plaintext of them), none of it opens put back, and the real passphrase opens nothing; until then the real one opens everything and a wrong one nothing; the lock file looks the same with or without a duress passphrase; a wipe leaves no key and no file it encrypted | `duress_destroys_keys`, `real_until_duress`, `duress_hidden`, `wipe_destroys_keys` | `duress` |
| The desktop app's idle lock: once it locks, the process holds no vault key, and nothing of the vault reads or is written until the passphrase is given again | `idle_lock_forgets_key` | `duress` |
| The vault covers everything: no file in the settings folder is plaintext but an explicit allowlist (the lock file, the key file while unlocked, instructions, plugins, Tor's state, empty lock files) and what was just saved by hand; locked, the key file is never there and nothing cloak writes goes plain; locking takes in what was saved by hand; what was written reads back | `locked_means_nothing_plain`, `lock_takes_in_plain`, `covered_reads_back` | `vault_cover` |
| Kill switch: while it should be on, nothing leaves around the tunnel but cloak's own marked packets, the local network and UDP let out by choice; DNS never does | `never_in_the_clear` | `killswitch` |
| Kill switch: never in force without the record `down` lifts it with; `down` and uninstall leave nothing (or, if a command failed, the record) | `never_blocked_without_record`, `nothing_left_after_down` | `killswitch` |
| Kill switch: the notice says the internet is blocked exactly when it is | `notice_agrees` | `killswitch` |
| Before a tunnel exists, cloak's own lookups go over DNS over HTTPS to pinned resolver addresses (TLS, the resolver's name in SNI, padded queries), never in the clear unless plain DNS was asked for, and with no resolver up they fail saying how to opt in | `bootstrap_dns_encrypted` | `bootstrap_dns` |
| `.onion` addresses never reach a resolver off Tor (DNS over HTTPS, plain DNS, the system's, the VPN's), on any path; they fail saying to use `--tor` | `onion_never_resolved_in_clear` | `onion` |
| With bridges set, Tor is entered only through them (no public relay, authority or fallback directory), a transport is asked only for its bridges, and a bridge that can't be used stops Tor with what to install; without bridges none is used | `bridges_only_when_configured` | `bridges` |
| `--quantum-resistant`: no traffic under the account's key alone, every session after the exchange under the PSK derived for the key cloak registered, servers without the exchange left out, a failed exchange never falls back; off, no exchange | `pq_psk_used_when_negotiated` | `quantum` |
| Per-app routing: a blocked app (by its path, its bytes when renamed or copied, or its flatpak id) never gets out, paused or not; a connection goes direct only by an explicit opt-in (a direct app's very binary, a direct rule, a pause) | `per_app_rules_hold` | `apps` |
| Per-app routing: apps read back the same from the runtime file and as `[[app]]` sections | `apps_round_trip` | `apps` |
| `cloak doctor --leaks`: every planted leak (an exit from this computer's own address, DNS or IPv6 around the VPN, direct STUN, a kill switch that lets packets out with the tunnel gone, missing firewall rules, a paused VPN) fails its check, and nothing else fails | `doctor_reports_real_leaks`, `doctor_no_false_alarms` | `leaks` |
| wg-quick: endpoints pinned at setup are addresses, so connecting under the kill switch needs no lookup; pinning is idempotent and survives failed lookups | `pinned_endpoints_need_no_lookup` | `wg_quick` |

These are the claims in [security.md](security.md) and
[design/cloak-send.md](design/cloak-send.md), checked.

### Known gaps, and what isn't checked yet

Known gaps, each excused by name in the checks (nothing broader):

- A device a sender doesn't know of yet (linked since the sender last
  read the recipient's prekeys, at most an hour ago while sending) misses
  what's sent meanwhile; the recipient's other devices get it.
- A group sender key travels once, in a one-to-one item: if the relay
  loses that item (a restart), whoever missed it can't read that
  member's posts in that epoch until its next new key (a week), and they
  aren't counted as missing.
- After a restore on a linked device, items the device had read since
  the backup may be shown again (what it had seen is rolled back too).

Not checked yet:

- **The hosted relay** (`relay-worker/`): its glue lives in Cloudflare
  Durable Objects and their storage, not in plain Rust that could run
  here. It shares the protocol, cloak-send's tests of it, and the flood
  protection's code (`guard.rs`, included as it is), not the rest.
- **AEAD (key, nonce) pairs**: every nonce is either random (from the
  seeded generator, so a repeat would show as a repeat of the whole run's
  draws) or a counter under a fresh key; tracking them needs a seam in
  each cipher.
- **That a used one-time prekey's secret is gone**, and that earlier
  items can't be opened from a stolen device's files: cloak-send's own
  tests cover the first; the second needs a way to open raw items outside
  `collect`.
- **Disappearing messages being deleted**: that's the apps' history,
  which the simulation doesn't drive; it checks the timers themselves.
- **cloak-reqwest's pool**: per-site exits (sticky windows, `--sticky
  0`, credentials only to the provider), with simulated endpoints under
  the pool. The `web` scenario models VPN exits above the pool.
- **The kill switch on macOS (pf) and Windows (WFP)**: only the Linux
  layer runs over the stand-in. And the lifecycle around it is mirrored
  from cloak-vpn, not called: `up`, `down` and `service` need a daemon.
- **cloak-web's browser rendering**: a rendered page's own requests go
  through the same local proxy (so its address checks), but not an
  agent's request hook or egress policy.
- **Tor exits' own checks**: the simulation's Tor exits refuse private
  addresses, as Tor's default exit policy does; cloak relies on that and
  can't check it.
- **The audit log's ends**: records cut off the start or the end of the
  log can't be told from a shorter one (old records are dropped from the
  start by design). A tail cut needs an anchor kept elsewhere.
- **Credentials in other encodings**: JSON-escaped (`\u00..`), encrypted,
  compressed, doubly encoded or interleaved with other text (`xxd`'s
  columns) aren't scrubbed; raw, base64, base32, hex, reversed, folded
  and percent-encoded are.
- **cloak-code's sandbox** itself (Landlock, seccomp, Seatbelt) and its
  proxy over a real VPN: the scenario runs commands unsandboxed; the
  proxy's address checks are unit-tested.

### What it has found

Each fixed in a commit of its own, with a test that failed before.

In cloak-web, cloak-reqwest, cloak-agents, cloak-code and cloak-vpn:

| Found | Fixed |
|---|---|
| Through the VPN, a name that resolves to a private address (the VPN provider's own network, the cloud metadata address) or rebinds to one was fetched: only literal addresses were refused | The tunnel refuses a name its resolver answers with a non-public address (`Connector::connect_public_via`); cloak-web and cloak-code's sandbox proxy use it |
| A slow body that took longer than the timeout failed as a network error, not a timeout | The whole fetch's timeout applies; the client's own, which fired first, is gone |
| An engine that gave a page of results and then pushed back was asked again at once: the success cleared the backoff | Results before pushback still count, but the engine rests |
| web_fetch checked the hosts a fetch was redirected to after the fetch: a host the agent's profile denies had already been sent a request | Each hop is checked before it's sent (`RequestHook::allow`) |
| Base64 of a credential was only found when the value started the encoded data: a Basic header's `user:token` went out two times in three | The characters that come from the value alone, at each of the three offsets, in both alphabets, are found too |
| cloak-agents' check for private addresses missed IPv6 forms that carry one (`::127.0.0.1`, NAT64, 6to4) and multicast or reserved ranges | It uses the same check as cloak-web and the tunnel |
| A request that needed asking, dropped unanswered (an MCP call cancelled while asking), was logged as allowed | Unanswered counts as refused |
| cloak-code's sandbox proxy missed local addresses in IPv6 dress (`::ffff:127.0.0.1`...) | The same check as everywhere else |
| A local model server could redirect cloak-code's request (prompt and key) to any host on the internet, in the clear | Local model clients follow redirects only on the same host |
| After a crash, every command's notice said the internet was blocked whenever cloak's nftables table was left, even when it only blocked IPv6 or STUN | The record says whether the table is the kill switch |
| When lifting the kill switch or unmounting cloak's resolv.conf failed, the record of it was removed anyway: the system stayed blocked (or without DNS), and `cloak down` said cloak-vpn wasn't running | What couldn't be undone stays recorded, `cloak down` says so, and a table that was never set up counts as lifted |

In cloak-send:

| Found | Fixed |
|---|---|
| A connection whose other end went silent without closing (a tunnel that moved) held a collect, a leave or a watch for good | TLS and WebSocket handshakes, and each relay command, give up after a minute with an error that says so; the caller tries again |
| Setting a timer when the relay was unreachable changed it on one side only, for good | A timer changes only once the change is on its way, for contacts and groups |
| An item lost below the first number read in a day's (randomly ordered) mailbox wasn't reported missing | Gaps below the first number read count too; an item that turns up after all takes it back |
| After restoring a backup, one-time prekeys the contact had already used were used again, so the item couldn't be read, silently | A restore drops them; fresh ones are taken before the next item |
| A member a device couldn't reach with its new group keys never got them, and couldn't read its posts | The keys are sent again before the device's next item |

## Adding a guarantee

A new privacy or reliability claim in the docs should come with a check:
add it to `crates/cloak-sim/tests/sim/checks.rs`, run it in the scenarios
where it applies, and list it in the crate's documentation and the table
above. If it can't be checked yet, say so under "Not checked yet", with
why.
