# Design: sending files end to end with cloak

Status: built: codes, files, folders, streams, chat, relays
(`crates/cloak-send`, the hosted relay in `relay-worker/`), contacts
(`cloak pair`; a channel from the two contacts' shared secret, Noise `KK`),
post-quantum keys (ML-KEM-768) in every live session, offline delivery
through mailboxes on the relay (prekeys: forward secret and post-quantum,
with the long-term key alone as the fallback; each linked device its own),
groups (forward secret within an epoch), linked devices, disappearing
messages, backups, `cloak seal`/`open` (post-quantum for contacts),
`cloak share`, Python bindings and the desktop app.

## What it feels like

```console
$ cloak send report.pdf
Sending report.pdf (2.4 MB). On the other computer, run:

    cloak receive 7-otter-tulip

$ cloak receive 7-otter-tulip
Receive report.pdf (2.4 MB)? [Y/n] y
Received report.pdf, checksum verified.
```

Folders work too (sent as a tar stream), and so does a pipe:
`pg_dump db | cloak send -` on one side, `cloak receive CODE > db.sql` on the other.

Later, people who have paired once can skip the code:

```console
$ cloak pair --name bob        # once: prints a code to give Bob
$ cloak pair CODE --name alice # Bob, once; both see the same safety number to compare
$ cloak send --to bob notes/   # from then on, no code needed; Bob runs cloak receive
$ cloak message bob "hi"       # left in Bob's mailbox if he's offline
```

## Goals

- **Easy:** one command on each side, nothing to install but cloak, no accounts.
- **End to end:** only the two people can read the file. The relay in the middle
  sees encrypted bytes, their size and their timing (and, for contacts, which
  mailboxes are used: see "What each party learns").
- **Anonymous by default:** both sides reach the relay through cloak's VPN exits
  when a VPN is set up, so neither side, nor the relay, learns the other's address.
- **Standard parts only:** no cryptography of our own (see below).


## How it works

1. **The code.** `cloak send` asks the relay for a short channel number (the `7`),
   and picks two words from the EFF short word list (1,295 words). The code is the number and the
   words. Only the number is ever sent to the relay.
2. **Turning the code into a key.** Both sides run SPAKE2, a password-authenticated
   key exchange (the `spake2` crate from RustCrypto, the method magic-wormhole and
   croc use), through the relay. Each side ends up with the same strong key,
   which the relay can't compute, and which an attacker can't
   test offline. Someone who guesses the code gets one attempt, and a wrong
   guess aborts the transfer for both sides, so a two-word code is enough.
3. **The encrypted channel.** The key from step 2 is used as the pre-shared key of
   a Noise `NNpsk0` handshake (the `snow` crate; Noise is the framework WireGuard
   is built on). That adds fresh keys for this transfer, so the transfer stays
   private even if the code leaks afterwards.
4. **Post-quantum.** Inside that channel, the side that opened it sends a
   fresh ML-KEM-768 public key (the `ml-kem` crate from RustCrypto, FIPS
   203), the other a ciphertext for it, and both rekey each direction with
   HKDF-SHA256 (salt: the Noise handshake hash, input: the ML-KEM secret),
   then the second side sends a confirmation under the new keys. Someone
   who records the session now and breaks X25519 later (a quantum
   computer) still can't read it; a side without this step is refused.
5. **The file.** First a header (name, size, type), which the receiver accepts or
   refuses, then the content in encrypted chunks, then a SHA-256 checksum of the
   whole file, which the receiver checks.

**Paired contacts.** Each person has a long-term X25519 key. `cloak pair`
swaps the two keys over a code session (so the key saved is whoever typed the
code's), and both sides show a safety number, a hash of both keys, to compare
once to rule out anyone in the middle. Later, the two meet on a relay channel
derived from their shared secret, new every UTC day (see below), and a
Noise `KK` handshake proves each side holds the private key the other saved;
the lower key initiates, and the ML-KEM step above follows. Within 10 minutes of midnight each side also looks
on the neighbouring day's channel, and a side waiting across midnight moves
to the new day's.

**Names from the shared secret.** The X25519 Diffie-Hellman output of two
contacts' keys, with both keys, is the input of an HKDF-SHA256 (salt
`cloak-send pair v1`); each name is its own expansion: `"cloak-send
channel" ‖ day` for the channel, `"cloak-send mailbox" ‖ from ‖ to ‖ day`
for a mailbox, `day` being Unix time / 86,400 as 8 bytes, and the prekey
boxes' names and sealing key (below). Each part of the info, the label
included, goes in with its length in front (a u32, big-endian), so no two
different lists of parts give the same input. The channel is the whole
32-byte output, as 64 hex digits (256 bits: too long to guess or squat;
codes' channels are short numbers). The raw Diffie-Hellman output serves
nothing else. Noise (`KK`, `K`, `Kpsk0`) and age use the same X25519 key,
each with its own Diffie-Hellman and key derivation.

**Offline delivery.** When a contact isn't waiting, `cloak send --to` and
`cloak message` leave an item in their mailbox on the relay:

- One mailbox per direction per UTC day, named from the pair's shared
  secret (above): only the two of them can find it, and the name says
  nothing about who they are. Senders leave items in today's (by their
  clock). Readers check every day's from 7 days and 2 hours ago (the relay
  keeps items 7 days) to 2 hours ahead (a fast clock), in a random order.
  A day's mailbox that ended more than 2 hours ago, once emptied (nothing
  left for later), is marked done in `seen.json` and not opened again.
  Watchers start watching the next day's mailbox at a random time in the
  last 2 hours of the day, and stop watching the old one at a random time
  in the first 2 hours of the next. Each mailbox (and each contact
  channel) is reached over its own VPN endpoint or Tor circuit (an
  isolation key per mailbox and day), so the relay can't link them by
  address. After the relay says something arrived, a watcher waits a
  random 3 to 60 seconds before fetching it (a chat on screen: 0 to 3;
  `CLOAK_SEND_FETCH_DELAY` caps both), so the fetch can't be matched to
  the watching connection by timing.
- An item (format v4) is encrypted with a random content key
  (XChaCha20-Poly1305, AAD `cloak-send item v5`, v4 before 0.8), which it carries in
  slots: one-way Noise handshake messages (prologue `cloak-send mailbox
  v4`) from the sender's static key to the recipient's, whose payload is
  the content key. A slot authenticates the sender, and only the
  recipient can read it. There are always 9 slots, each 1 + 2 + (1136 +
  80) bytes: a kind (0 empty, 1 to the long-term key alone, Noise `K`, 2
  to one of the recipient's prekeys, below, Noise `Kpsk0`), the body's
  length, and the body, zero-padded. So the relay can't tell how many
  devices the recipient has (about 11 KB per item). The first chunk is
  the version byte, a 24-byte nonce and the 9 slots encrypted with
  XChaCha20-Poly1305 (AAD `cloak-send slots v4`) under HKDF "cloak-send
  item slots" ‖ from ‖ to of the pair's secret, so the relay sees neither
  the kinds nor prekey IDs; then the header frame (a random ID, the time,
  what it is, a number, below, and the disappearing-messages timer),
  encrypted with the content key, nonce 0; then the content in chunks,
  numbered from 1, and a SHA-256 checksum, as in a live transfer. Nothing
  is signed: the recipient can't prove to anyone who sent it
  (deniable).
- Prekeys (`prekey.rs`), after Signal's X3DH and PQXDH, simplified for a
  relay of plain mailboxes. Each person leaves, for each contact, prekeys
  in a box only the two of them can find: HKDF of their shared secret,
  expanded with "cloak-send prekeys" ‖ owner ‖ reader ‖ week (Unix time /
  604,800), so a new name every week. A prekey is an X25519 key and an
  ML-KEM-768 key, both random, with an ID and a use-by time, sealed
  (XChaCha20-Poly1305) with a key from the same HKDF ("cloak-send prekeys
  key" ‖ owner ‖ reader), so the relay can't slip in its own. Up to 10
  one-time prekeys (topped up when one is used, or every 12 hours at
  most, as the owner collects), and one weekly prekey, made again once a
  week. `cloak pair` leaves the first ones; collecting from someone keeps
  them up.
- A sender takes, for each of the recipient's devices, up to three
  one-time prekeys from the box (this week's, then last week's), deleting
  them there, keeps the others in its `prekeys.json`, and uses each for
  one item. With none left for a device, it uses that device's newest
  weekly prekey; with no weekly one either (that device hasn't been
  online for a week), a slot for the long-term key. It reads the box
  again when it has no kept one-time prekey for some device, or hourly.
- The sender keeps, per device, `known` (the latest prekey expiry it has
  seen) and that device's newest weekly prekey until it expires,
  whatever the box holds later: a relay that deletes prekeys from the box
  can't make it fall back to the long-term key. When it does fall back,
  it reports why (`Why`), so `cloak send --to` and `cloak msg` can warn
  (`--require-fs` refuses). Prekeys also carry a `removed` list: devices
  the owner unlinked (`cloak devices remove`), which senders stop sending
  to and whose prekeys they drop.
- A slot for a prekey `P` holds the prekey's ID, a fresh X25519 key `E`
  and an ML-KEM ciphertext for `P`'s ML-KEM key (all in the Noise
  prologue); its Noise `Kpsk0` PSK is HKDF-SHA256 (salt `cloak-send
  prekey v2`) over DH(E, P) ‖ DH(sender, P) ‖ the ML-KEM secret, with both
  long-term keys, `P` and `E` in the info. `Kpsk0` itself adds DH(e,
  recipient) and DH(sender, recipient). Reading it takes `P`'s secrets as
  well as the recipient's long-term key; posing as the sender takes the
  sender's key or `P`'s secret; and a quantum computer that breaks every
  X25519 key still needs the ML-KEM secret.
- A long-term slot has none of that: Noise `K` authenticates by
  DH(sender, recipient), which the recipient's key computes too, so
  whoever holds the recipient's long-term key could make one that seems
  to come from any contact (key-compromise impersonation). The recipient
  keeps, per sender, `since` (when it started having prekeys out for
  them) and `covered` (until when they're covered without a break).
  Items it can open only through a long-term slot are marked
  `sender_verified: false`, and refused once it has had prekeys out for
  that sender, unbroken, for longer than the relay keeps items plus
  slack (`KEEP` + 1 h + 2 h + 1 day, about 8 days): a real sender would
  have used them. Group changes that came that way are refused after
  1 h + 2 h + 1 day.
- The recipient deletes a one-time prekey's secrets as soon as the item
  that used it is gone from the relay (collected, discarded or
  unreadable; not when left for later), and a weekly or unused one's once
  anything made with it would have expired from the relay (its use-by,
  8 days for weekly and 14 for one-time, plus the relay's 7 days and 2
  hours). Past that, the item can't be read with every key the recipient
  still has. The secrets are in `prekeys.json` (encrypted, like the other
  files in the folder).
- Linked devices each have their own prekeys, in the same box. Each
  device has a random ID; a prekey says which device it's from and lists
  the owner's devices as that device knows them (with when each was last
  seen; devices learn about each other from each other's prekeys in the
  box, and forget one unseen for 30 days). A sender gives an item a slot
  for each device (up to 8), so the content isn't sent once per device.
  `cloak devices link` makes the giving device leave a new weekly prekey
  marked `open` until it has seen the new device's prekeys; while the
  newest record says so, senders add a slot for the long-term key, so
  the new device can read before it has prekeys of its own (those items
  aren't forward secret). A device copied rather than linked (a restored
  backup) is learned the same way, but nothing's open meanwhile: items to
  the other device's prekeys are left for it. Weekly prekeys also carry
  the owner's post-quantum age key (see sealing, below).
- The recipient deletes each item once it's saved, and remembers the IDs it
  has seen (for 8 days), so a relay can't hand the same item over twice.
- Numbering, so a relay can't drop items unnoticed: each device keeps a
  random stream ID and a counter per recipient (and per group) in
  `sent.json`; the header carries `stream` and `seq` (from 1; counted once
  the item is in). The receiver keeps, per sender, scope and stream, the
  highest number seen and the gaps below it (in `seen.json`); a number past
  the next one counts the ones in between as missing until they arrive,
  and so does a number below the first one seen (a day's mailbox is read
  in random order), down to the lowest seen; `mailbox::missing` /
  `group::missing` report the count once (the CLI,
  the chat and the desktop app say "some messages may be missing"). The
  first number seen from a stream is taken as is (a new device, or a
  stream unseen for over a year). Linked devices each have their own
  stream. Not detected: the newest items held back with nothing after
  them, and identities without a folder (library use with
  `Identity::generate`), whose items aren't numbered.
- Items are up to 32 MiB (64 MiB per mailbox, 100 items), kept 7 days.
- Sharing a port (`share.rs`): after a `Share` offer, `Kind::Stream` frames
  carry `[stream id u32][op][data]`, ops Open (visitor only), Data, Eof
  (half-close) and Reset. The sharer connects only to the address it chose.
  Up to 256 connections; a slow connection holds up the others (no per-stream
  flow control yet).
- Devices: `cloak devices link` sends the identity secret and contacts over
  a code session (offer `Device`); both sides save it marked `linked`. A
  linked identity doesn't delete mailbox items on collecting them: it
  remembers the relay item IDs it had (and skips downloading them again),
  so every device gets each item once, and the relay expires them.
- Groups (`group.rs`), up to 50 members. Each membership change is a new
  epoch with a random 32-byte secret; the group mailbox ID is an
  HKDF-SHA256 of the secret (salt `cloak-send group v1`), expanded with
  "cloak-send group mailbox" ‖ group id ‖ day, so it changes every UTC day
  like the others, and is read the same way (every day's the relay may
  keep, for every epoch still read). The state
  (`{group, name, epoch, secret, members, sender}`) goes to every member as
  a `Group` item in the one-to-one mailboxes, with the sender's per-epoch
  keys: a 32-byte chain key, with the link it's at, and an Ed25519
  verifying key. Each member answers with its own keys. A device keeps
  which members it couldn't send its keys to (the relay unreachable) and
  sends them again before its next item. Each item a
  member sends takes the next link of its chain: the item's message key
  is HKDF-SHA256(chain, "msg") and the chain moves on to HKDF(chain,
  "next") (salt `cloak-send group ratchet`), the old one forgotten.
  Group items are frames `nonce | signature | ciphertext`
  (XChaCha20-Poly1305), the AAD (`cloak-send group v2`) binding the
  group id and item id (each length-prefixed), the epoch, the member's
  key and the sender's full verifying key, the link, frame index and a
  last flag; the signature (Ed25519) covers AAD, nonce and ciphertext, so
  members can't forge each other, and group posts aren't deniable. Frame
  0 is member (32) ‖ verifying key (32) ‖ link (4), encrypted with a tag
  key from the epoch's secret (so the relay doesn't see it); frame 1 is
  the header (id, time, offer, a number per sender device and group, as
  above, and the timer); then the content.
- Each sender key is bound to its member: `SenderKey.bind` is an Ed25519
  signature over `cloak-send group sender v1` ‖ SHA-256(the epoch's secret) ‖
  epoch ‖ member, and readers keep one verifying key per member, so no
  member can claim another's posts. Each device makes itself new sender
  keys after 7 days or 500 links, and on restoring a backup, and sends
  them to the members before its next post; readers drop replaced keys
  after 16 days. Someone who stole a member's group keys stops reading
  that device's posts at the next rotation. Readers keep each sender's chain where it got to, and the
  message keys of links skipped over (up to 1,000, at most 2,000 ahead)
  until those items arrive; a key is deleted once its item is read (not
  when it's left for later). Items are never deleted by members (each
  device remembers what it read), the relay expires them. Each linked
  device has its own chain and signing key for each epoch; a device keeps
  no copy of its own chain (only of its other devices').
- Group membership is introduced, not verified: members are listed with
  who added them (`added_by`, for a newly introduced member, is whoever
  sent the update that introduced them, whatever the update says). A new group is accepted only from a contact (or your own
  linked device), changes only from a current member. Concurrent changes
  resolve to the higher (epoch, secret). Removed members get a notice with
  no secret; a member who leaves sends a leave notice and every remaining
  member starts a new epoch on its own (the higher one wins). Older epochs
  are read for 8 days after they end.
- Reactions (`reaction.rs`): an item of kind `Reaction` whose content is
  `{"to": ID, "emoji": E}`, pointing at a message by its header ID (the
  sender may choose that ID, letters and digits, so both sides know it). An
  empty emoji takes a reaction back. Older versions can't read the kind and
  drop the item.
- Disappearing messages (`timer.rs`): a timer per contact and per group,
  kept in `timers.json`, changed there only once the change has been left
  (if leaving fails, neither side changes). Changing it leaves an item of kind `Timer`
  (`{"secs": N}`, 0 for off, 30 seconds to a year) in the conversation,
  which sets it on the other side too (the latest change wins, by its
  time) and shows there as "alex set messages to disappear after 1 day".
  To one's own linked devices it goes with `"scope": "c:KEY"`, the
  contact it's about. Every item's header carries the sender's timer at
  the time, and `expires_at` (sent + timer) is when an app that keeps
  history deletes it. The CLI keeps none; the desktop app's history is its
  own. A courtesy between people who trust each other, not a defence
  (screenshots, copies, a changed app).
- Backups (`backup.rs`): `cloak backup` writes identity, contacts,
  groups, prekeys, seen and timers as one JSON file, sealed with a
  passphrase (age scrypt). `cloak restore` refuses to replace an identity
  without `--force`, writes the identity last, and starts `sent.json`
  afresh. It drops the contacts' one-time prekeys the backup held (they
  may have been used since; their secrets would be gone), so fresh ones
  are taken from the boxes before the next item. Restored while the original is still in use, two devices share
  every key, prekeys included, and may read and delete each other's
  items: linking (`cloak devices link`) gives each its own.
- Resuming: offers of files carry `resume: true`. A receiver with an
  unfinished `.NAME.cloak-part` sends `{"from": n, "sha256": ...}` in its
  Accept; the sender hashes its own first n bytes and answers with a
  `Resume` frame: n if they match, 0 to start over. The End checksum still
  covers the whole file. Parts are kept when the connection drops, deleted
  when what arrived was wrong.
- Sealing (`seal.rs`): age files, X25519 recipients from contact keys
  (bech32 `age1…`), or scrypt with a passphrase. Same static key as Noise;
  the KDFs are domain-separated. Post-quantum: each identity also has an
  age `mlkem768x25519` key (`age1pq1…`, age 0.13's hybrid recipient),
  whose 32-byte seed is HKDF-SHA256 of the identity secret (salt
  `cloak-send age pq v1`). Contacts learn it from weekly prekeys; `cloak
  seal --to` uses it when everyone's is known, and X25519 for everyone
  otherwise (age won't mix the two in one file). Output goes to a temporary file, renamed
  only once the whole thing authenticated.
- Watching: `/v1/box/<id>?watch` is a socket that only listens; the relay
  sends `{"new":true}` on it when an item there is complete. On Cloudflare it
  hibernates while idle, so `cloak receive --watch`, offline chat and
  `receive --from` cost nothing between arrivals (they recheck every
  7.5 to 12.5 min anyway, at random, and open the watch before collecting
  so nothing slips by). `receive --watch` and the desktop app open
  watchers and check mailboxes one at a time, in a random order, with a
  random 0.2 to 1.5 s pause in between; when one watcher fires, only that
  mailbox is checked.
- Offline chat: `cloak chat NAME` connects at once if they're waiting
  (`meet_now`); otherwise each line typed is a mailbox message, their
  mailbox is watched, and `meet` runs meanwhile, so the chat goes
  live as soon as they open it.
- Best effort, so the hosted relay can't be filled up: a full mailbox drops
  its oldest complete items to make room, and one more Durable Object
  (`Quota`) counts the bytes in every mailbox as they arrive, unfinished
  uploads included (and given back when one expires); past 4 GB (the free
  plan has 5 GB) it has the biggest mailbox's oldest items dropped, so
  whoever stores the most loses first. `Quota` knows a mailbox only by a
  hash of its ID (each mailbox's Durable Object is named by that hash).
  `cloak relay` does the same in memory, 1 GB by default (`--storage`).
  Senders are told.
- No per-client limits, and no per-client key: most users share VPN and
  Tor exits, so limits by address punish whoever shares an exit with a
  flooder, who just moves on. Instead (`guard.rs`, the same file in
  `cloak relay` and the hosted relay): adaptive proof of work under load
  (HMACed single-use challenges, SHA-256 leading zero bits, difficulty
  from a global `Load` object that counts requests, bytes, storage and
  paired channels, with a circuit breaker and a cool-down), limits per
  mailbox a minute, metered and capped channels, and up to 3 receivers
  per code channel so a code can't be burned by joining first. See
  [security.md](../security.md#floods).
- Padding (`pad.rs`), so the relay can't tell what was sent by its exact
  size (a reaction from a message, a short message from a long one, how
  many members a group has): live frames under 1 KiB are padded to a
  multiple of 256 bytes; mailbox and group items to Padmé sizes (Nikitin
  et al., 2019: at most about 12% more, few distinct sizes), at least 512
  bytes.
- Safety numbers: SHA-256("cloak-send safety number" ‖ lower key ‖ higher
  key); the first 32 bytes as eight big-endian 4-byte numbers, each mod
  100,000: eight groups of five digits, about 133 bits. Someone in the
  middle with a leaked code would need two keys of their own whose numbers
  collide, about 2^66 tries.
- Trade-off: prekeys, not a ratchet. Forward secrecy is per item, not per
  message within a conversation, and the long-term key is the fallback when
  there are no prekeys (see below). A ratchet would add state that must
  stay in step on both sides, across devices and dropped items.

## The relay

A WebSocket service that pairs two connections by channel number and passes
messages between them, and keeps mailboxes. Two implementations of one
protocol (documented in `crates/cloak-send/src/relay.rs`): `cloak relay`
(Rust, in `cloak-send`, mailboxes in memory) and the hosted one, a Cloudflare
Worker with one Durable Object per channel and per mailbox (Rust compiled to
WebAssembly, `relay-worker/`, mailboxes in each object's SQLite). It keeps no
logs of content or file names, forgets a channel when the transfer ends or
after 10 minutes, and stores only encrypted mailbox items, for at most 7 days.

- We host the default relay on Cloudflare Workers, at `relay.cloak-rs.com`,
  on the free plan: past its daily limits it refuses connections until the
  next day rather than costing anything.
- Anyone can run their own: `cloak relay`, then `cloak send --relay ws://host:port`
  (or `wss://` behind a TLS proxy).
  It gives a connection 10 seconds to finish its handshake, and takes at most
  64 at once from one address (a TLS proxy on the same machine only counts
  towards the total) and 4096 in all.
- A connection that goes silent without closing is given up on: the TLS
  and WebSocket handshakes, and each relay command waiting for its
  reply, fail after a minute, and the caller tries again as after any
  other failure.
- Connections to the relay go through the VPN tunnel when one is set up,
  over Tor (Arti) when none is (or with `--tor`), and directly only when
  asked (`--direct`, `CLOAK_SEND_DIRECT`, Python's `direct=True`, the
  desktop app's setting), or for a relay on this machine
  (`cloak_send::net::plan`). If Tor can't be reached, the error names the
  opt-in. If the settings are encrypted and their key isn't available,
  nothing connects.
- A channel is a number (codes) or 64 hex digits (contacts).

## What each party learns

| | the file | file name and size | the people's IP addresses |
|---|---|---|---|
| the other person | yes | yes | no, when both use a VPN |
| the relay | no | no (sees the encrypted size only) | VPN exit addresses only |
| someone watching the network | no | no | that you talk to the relay |
| someone who guesses the code | no; one wrong guess ends the transfer | no | no |

What the relay (and Cloudflare, which runs the hosted one) can see beyond
that, in the open:

- **Mailbox names.** Each direction between two contacts, and each group,
  has a mailbox named by a value only its members can compute, new every
  UTC day (and the meeting channel likewise). The name says nothing about
  who they are, and the relay can't link one day's to the next by the name.
  Within a day it sees the same mailbox used again, when, and how much.
  It can still link by timing and address: a reader checks yesterday's
  mailbox along with today's for two hours after midnight (and longer if
  something was left there), and the mailboxes one person opens come from
  the same VPN exit within seconds of each other. Random order, pauses and
  intervals make that harder, not impossible.
- **Dropped items** are noticed (they're numbered), the newest ones held
  back with nothing after them aren't.
- **Sizes and timing** of every item and every chat message, to within a few
  bytes.
- **Addresses:** VPN or Tor exit addresses; yours only if you opt in to a
  direct connection.

## What's protected, and what isn't

Against someone who records everything now and later steals a device's
keys (its long-term key and whatever else is in its folder), or later
breaks X25519 with a quantum computer:

- **Live sessions** (codes, chat, transfers, shares, pairing): fresh keys
  each time (Noise `NNpsk0` or `KK`), and ML-KEM-768 mixed in. Neither a
  stolen key nor a quantum computer opens a recorded session.
- **Mailbox items sent to a prekey** (the usual case once a contact has
  collected once, or right after `cloak pair`): forward secret once the
  item is collected (one-time prekeys) or once its prekey is deleted
  (weekly: within about 17 days), and post-quantum. A stolen key doesn't
  let anyone pose as your contacts to you either: forging an item takes
  the sender's key or the prekey's secret.
- **Mailbox items sent to the long-term key** (the recipient has no
  prekeys: offline for over a week, a device being linked, or a library
  identity without a folder): no forward secrecy and not post-quantum.
  The relay can't force this by withholding prekeys from a sender that
  has seen them (it keeps the last weekly one). An item with a long-term
  slot as well as prekey slots counts as one: the long-term key alone
  reads it. Someone who later steals the recipient's key can read those
  still on the relay or recorded, and could make items that seem to come
  from a contact; a device in regular use refuses those (above).
  `Collected` says which an item was (`forward_secret`,
  `sender_verified`).
- **What a stolen device holds:** items not yet collected that were sent to
  prekeys it still has (one-time ones until the item is collected, weekly
  ones up to their deletion), and items left for later.
- **Prekeys are authenticated by the pair's shared secret**, not signed with
  a separate key as in Signal. Someone with your key can forge your
  contacts' prekeys to you; that doesn't let them read what you then send
  (that still takes the recipient's long-term key), but such items lose
  forward secrecy against them.
- **Groups.** Each epoch (membership change) has its own random secret and
  per-member sender keys, sent to each member as mailbox items (so to
  prekeys when there are any: forward secret and post-quantum in transit).
  Group items are encrypted with symmetric keys (XChaCha20-Poly1305), which
  a quantum computer doesn't break. Within an epoch, the ratchet makes
  them forward secret: a device stolen later holds only the chains where
  they got to, and the keys of items skipped over and not yet read, so it
  opens items still to come and those skipped ones, not what it had
  already read or sent. The epoch's secret (which names the mailbox and
  hides who sent each item) is kept while the epoch is read.
- **Backups** hold every key in the folder, prekeys included: the file
  and its passphrase read what the device could when it was made. A
  restored device makes itself new group keys, sent to the members before
  its next post.
- **`cloak seal` files** for contacts whose post-quantum key is known are
  post-quantum (ML-KEM-768 + X25519); otherwise X25519 only. Neither is
  forward secret: the recipient's key opens them whenever.
- **Not covered:** a device compromised while in use (it reads what you
  read); the relay seeing sizes, timing and mailbox names (above);
  disappearing messages on a device or app that doesn't honour them.

## Libraries

All standard and widely used:

- `spake2` (RustCrypto): the code-to-key exchange.
- `snow`: Noise protocol handshakes and encryption.
- `ml-kem` (RustCrypto): ML-KEM-768, the post-quantum part of live
  sessions and of mailbox items.
- `x25519-dalek` and `hkdf`: the shared secret that names mailboxes and
  channels.
- `sha2`: checksums.
- `age`: `cloak seal` file encryption.

## Plan

1. **Phase 1 (built):** `cloak send`, `cloak receive` and `cloak chat` with codes,
   `cloak relay`, the hosted relay. Tests cover a full transfer, a wrong code, an interrupted transfer, and the
   relay seeing only ciphertext.
2. **Phase 2 (built):** pairing (`cloak pair`), `send --to`, offline
   delivery through the relay (`cloak message`), the library API in Rust and
   Python, `cloak seal`/`open`.
3. **Phase 3 (built):** `cloak share PORT`, groups, linked devices, the
   desktop app.

## Decided

- The hosted relay runs on Cloudflare Workers (Rust), not a rented server.
- Names: `cloak send`, `cloak receive`, `cloak chat`, `cloak relay`.
- Our own protocol, not magic-wormhole compatibility.
