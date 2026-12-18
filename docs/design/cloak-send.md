# Design: sending files end to end with cloak

Status: built: codes, files, folders, streams, chat, relays
(`crates/cloak-send`, the hosted relay in `relay-worker/`), contacts
(`cloak pair`; a channel from the two contacts' shared secret, Noise `KK`),
post-quantum keys (ML-KEM-768) in every live session, offline delivery
through mailboxes on the relay (prekeys: forward secret and post-quantum,
with the long-term key alone as the fallback), groups, linked devices,
`cloak seal`/`open`, `cloak share`, Python bindings and the desktop app.
Not yet: prekeys for linked devices, forward secrecy within a group's
epoch (see "What's protected, and what isn't").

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
boxes' names and sealing key (below). The raw Diffie-Hellman output serves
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
  Watchers watch today's and move to the next day's a random few minutes
  after midnight.
- An item is a one-way Noise handshake message from the sender's static
  key to the recipient's, carrying a header (a random ID, the time, what it
  is, and a number, below), followed by encrypted chunks and a SHA-256
  checksum, as in a live transfer. It authenticates the sender, and only the
  recipient can read it. Its first byte says which kind: to one of the
  recipient's prekeys (below), Noise `Kpsk0`, or, when they have none, to
  their long-term key alone, Noise `K`.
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
- A sender takes up to three one-time prekeys from the box (this week's,
  then last week's), deleting them there, keeps the others in its
  `prekeys.json`, and uses each for one item. With none left, it uses the
  newest weekly prekey; with no weekly one either (the recipient hasn't
  been online for a week), the long-term key alone.
- An item to a prekey `P` starts with the prekey's ID, a fresh X25519 key
  `E` and an ML-KEM ciphertext for `P`'s ML-KEM key (all in the Noise
  prologue); its Noise `Kpsk0` PSK is HKDF-SHA256 (salt `cloak-send
  prekey v1`) over DH(E, P) ‖ DH(sender, P) ‖ the ML-KEM secret, with both
  long-term keys, `P` and `E` in the info. `Kpsk0` itself adds DH(e,
  recipient) and DH(sender, recipient). Reading it takes `P`'s secrets as
  well as the recipient's long-term key; posing as the sender takes the
  sender's key or `P`'s secret; and a quantum computer that breaks every
  X25519 key still needs the ML-KEM secret.
- The recipient deletes a one-time prekey's secrets as soon as the item
  that used it is gone from the relay (collected, discarded or
  unreadable; not when left for later), and a weekly or unused one's once
  anything made with it would have expired from the relay (its use-by,
  8 days for weekly and 14 for one-time, plus the relay's 7 days and 2
  hours). Past that, the item can't be read with every key the recipient
  still has. The secrets are in `prekeys.json` (encrypted, like the other
  files in the folder).
- Linked devices don't share prekeys: an identity, once linked, takes
  down the ones it left and leaves no more, so senders use the long-term
  key. Items already sent to the first device's prekeys (at most the
  three a sender kept) can only be read there; the other devices leave
  them be.
- The recipient deletes each item once it's saved, and remembers the IDs it
  has seen (for 8 days), so a relay can't hand the same item over twice.
- Numbering, so a relay can't drop items unnoticed: each device keeps a
  random stream ID and a counter per recipient (and per group) in
  `sent.json`; the header carries `stream` and `seq` (from 1; counted once
  the item is in). The receiver keeps, per sender, scope and stream, the
  highest number seen and the gaps below it (in `seen.json`); a number past
  the next one counts the ones in between as missing until they arrive,
  and `mailbox::missing` / `group::missing` report the count once (the CLI,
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
  keys: an XChaCha20-Poly1305 key and an Ed25519 verifying key. Each member
  answers with its own keys. Group items are frames `nonce | signature |
  ciphertext`, the AAD binding group id, epoch, item id (from frame 1),
  frame index and a last flag; the signature covers AAD, nonce and
  ciphertext, so members can't forge each other. The first frame is the
  header (id, time, offer, and a number per sender device and group, as
  above). Readers find the sender by which key opens
  frame 0; items are never deleted by members (each device remembers what
  it read), the relay expires them.
- Group membership is introduced, not verified: members are listed with
  who added them. A new group is accepted only from a contact (or your own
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
- Resuming: offers of files carry `resume: true`. A receiver with an
  unfinished `.NAME.cloak-part` sends `{"from": n, "sha256": ...}` in its
  Accept; the sender hashes its own first n bytes and answers with a
  `Resume` frame: n if they match, 0 to start over. The End checksum still
  covers the whole file. Parts are kept when the connection drops, deleted
  when what arrived was wrong.
- Sealing (`seal.rs`): age files, X25519 recipients from contact keys
  (bech32 `age1…`), or scrypt with a passphrase. Same static key as Noise;
  the KDFs are domain-separated. Output goes to a temporary file, renamed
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
- Per-client limits on the hosted relay: one more Durable Object per client
  (`Limiter`, named by a SHA-256 of its address, or its /64 for IPv6; the
  address itself is never stored, and mailboxes never see it) allows 60
  connections a minute (in memory), and 512 MB put into and 2 GB fetched
  from mailboxes a day (in storage, deleted a day after the first byte).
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
- Anyone can run their own: `cloak relay`, then `cloak send --relay host:port`.
  It gives a connection 10 seconds to finish its handshake, and takes at most
  64 at once from one address (a TLS proxy on the same machine only counts
  towards the total) and 4096 in all.
- Connections to the relay go through the VPN tunnel when one is set up, and
  directly otherwise, with a one-line note saying so.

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
- **Addresses:** VPN exit addresses when a VPN is set up, and yours when it
  isn't (the desktop app can refuse to connect without one).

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
  prekeys: never collected yet, offline for over a week, linked on several
  devices, or a library identity without a folder; or the relay withheld
  the prekeys, which it can): no forward secrecy and not post-quantum.
  Someone who later steals the recipient's key can read those still on the
  relay or recorded, and could forge items to them. `Collected` says which
  an item was (`forward_secret`).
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
  a quantum computer doesn't break. Within an epoch there's no forward
  secrecy: every member keeps the epoch's keys while it's read (until 8
  days after it ends), so a device stolen meanwhile opens every item of
  that epoch still on the relay or recorded. Not yet: rotating sender keys
  within an epoch (say daily, or per some number of items), which would
  bound that to a day.
- **Not covered:** a device compromised while in use (it reads what you
  read); the relay seeing sizes, timing and mailbox names (above); `cloak
  seal` files (age X25519 recipients: no forward secrecy, not
  post-quantum).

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
