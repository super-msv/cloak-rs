# Design: sending files end to end with cloak

Status: built: codes, files, folders, streams, chat, relays
(`crates/cloak-send`, the hosted relay in `relay-worker/`), contacts
(`cloak pair`; a channel from the two contacts' shared secret, Noise `KK`),
offline delivery through mailboxes on the relay (Noise `K`), groups, linked
devices, `cloak seal`/`open`, `cloak share`, Python bindings and the desktop
app. Not yet: forward secrecy for mailbox items and groups, and mailbox
names that change over time (see "What each party learns").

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
4. **The file.** First a header (name, size, type), which the receiver accepts or
   refuses, then the content in encrypted chunks, then a SHA-256 checksum of the
   whole file, which the receiver checks.

**Paired contacts.** Each person has a long-term X25519 key. `cloak pair`
swaps the two keys over a code session (so the key saved is whoever typed the
code's), and both sides show a safety number, a hash of both keys, to compare
once to rule out anyone in the middle. Later, the two meet on a relay channel
derived from both keys, and a Noise `KK` handshake proves each side holds the
private key the other saved; the lower key initiates.

**Offline delivery.** When a contact isn't waiting, `cloak send --to` and
`cloak message` leave an item in their mailbox on the relay:

- One mailbox per direction, named by SHA-256 of the pair's X25519 shared
  secret and both keys: only the two of them can find it, and the name says
  nothing about who they are.
- An item is a one-way Noise `K` handshake message from the sender's static
  key to the recipient's, carrying a header (a random ID, the time, and what it
  is), followed by encrypted chunks and a SHA-256 checksum, as in a live
  transfer. It authenticates the sender, and only the recipient can read it.
- The recipient deletes each item once it's saved, and remembers the IDs it
  has seen (for 8 days), so a relay can't hand the same item over twice.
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
  epoch with a random 32-byte secret; the group mailbox ID is
  SHA-256("cloak-send group mailbox" ‖ group id ‖ secret). The state
  (`{group, name, epoch, secret, members, sender}`) goes to every member as
  a `Group` item in the one-to-one mailboxes, with the sender's per-epoch
  keys: an XChaCha20-Poly1305 key and an Ed25519 verifying key. Each member
  answers with its own keys. Group items are frames `nonce | signature |
  ciphertext`, the AAD binding group id, epoch, item id (from frame 1),
  frame index and a last flag; the signature covers AAD, nonce and
  ciphertext, so members can't forge each other. The first frame is the
  header (id, time, offer). Readers find the sender by which key opens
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
  10 min anyway, and open the watch before collecting so nothing slips by).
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
- Trade-off: no forward secrecy. Someone who later gets the recipient's
  private key and kept the ciphertext could read the item. A ratchet would fix
  that at the cost of state on both sides; not worth it for occasional files
  and notes.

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
  has a mailbox named by a hash only its members can compute. The name says
  nothing about who they are, but it doesn't change: the relay can tell the
  same mailbox is used again, when, and how much, and mailboxes collected at
  the same moment are likely one person's.
- **Sizes and timing** of every item and every chat message, to within a few
  bytes.
- **Addresses:** VPN exit addresses when a VPN is set up, and yours when it
  isn't (the desktop app can refuse to connect without one).

Items in mailboxes (Noise `K`) have no forward secrecy: someone who later
steals a recipient's key can read items still waiting for them, and could
forge items to that recipient. Live sessions (codes, chat, `KK`) don't have
those problems. Groups use one key per membership change.

## Libraries

All standard and widely used:

- `spake2` (RustCrypto): the code-to-key exchange.
- `snow`: Noise protocol handshakes and encryption.
- `x25519-dalek`: the shared secret that names a mailbox.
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
