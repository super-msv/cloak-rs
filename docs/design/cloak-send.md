# Design: sending files end to end with cloak

Status: built: codes, files, folders, streams, chat, relays
(`crates/cloak-send`, the hosted relay in `relay-worker/`), and contacts
(`cloak pair`; channel from both keys, Noise `KK`). Still to do: offline
delivery, Python bindings, `cloak seal`, `cloak share`.

## What it feels like

```console
$ cloak send report.pdf
Sending report.pdf (2.4 MB). On the other computer, run:

    cloak receive 7-crimson-harbor

$ cloak receive 7-crimson-harbor
report.pdf (2.4 MB) from the other side. Accept? [Y/n] y
Received report.pdf, checksum verified.
```

Folders work too (sent as a tar stream), and so does a pipe:
`pg_dump db | cloak send -` on one side, `cloak receive CODE > db.sql` on the other.

Later, people who have paired once can skip the code:

```console
$ cloak invite                 # once: prints an invite to give Bob
$ cloak accept INVITE          # Bob, once; both see the same fingerprint to compare
$ cloak send --to bob notes/   # from then on, no code needed
```

## Goals

- **Easy:** one command on each side, nothing to install but cloak, no accounts.
- **End to end:** only the two people can read the file. The relay in the middle
  sees encrypted bytes, their size and their timing, nothing else.
- **Anonymous by default:** both sides reach the relay through cloak's VPN exits
  when a VPN is set up, so neither side, nor the relay, learns the other's address.
- **Standard parts only:** no cryptography of our own (see below).

Out of scope for the first version: groups, several devices per person, and
sending to someone who's offline (planned for phase 2).

## How it works

1. **The code.** `cloak send` asks the relay for a short channel number (the `7`),
   and picks two words from a 2,048-word list. The code is the number and the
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

**Paired contacts** (phase 2): `cloak invite` gives a long-term identity key and a
one-time key. After pairing, transfers authenticate with those keys instead of a
code (Noise `IK`), and each side shows a fingerprint the two people can compare
once to rule out a man in the middle.

## The relay

A WebSocket service that pairs two connections by channel number and passes
messages between them. Two implementations of one protocol: `cloak relay`
(Rust, in `cloak-send`) and the hosted one, a Cloudflare Worker with one
Durable Object per channel (Rust compiled to WebAssembly, `relay-worker/`). It stores nothing on disk, keeps
no logs of content or file names, and forgets a channel when the transfer ends or
after 10 minutes.

- We host the default relay on Cloudflare Workers, at `relay.cloak-rs.com`;
  the free plan covers a launch, and higher limits could later be a paid tier.
- Anyone can run their own: `cloak relay`, then `cloak send --relay host:port`.
- Connections to the relay go through the VPN tunnel when one is set up, and
  directly otherwise, with a one-line note saying so.

## What each party learns

| | the file | file name and size | the people's IP addresses |
|---|---|---|---|
| the other person | yes | yes | no, when both use a VPN |
| the relay | no | no (sees the encrypted size only) | VPN exit addresses only |
| someone watching the network | no | no | that you talk to the relay |
| someone who guesses the code | no; one wrong guess ends the transfer | no | no |

## Libraries

All standard and widely used. Licenses to confirm before building:

- `spake2` (RustCrypto): the code-to-key exchange.
- `snow`: Noise protocol handshakes and encryption.
- `sha2`: checksums.
- Phase 2: `vodozemac` (Matrix's audited double ratchet) for messages to
  offline contacts, and `age` for `cloak seal` file encryption.

## Plan

1. **Phase 1 (built):** `cloak send`, `cloak receive` and `cloak chat` with codes,
   `cloak relay`, the hosted relay. Tests cover a full transfer, a wrong code, an interrupted transfer, and the
   relay seeing only ciphertext.
2. **Phase 2:** pairing (`invite`/`accept`), `send --to`, offline delivery
   through the relay, the library API in Rust and Python, and `cloak seal`/`open`.
3. **Phase 3:** `cloak share PORT`, a live tunnel to a local service.

## Decided

- The hosted relay runs on Cloudflare Workers (Rust), not a rented server.
- Names: `cloak send`, `cloak receive`, `cloak chat`, `cloak relay`.
- Our own protocol, not magic-wormhole compatibility.
