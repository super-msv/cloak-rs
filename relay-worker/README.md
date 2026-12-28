# cloak relay on Cloudflare Workers

The hosted relay for `cloak send`, `cloak receive` and `cloak chat`, at
`wss://relay.cloak-rs.com`. It speaks the same protocol as `cloak relay`
(see `crates/cloak-send/src/relay.rs`): each channel is a Durable Object
that pairs the two sides and passes their end-to-end encrypted messages
along. It stores nothing and keeps no logs of its own: Workers Logs are
off (`[observability] enabled = false` in `wrangler.toml`), and the few
warnings it prints are its own storage errors, with nothing about who
called. Cloudflare, which runs it, still sees each connection as any host
would (what it sees: [security.md](../docs/security.md#who-sees-what)).
Idle channels hibernate.

Mailboxes (offline delivery) keep encrypted items for up to 7 days. Each
mailbox's Durable Object is named by a hash of its ID; one more object
(`Quota`) counts what they all hold, by those hashes, and past 4 GB drops
the biggest mailbox's oldest items.

Floods are handled without knowing who anyone is: nothing is limited per
caller, and nothing about callers is kept (no address, no hash of one;
address headers are stripped before a request reaches any Durable
Object). The logic is `crates/cloak-send/src/guard.rs`, included here as
it is, so `cloak relay` behaves the same:

- One more object (`Load`, named "global") tracks the load: each isolate
  counts requests and bytes and reports at most once a second; `Quota`
  reports the storage total; `Load` leases paired channels. Under load
  it sets a proof-of-work difficulty: requests without a solved,
  unspent challenge get `429` and a fresh one (see
  [security.md](../docs/security.md#floods)). It spends challenges once
  each (kept in its SQLite until they'd expire) and keeps the challenges'
  key, made on first use.
- Each mailbox takes so many items and bytes a minute (in its SQLite).
- Each channel is metered (bytes and life) and takes up to 3 receivers
  when the sender asks for it (`?retry`), so a wrong one doesn't burn a
  code.

`GET /ip` answers with the address the request came from, as one line of
text and nothing else (not stored, not cached, not counted by address).
`cloak doctor --leaks` asks it, through the VPN, which address the VPN's
exit has, so it needs no third-party "what's my IP" site.

It runs on the Workers free plan (SQLite-backed Durable Objects).

## Deploy

Automatic: `.github/workflows/relay.yml` deploys on every change here on
main, once the repository has the secrets `CLOUDFLARE_API_TOKEN` and
`CLOUDFLARE_ACCOUNT_ID`. The relay needs no secret of its own (an old
`CLIENT_SALT` is deleted on deploy). Migration `v5` deletes the old
per-client `Limiter` objects with their storage; `v6` adds `Load`.

By hand:

```sh
rustup target add wasm32-unknown-unknown
cargo install worker-build --locked --version 0.9.0
npm ci                     # the exact wrangler in package-lock.json
CLOUDFLARE_API_TOKEN=… CLOUDFLARE_ACCOUNT_ID=… npx wrangler deploy
```

## Try it locally

```sh
npm ci
npx wrangler dev --port 8787
cloak send FILE --relay ws://127.0.0.1:8787      # a relay on this machine is reached directly
cloak receive CODE --relay ws://127.0.0.1:8787
```
