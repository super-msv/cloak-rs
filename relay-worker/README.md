# cloak relay on Cloudflare Workers

The hosted relay for `cloak send`, `cloak receive` and `cloak chat`, at
`wss://relay.cloak-rs.com`. It speaks the same protocol as `cloak relay`
(see `crates/cloak-send/src/relay.rs`): each channel is a Durable Object
that pairs the two sides and passes their end-to-end encrypted messages
along. It stores nothing and keeps no logs; idle channels hibernate.

Mailboxes (offline delivery) keep encrypted items for up to 7 days. Each
mailbox's Durable Object is named by a hash of its ID; one more object
(`Quota`) counts what they all hold, by those hashes, and past 4 GB drops
the biggest mailbox's oldest items. Each client is limited, by a hash of its
address in its own object (`Limiter`): 60 connections a minute, and 512 MB
put into and 2 GB fetched from mailboxes a day.

It runs on the Workers free plan (SQLite-backed Durable Objects).

## Deploy

Automatic: `.github/workflows/relay.yml` deploys on every change here on
main, once the repository has the secrets `CLOUDFLARE_API_TOKEN` and
`CLOUDFLARE_ACCOUNT_ID`.

By hand:

```sh
rustup target add wasm32-unknown-unknown
cargo install worker-build --locked --version 0.9.0
CLOUDFLARE_API_TOKEN=… CLOUDFLARE_ACCOUNT_ID=… npx wrangler@4 deploy
```

## Try it locally

```sh
npx wrangler@4 dev --port 8787
cloak send FILE --relay ws://127.0.0.1:8787 --direct
cloak receive CODE --relay ws://127.0.0.1:8787 --direct
```
