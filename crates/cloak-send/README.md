# cloak-send

End-to-end encrypted file transfer, messages and chat: with a short code
like `7-otter-tulip`, or between contacts who paired once, live or while
the other side is offline. A relay in the middle passes encrypted bytes,
every frame padded to one of eight sizes, and sees nothing else; through
cloak's VPN tunnels (or Tor), it doesn't see your address either. Opt-in
cover traffic (`cloak chat --cover`) hides when you type in a live chat,
and `cloak send --pad` hides a file's exact size
([limits](https://github.com/super-msv/cloak-rs/blob/main/docs/security.md#cover-traffic)).

This crate is the library behind `cloak send`, `cloak receive`,
`cloak chat` and the cloak desktop app, and the relay itself
(`cloak relay`). The command line comes with the `cloak` program:
`cargo install cloak-cli`.

```sh
cargo add cloak-send
```

```rust,no_run
use cloak_send::{Code, Link, RelayUrl, Route, net::DEFAULT_RELAY, transfer};

#[tokio::main]
async fn main() -> Result<(), String> {
    // The hosted relay, reached over Tor (the `tor` feature), so it never
    // sees your address. `Route::Vpn` goes through your VPN instead, and
    // `Link::default_relay_direct()` connects directly if you choose to.
    let link = Link::new(RelayUrl::parse(DEFAULT_RELAY)?, Route::tor().await?);

    // Sender: open a channel and tell the other side the code.
    let (code, waiting) = link.open().await?;
    println!("on the other computer: cloak receive {code}");
    let mut session = waiting.establish().await?;
    let source = transfer::Source::from_arg("report.pdf").map_err(|e| e.to_string())?;
    transfer::send(&mut session, &source, &mut |_, _| {}).await?;

    // Receiver, elsewhere: join with the code.
    let code = Code::parse("7-otter-tulip")?;
    let (mut session, offer) = link.join(&code).await?;
    let target = transfer::Target::for_offer(&offer, None)?;
    transfer::receive(&mut session, &offer, &target, &mut |_, _| {}).await?;
    Ok(())
}
```

How it's built, all from standard parts: SPAKE2 turns the code into a key;
Noise handshakes (`NNpsk0` for codes, `KK` between contacts, `K` and
`Kpsk0` for mailbox items) encrypt everything; ML-KEM-768 adds
post-quantum keys; prekeys make offline items forward secret.

Files lose their metadata before they go
([`strip`](https://docs.rs/cloak-send/latest/cloak_send/strip/index.html):
EXIF, GPS, XMP and colour profiles from photos, author and dates from PDFs
and office files, lossless and checked to still open), and an identity key
can be changed without pairing again
([`rotate`](https://docs.rs/cloak-send/latest/cloak_send/rotate/index.html)):

```rust,no_run
use cloak_send::{Link, rotate, transfer::Source};

# async fn example(link: Link, dir: &std::path::Path) -> Result<(), String> {
// A copy without its metadata, and what was removed.
let (source, reports) = Source::from_arg("holiday.jpg")
    .map_err(|e| e.to_string())?
    .stripped()?;
for line in cloak_send::strip::lines(&reports) {
    println!("{line}"); // holiday.jpg: removed camera, GPS position, ...
}

// A new identity key; contacts learn it from the old one.
let r = rotate::rotate(&link, dir).await?;
println!("told {:?}; not yet {:?}", r.told, r.untold);
# let _ = source;
# Ok(())
# }
```

## Features

Rust 1.92 or newer; nothing else to install.

| Feature | Default | What it adds |
|---|---|---|
| `cli` | on | The command line, [`main_from`](https://docs.rs/cloak-send/latest/cloak_send/fn.main_from.html) |
| `tor` | off | Reaching the relay over Tor ([`Route::tor`](https://docs.rs/cloak-send/latest/cloak_send/net/enum.Route.html#method.tor)), the default when no VPN is set up; without it, that fails and says how to connect directly |

## More

- [API documentation](https://docs.rs/cloak-send/latest/cloak_send/)
- [Using cloak send](https://github.com/super-msv/cloak-rs/blob/main/docs/send.md)
- [Security and cryptography](https://github.com/super-msv/cloak-rs/blob/main/docs/security.md#cloak-send)
- [The full design](https://github.com/super-msv/cloak-rs/blob/main/docs/design/cloak-send.md)
- [cloak](https://github.com/super-msv/cloak-rs)

License: MIT.
