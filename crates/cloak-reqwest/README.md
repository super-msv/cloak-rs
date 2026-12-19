# cloak-reqwest

A [`reqwest`](https://docs.rs/reqwest) client whose connections go out
through a pool of VPN servers: every server your VPN accounts offer, with a
different one for each site.

Tunnels are userspace WireGuard ([boringtun](https://github.com/cloudflare/boringtun)
with the [smoltcp](https://github.com/smoltcp-rs/smoltcp) TCP/IP stack):
no root, no network interface, and nothing else on the machine is
affected. Host names are resolved by the VPN's DNS server, inside the
tunnel. If no tunnel works, the request fails: it never falls back to your
own connection.

Built-in providers: IVPN, Proton VPN, Mullvad, NordVPN, Surfshark,
Windscribe, AirVPN, OVPN, AzireVPN and Private Internet Access; any other
WireGuard config files work too. Optional: Tor instead of a VPN, and
browser TLS fingerprints.

```sh
cargo add cloak-reqwest
cargo add tokio --features macros,rt-multi-thread
```

```rust,no_run
use cloak_reqwest::Client;
use cloak_reqwest::provider::Proton;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // The PrivateKey from any Proton WireGuard config: it works on every server.
    let key = std::env::var("PROTON_PRIVATE_KEY")?;

    let client = Client::builder()
        .provider(Proton::new().key(&key, "10.2.0.2")?)
        .countries(["ch", "se"])
        .build()
        .await?;

    // `Client` derefs to `reqwest::Client`.
    let ip = client.get("https://api.ipify.org").send().await?.text().await?;
    println!("sites see {ip}");
    Ok(())
}
```

Each site (a registrable domain and its subdomains) keeps its server while
you use it, and different sites get different ones.

Server lists are cached, so after the first run providers' APIs are only
asked through the VPN. The names looked up before a tunnel exists go over
DNS over HTTPS (Quad9, Mullvad, Cloudflare, at built-in addresses), never
in the clear unless you ask with `.bootstrap_dns(BootstrapDns::System)`.

`.quantum_resistant(true)` adds a post-quantum key exchange (ML-KEM-1024,
pure Rust) to each tunnel where the provider offers one (Mullvad), and
leaves out servers that don't.

## Features

None are on by default. Rust 1.92 or newer.

| Feature | What it adds | Needs |
|---|---|---|
| `tor` | Tor instead of a VPN, with [Arti](https://arti.torproject.org/): onion services, and bridges (`Tor::bridge`) | Rust only |
| `tor-pt` | Bridges behind pluggable transports (obfs4, webtunnel, snowflake), through a program you install (lyrebird, snowflake-client); turns on `tor` | Rust only (the transport program at run time) |
| `impersonate` | A client with Chrome's or Firefox's TLS and HTTP/2 fingerprint | Rust 1.98+, CMake and Clang (NASM on Windows) |
| `cli` | clap options for every provider and setting, as the `cloak` tools have (turns on `keychain`) | Rust only |
| `keychain` | Settings encrypted with a key in the system keychain; without it, a key file | Rust only (D-Bus on Linux at run time) |

## More

- [API documentation](https://docs.rs/cloak-reqwest/latest/cloak_reqwest/), with
  examples for each task: choosing servers, sticky sites, Tor, multihop,
  raw connections, keeping connections apart, server lists, any WireGuard
  server, errors
- [Setting up each VPN provider](https://github.com/super-msv/cloak-rs/blob/main/docs/providers.md)
- [A tour of the library](https://github.com/super-msv/cloak-rs/blob/main/docs/library.md)
- [What's protected and what isn't](https://github.com/super-msv/cloak-rs/blob/main/docs/security.md)
- [cloak](https://github.com/super-msv/cloak-rs), the command line tools and desktop app built on it

License: MIT.
