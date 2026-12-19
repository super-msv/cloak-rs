# cloak-curl

`curl`, but every connection goes out through a pool of VPN servers: every
server your VPN accounts offer, with a different one for each site. It has
curl's common options and exit codes, and can send a real browser's TLS
fingerprint.

```sh
cargo install cloak-curl                          # or `cargo install cloak-cli`, for `cloak curl`
cargo install cloak-curl --features impersonate   # browser fingerprints (needs CMake and Clang)
cargo install cloak-curl --features tor           # --tor, .onion, --tor-bridge
cargo install cloak-curl --features tor-pt        # also --tor-transport (obfs4, snowflake…)
```

```sh
cloak-curl https://ipinfo.io/ip                          # GET to stdout
cloak-curl -sS -L -o page.html https://example.com       # follow redirects, save
cloak-curl -X PUT --json '{"name":"x"}' https://api.example.com/items/1
cloak-curl -v https://example.com                        # also shows the endpoint used
cloak-curl --country ch,se https://ipinfo.io/country     # exit in these countries
cloak-curl --list-endpoints | head                       # the whole pool
```

It reads the VPN settings `cloak setup` saves (`~/.config/cloak/*.env`, or
`%APPDATA%\cloak` on Windows), and every option is also an environment
variable. Names are resolved by the VPN's DNS, inside the tunnel; if no
tunnel works, the request fails rather than going out directly.

The same tool is `cloak curl` in the
[`cloak`](https://crates.io/crates/cloak-cli) program, which also has
`cloak run`, `cloak socks`, the system-wide VPN and end-to-end encrypted
file transfer.

## More

- [Every option](https://github.com/super-msv/cloak-rs/blob/main/docs/cli.md#curl)
- [Setting up each VPN provider](https://github.com/super-msv/cloak-rs/blob/main/docs/providers.md)
- [cloak-reqwest](https://docs.rs/cloak-reqwest/latest/cloak_reqwest/), the library it is built on
- [cloak](https://github.com/super-msv/cloak-rs)

License: MIT.
