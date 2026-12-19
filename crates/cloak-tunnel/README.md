# cloak-tunnel

Send any program's connections through a pool of VPN servers, with a
different server for each site:

- `run -- PROGRAM`: the program gets its own network namespace whose only
  way out is the VPN pool. No root needed (an unprivileged user namespace).
  Linux only.
- `socks`: a local SOCKS5 proxy, for programs you point at it.
- `connect HOST PORT`: one connection on stdin/stdout, for SSH's
  `ProxyCommand`.

```sh
cargo install cloak-tunnel                  # or `cargo install cloak-cli`, for `cloak run`
cargo install cloak-tunnel --features tor      # --tor, .onion, --tor-bridge
cargo install cloak-tunnel --features tor-pt   # also --tor-transport (obfs4, snowflake…)
```

```sh
cloak-tunnel run -- curl https://ipinfo.io/ip
cloak-tunnel run --country ch -- git push
cloak-tunnel run --block default -- some-app   # also block ads, trackers, malware
cloak-tunnel socks                             # SOCKS5 on 127.0.0.1:1080
cloak-tunnel connect example.com 80
```

```ssh-config
Host github-vpn
    HostName github.com
    User git
    ProxyCommand cloak-tunnel connect %h %p
```

It reads the VPN settings `cloak setup` saves, and every option is also an
environment variable. Inside `run`, DNS is answered by cloak and resolved
through the VPN, UDP other than DNS is dropped, and if cloak stops, the
program is offline. Programs that keep a single instance (Firefox, Chrome,
VS Code) hand off to a copy already running outside: give them their own
profile.

The same commands are `cloak run`, `cloak socks` and `cloak connect` in
the [`cloak`](https://crates.io/crates/cloak-cli) program.

## More

- [Every option](https://github.com/super-msv/cloak-rs/blob/main/docs/cli.md#run-socks-connect)
- [Setting up each VPN provider](https://github.com/super-msv/cloak-rs/blob/main/docs/providers.md)
- [What's protected and what isn't](https://github.com/super-msv/cloak-rs/blob/main/docs/security.md)
- [cloak](https://github.com/super-msv/cloak-rs)

License: MIT.
