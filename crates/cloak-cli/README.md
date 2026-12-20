# cloak

[![cloak: every site, a different exit](https://raw.githubusercontent.com/super-msv/cloak-rs/main/docs/hero.png)](https://cloak-rs.com/)

Privacy and security tools that share one private network: your
connections go through the VPN servers of every provider you use, a
different one for each site, and never in the clear. Fetch and search the
web, send files and messages end to end encrypted, run a coding agent
whose commands are sandboxed, or cover your whole machine with a kill
switch. This crate is the `cloak` program, with every tool behind one
command.

```sh
cargo install cloak-cli                    # Tor included
cargo install cloak-cli -F impersonate     # also look like a browser (needs CMake and Clang; NASM on Windows)
```

Ready-to-run binaries for Linux, macOS and Windows, with a signed
provenance attestation for each, and a desktop app are on the
[releases page](https://github.com/super-msv/cloak-rs/releases).

```sh
cloak setup                              # your VPN's WireGuard credentials, step by step
cloak doctor                             # check that nothing leaks
cloak doctor --leaks --offline           # DNS, IPv6, WebRTC, kill switch: nothing sent

cloak curl https://ipinfo.io/ip          # a curl through the VPN pool
cloak run -- git push                    # any program through the VPN (Linux)
cloak socks                              # a SOCKS5 proxy on 127.0.0.1:1080
cloak curl --tor https://check.torproject.org/api/ip
cloak fetch https://example.com/article  # a page as clean Markdown
cloak search rust async runtimes         # several engines, each on its own exit

sudo cloak up                            # the whole system, with blocking and a kill switch
cloak monitor                            # every connection, live
sudo cloak down

cloak send report.pdf                    # prints a code like 7-otter-tulip
cloak receive 7-otter-tulip              # on the other computer
cloak pair                               # then: cloak send --to sam, cloak chat sam

cloak code                               # a coding agent; cloud models over the VPN or Tor
cloak mcp --agent coder                  # an MCP server with private web tools for agents
cloak vault lock                         # your encrypted settings, under a passphrase
```

**cloak never sends your traffic in the clear on its own.** If the VPN (or
Tor) doesn't work, connections fail; they don't fall back to your own
connection.

Built-in providers: IVPN, Proton VPN, Mullvad, NordVPN, Surfshark,
Windscribe, AirVPN, OVPN, AzireVPN and Private Internet Access; any other
VPN with plain WireGuard config files works too.

## Features

| Feature | Default | What it adds |
|---|---|---|
| `tor` | on | `--tor` and `--tor-over-vpn`, for curl, run, socks, connect, the send commands, fetch, search, code and the agent tools |
| `impersonate` | off | `cloak curl`, `cloak fetch` and `cloak search` send Chrome's or Firefox's TLS fingerprint (needs CMake and Clang; NASM on Windows) |
| `tor-pt` | off | `--tor-transport`: Tor bridges behind pluggable transports (obfs4, snowflake, webtunnel), through a program you install |

## More

- [The project, with a tour of every tool](https://github.com/super-msv/cloak-rs)
- [Every command and option](https://github.com/super-msv/cloak-rs/blob/main/docs/cli.md)
- [cloak code, the coding agent](https://github.com/super-msv/cloak-rs/blob/main/docs/code.md)
- [cloak fetch and search](https://github.com/super-msv/cloak-rs/blob/main/docs/agent-tools.md) and [agent tools](https://github.com/super-msv/cloak-rs/blob/main/docs/agents.md)
- [Setting up each VPN provider](https://github.com/super-msv/cloak-rs/blob/main/docs/providers.md)
- [What's protected and what isn't](https://github.com/super-msv/cloak-rs/blob/main/docs/security.md)
- [All the documentation](https://github.com/super-msv/cloak-rs/blob/main/docs/README.md)

License: MIT.
