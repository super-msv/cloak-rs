# cloak documentation

cloak is a set of privacy and security tools that share one private
network: connections go through the VPN servers of every provider you
use, a different one for each site, or over Tor, and never in the clear
unless you ask. The [README](../README.md) says what each tool does, how to
install it and how to run your first command. These pages go deeper,
grouped by what you want to do.

**Internet blocked after using cloak?** That's the system VPN's kill
switch: [troubleshooting.md](troubleshooting.md#internet-blocked-the-kill-switch)
has the steps for each system, which work offline. `cloak help
kill-switch` prints them too.

## Start here

| Page | What's in it |
|---|---|
| [providers.md](providers.md) | Setting up each VPN provider, and every VPN on Techlore's chart |
| [cli.md](cli.md) | Every command and option, with environment variables, defaults and exit codes |
| [configuration.md](configuration.md) | Settings files, the encrypted vault, every folder and cache on Linux, macOS and Windows, every environment variable |
| [troubleshooting.md](troubleshooting.md) | A blocked internet, `cloak doctor`, cloak code and fetch problems, what errors mean and what to do |

## Browse and fetch

| Page | What's in it |
|---|---|
| [cli.md](cli.md#curl) | `cloak curl`, `cloak run`, `cloak socks`, `cloak connect`: choosing servers, multihop, obfuscation, looking like a browser |
| [agent-tools.md](agent-tools.md) | `cloak fetch` and `cloak search`: pages as clean text, several search engines at once, JavaScript pages, for people and agents |
| [cli.md](cli.md#tor-options) | Tor: `--tor`, `--tor-over-vpn`, bridges, pluggable transports and onion services |

## Talk and send

| Page | What's in it |
|---|---|
| [send.md](send.md) | `cloak send`, `receive`, `chat`, contacts, mailboxes, groups, sharing a port, sealing, devices, timers, backups, metadata stripping, padding and cover traffic, forward secrecy, the relay and how it's reached |
| [desktop.md](desktop.md) | The desktop app: messaging, the VPN, settings, history, the idle lock, screen capture, the kill switch banner |
| [design/cloak-send.md](design/cloak-send.md) | The design of cloak-send, in full detail: names, mailboxes, prekeys, groups, devices, the relay |

## Run code and agents

| Page | What's in it |
|---|---|
| [code.md](code.md) | `cloak code`, the coding agent: providers, permissions, secrets, placeholders, the sandbox, devices, the presented identity, sessions and crash recovery, background agents, MCP, hooks, plugins, headless and ACP |
| [agents.md](agents.md) | `cloak mcp` and `cloak agent`: the MCP server, profiles, the audit log, taint, credentials agents never see, memory |
| [computer.md](computer.md) | Computer use: a sandboxed desktop the model sees and drives, the browser-only one, your own screen when you allow it, the live view |
| [agent-tools.md](agent-tools.md#for-agent-hosts-and-mcp-servers) | Fetch and search as tools in your own agent host |

## Protect the whole machine

| Page | What's in it |
|---|---|
| [system-vpn.md](system-vpn.md) | `cloak up`: the config file, rules, per-app routes, blocklists, the kill switch on each system, the boot-time service, multihop across providers, networks that block VPNs, `cloak doctor --leaks` |
| [security.md](security.md#what-goes-out-without-the-vpn-today) | Encrypted DNS for the lookups made before a tunnel exists, and [post-quantum tunnels](security.md#post-quantum-tunnels) |

## Keep things safe at rest

| Page | What's in it |
|---|---|
| [configuration.md](configuration.md#the-vault-encrypted-settings) | The vault: what's encrypted, with which keys, and how to edit it |
| [security.md](security.md#a-passphrase-a-duress-passphrase-and-wiping) | A passphrase, a duress passphrase, wiping, and [everything cloak writes](security.md#everything-cloak-writes-and-whether-its-encrypted) |

## How it works, and how safe it is

| Page | What's in it |
|---|---|
| [security.md](security.md) | The rule (nothing in the clear unless you ask), what each part protects against and what it doesn't, who sees what, the warrant canary, and the exact cryptography |
| [testing.md](testing.md) | The tests, and the deterministic simulation tests: running and replaying seeds, the guarantees they check, the known gaps |
| [../CHANGELOG.md](../CHANGELOG.md) | What changed in each release, and how to upgrade |

## Programming with it

| Page | What's in it |
|---|---|
| [library.md](library.md) | The Rust crates, `cloak-reqwest` in particular, and their feature flags (its examples are compiled as tests) |
| [python.md](python.md) | The Python package `cloak-requests`: the whole API, fetch and search, and agents |
| [building.md](building.md) | Building from source, the minimum Rust version, features, verifying downloads, reproducible builds, development and releases |

API documentation for the Rust crates is on docs.rs:

| Crate | What it is |
|---|---|
| [cloak-reqwest](https://docs.rs/cloak-reqwest/latest/cloak_reqwest/) | HTTP clients and raw connections through WireGuard VPNs, in-process: providers, server selection, multihop, Tor, the vault |
| [cloak-send](https://docs.rs/cloak-send/latest/cloak_send/) | End-to-end encrypted transfers, chat and mailboxes over a relay |
| [cloak-web](https://docs.rs/cloak-web/latest/cloak_web/) | Private web fetch and search, cleaned for language models, with tools for agent hosts |
| [cloak-agents](https://docs.rs/cloak-agents/latest/cloak_agents/) | Agent tools, an egress policy, an encrypted audit log, a credential broker, memory and an MCP server |
| [cloak-code](https://docs.rs/cloak-code/latest/cloak_code/) | The `cloak code` coding agent, and the parts it's built from |
| [cloak-computer](https://docs.rs/cloak-computer/latest/cloak_computer/) | Computer use: one action vocabulary, scaling for models, a virtual display, X11 and Wayland screens, the live view |
| [cloak-policy](https://docs.rs/cloak-policy/latest/cloak_policy/) | Connection rules and DNS blocklists: which connections go where |
| [cloak-netstack](https://docs.rs/cloak-netstack/latest/cloak_netstack/) | A userspace TCP/IP stack on a TUN device that hands each connection to a handler |
| [cloak-tunnel](https://docs.rs/cloak-tunnel/latest/cloak_tunnel/) | `cloak run`, `socks` and `connect`: any program through the VPN, a SOCKS5 proxy, an SSH ProxyCommand |
| [cloak-curl](https://docs.rs/cloak-curl/latest/cloak_curl/) | `cloak curl` |
| [cloak-vpn](https://docs.rs/cloak-vpn/latest/cloak_vpn/) | The system-wide VPN (`cloak up`) |
| [cloak-cli](https://crates.io/crates/cloak-cli) | The `cloak` command, which brings them together (a program, no library) |
