# cloak-vpn

A system-wide VPN for Linux, macOS and Windows that sends each connection
through a pool of VPN servers, with a different server for each site. It
has rules by host, program, user and port, DNS blocking of ads, trackers
and malware, a kill switch that holds from boot and through crashes and
restarts, and a live monitor of every connection.

```sh
cargo install cloak-vpn      # or `cargo install cloak-cli`, for `cloak up`
```

`up` needs root (an Administrator terminal on Windows), so install where
root finds it: `sudo cargo install --root /usr/local cloak-vpn`.

```sh
sudo cloak-vpn setup           # VPN credentials, for the system VPN
sudo cloak-vpn up              # everything through the VPN; runs in the background
cloak-vpn status
cloak-vpn monitor              # watch every connection live
cloak-vpn set --country ch     # change options while it runs
cloak-vpn allow example.com --for 1h
sudo cloak-vpn down            # stop it: traffic goes out directly again
sudo cloak-vpn service install # start it at boot (rerun after upgrading)
```

With no configuration, everything goes through the VPN, ads, trackers and
malware are blocked, DNS is answered by cloak, and a kill switch blocks
anything that would leave around the VPN, while your local network stays
reachable. The kill switch stays on while the VPN isn't working (from
boot, after a crash, after a failed start) until `cloak-vpn up` succeeds
or `cloak-vpn down` lifts it; every command then says so first, with the
fix, and `cloak-vpn help kill-switch` explains it all offline, including
how to lift it without cloak
([troubleshooting](https://github.com/super-msv/cloak-rs/blob/main/docs/troubleshooting.md#internet-blocked-the-kill-switch)).

`/etc/cloak/vpn.toml` (`%ProgramData%\cloak\vpn.toml` on Windows) adds
profiles, rules and blocklists:

```toml
[profiles.swiss]
country = ["ch"]

[[rule]]
programs = ["firefox"]
route = "swiss"

[[rule]]
hosts = ["mybank.example"]
route = "direct"
```

Before a tunnel is up, cloak's own few lookups (providers' APIs,
servers' names) go over DNS over HTTPS around the kill switch, not in
the clear (`[dns] bootstrap`). `pq = true` in a profile
adds a post-quantum key exchange with Mullvad, shown as `post-quantum`
in `cloak-vpn status`.

One app can have a route of its own, ahead of the rules. It's matched by
its path, its contents (SHA-256) and its Flatpak, Snap or bundle id, so a
renamed or copied blocked app stays blocked, and one let out directly goes
through the VPN again once it changes:

```sh
cloak-vpn app firefox --profile swiss
cloak-vpn app flatpak:com.spotify.Client --block
cloak-vpn app /opt/game/bin/game --direct   # around the VPN, by your choice
cloak-vpn app list
```

`cloak doctor --leaks` (in the `cloak` program) checks that nothing gets
around it: DNS, IPv6, WebRTC, its firewall rules, and on Linux its kill
switch in a throwaway namespace.

TCP only: other UDP than DNS is blocked, or let out around the VPN with
`udp = "direct"` (Linux; STUN stays blocked unless `direct_stun = true`).
IPv6 is refused.

The same commands are `cloak up`, `cloak down`, `cloak status`… in the
[`cloak`](https://crates.io/crates/cloak-cli) program, and the cloak
desktop app runs it for you.

## More

- [The system VPN in full](https://github.com/super-msv/cloak-rs/blob/main/docs/system-vpn.md): config, rules, the kill switch on each system, multihop, obfuscation
- [Every command](https://github.com/super-msv/cloak-rs/blob/main/docs/cli.md#the-system-wide-vpn-up-down-status-)
- [What's protected and what isn't](https://github.com/super-msv/cloak-rs/blob/main/docs/security.md)
- [cloak](https://github.com/super-msv/cloak-rs)

License: MIT.
