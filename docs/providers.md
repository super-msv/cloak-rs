# VPN providers

cloak tunnels each connection through **WireGuard** (userspace; no root, no
network interface). OpenVPN, IKEv2 and proprietary protocols are not supported,
so a VPN works with cloak only if it lets you use standard WireGuard.

There are three levels of support:

- **Built-in**: a provider type in `cloak_reqwest::provider` with its own
  options. You give it your account's WireGuard key (and whatever else it
  needs), and it fetches the provider's server list itself, so every server is
  available and new ones show up automatically. The list is cached: the
  provider's API sees your real address only on the first run, and after
  that the list is refreshed through the VPN
  ([configuration.md](configuration.md#caches)).
- **Config file**: the provider gives you standard WireGuard (`wg-quick`)
  config files. Pass them with `--wg-config` (a file or a directory, repeatable).
  Add a label to group them under the provider's name, e.g.
  `--wg-config torguard=./torguard-configs/`. Each file is one server.
- **Unsupported**: no WireGuard, a modified or proprietary protocol, or
  WireGuard only inside the provider's own app.

This page covers the 60 VPNs in [Techlore's VPN chart](https://vpn.techlore.tech/).
Nobody tested these with real accounts. For built-in providers we checked
every server-list URL against the live API (the `#[ignore = "network"]` tests,
`cargo test -p cloak-reqwest -- --ignored`), and took the key flow, port and DNS
from the provider's documentation or a well-known open-source client, cited
below. Anything we could not check is marked **unverified**.

## Summary

| Provider | Support | What you need | Options (flag / env var) | How we verified it |
|---|---|---|---|---|
| IVPN | Built-in | Private key + assigned IP (+ preshared key if shown) from Client Area → WireGuard | `--ivpn-key` `IVPN_PRIVATE_KEY`, `--ivpn-address` `IVPN_ADDRESS`, `IVPN_PRESHARED_KEY`, `IVPN_COUNTRY`, `IVPN_PORT`, `IVPN_MULTIHOP`, `IVPN_ENTRY_COUNTRY` | Public API `api.ivpn.net/v5/servers.json` (live test) |
| Mullvad | Built-in | `PrivateKey` + `Address` from the WireGuard config generator | `MULLVAD_PRIVATE_KEY`, `MULLVAD_ADDRESS`, `MULLVAD_COUNTRY`, `MULLVAD_PORT`, `MULLVAD_OWNED_ONLY`, `MULLVAD_MULTIHOP`, `MULLVAD_ENTRY_COUNTRY` | Public API `api.mullvad.net/www/relays/wireguard/` (live test); DNS and port from Mullvad's `mullvad-wg.sh`; multi-hop from Mullvad's WireGuard guide |
| Obscura VPN | Unsupported | — | — | App only. No manual WireGuard config found (**unverified**) |
| Proton VPN | Built-in | `PrivateKey` (+ `Address`) from any downloaded WireGuard config, or the config files themselves | `PROTON_PRIVATE_KEY`, `PROTON_ADDRESS`, `PROTON_CONFIG_DIR`, `PROTON_COUNTRY`, `PROTON_SECURE_CORE`, `PROTON_FREE_ONLY` | Server list from gluetun's maintained copy (Proton's own API needs login) (live test) |
| Windscribe | Built-in | `PrivateKey` + `PresharedKey` + `Address` from the WireGuard config generator | `WINDSCRIBE_PRIVATE_KEY`, `WINDSCRIBE_PRESHARED_KEY`, `WINDSCRIBE_ADDRESS`, `WINDSCRIBE_COUNTRY`, `WINDSCRIBE_PORT`, `WINDSCRIBE_FREE_ONLY` | Windscribe's app server list `assets.windscribe.com/serverlist/mob-v2/…` (live test); DNS from Windscribe's open-source desktop client; WireGuard IP and ports from gluetun |
| AzireVPN | Built-in | `PrivateKey` + `Address` from a downloaded WireGuard config | `AZIREVPN_PRIVATE_KEY`, `AZIREVPN_ADDRESS`, `AZIREVPN_COUNTRY` | Documented public API `api.azirevpn.com/v3/locations` (live test); DNS from AzireVPN's API docs; port 51820 from vopono |
| Mozilla VPN | Unsupported | — | — | No config download, and its server API needs a Firefox Account login (`vpn.mozilla.org/api/v1/vpn/servers` returns 401, checked). It runs on Mullvad's servers, but whether a Mozilla device key works with the Mullvad provider is **unverified** |
| Malwarebytes VPN | Unsupported | — | — | App only. No manual WireGuard config found (**unverified**) |
| hide.me | Unsupported | — | — | Exchanges WireGuard keys per connection over its own HTTPS API with an access token ([hide.client.linux](https://github.com/eventure/hide.client.linux)). Not implemented |
| AirVPN | Built-in | `PrivateKey` + `PresharedKey` + `Address` from the Config Generator | `AIRVPN_PRIVATE_KEY`, `AIRVPN_PRESHARED_KEY`, `AIRVPN_ADDRESS`, `AIRVPN_COUNTRY`, `AIRVPN_PORT` | Public API `airvpn.org/api/status/` (live test); server key and entry IP from gluetun; DNS, MTU and port from AirVPN's forum how-to |
| cryptostorm | Config file | Configs from <https://cryptostorm.is/wireguard> (paste your token, generate, download) | `--wg-config cryptostorm=DIR` | cryptostorm's pages. Keys are removed when the token expires |
| OVPN | Built-in | `PrivateKey` + `Address` from a downloaded OVPN WireGuard config | `OVPN_PRIVATE_KEY`, `OVPN_ADDRESS`, `OVPN_COUNTRY` | Public API `ovpn.com/v2/api/client/entry` (live test). DNS, MTU, and the key working on every server are **partly unverified** (see below) |
| RiseupVPN | Unsupported | — | — | No WireGuard (OpenVPN) |
| Amnezia VPN | Config file (self-hosted, plain WireGuard only) | Export a config from your own server set to the plain WireGuard protocol | `--wg-config amnezia=FILE` | Amnezia's own service and AmneziaWG change the protocol and are incompatible |
| NymVPN | Unsupported | — | — | Mixnet. Its WireGuard mode goes through Nym gateways authenticated with zk-nym credentials; no static configs |
| Orbot | Unsupported | — | — | Tor |
| PIA | Built-in | PIA username (`p1234567`) and password | `PIA_USER`, `PIA_PASS`, `PIA_COUNTRY`, `PIA_PORT_FORWARD_ONLY` | PIA's official [manual-connections](https://github.com/pia-foss/manual-connections) scripts: public server list (live test); the `:1337/addKey` TLS API pinned to PIA's CA (live test with an invalid token, refused as expected). The login step itself is **unverified** without an account |
| Surfshark | Built-in | Private key from Manual setup → WireGuard (+ `Address`, default `10.14.0.2`) | `SURFSHARK_PRIVATE_KEY`, `SURFSHARK_ADDRESS`, `SURFSHARK_COUNTRY` | Public API `api.surfshark.com/v4/server/clusters/generic` (live test); address, DNS and port from Surfshark's OpenWRT guide |
| NordVPN | Built-in | An access token, or the NordLynx private key | `NORDVPN_TOKEN` or `NORDVPN_PRIVATE_KEY`, `NORDVPN_ADDRESS`, `NORDVPN_COUNTRY`, `NORDVPN_P2P` | Public API `api.nordvpn.com/v1/servers` (live test); token→key API, address and DNS from the open-source NordVPN-WireGuard-Config-Generator and gluetun |
| TunnelBear | Unsupported | — | — | WireGuard only inside its apps (**unverified**) |
| Apple Private Relay | Unsupported | — | — | MASQUE/QUIC proxy on Apple devices only |
| Tailscale | Unsupported | — | — | A mesh network whose keys are managed by Tailscale's control plane, not a VPN exit service |
| VyprVPN | Unsupported | — | — | No manual WireGuard config found (**unverified**) |
| CyberGhost | Unsupported | — | — | Manual setup is OpenVPN; CyberGhost said in 2021–22 that manual WireGuard was not available (**unverified** since then) |
| ExpressVPN | Unsupported | — | — | Lightway/OpenVPN; manual configs are OpenVPN (**unverified**) |
| IPVanish | Config file | WireGuard config from your account ("Generate Configuration") | `--wg-config ipvanish=DIR` | Only a router vendor's FAQ quoting IPVanish (**unverified**) |
| TorGuard | Config file | Configs from TorGuard's config generator | `--wg-config torguard=DIR` | TorGuard's WireGuard guide, which says configs expire after 12–24 h and must be regenerated |
| PureVPN | Config file | Member Area → Manual Configuration → WireGuard | `--wg-config purevpn=DIR` | PureVPN help center. Configs must be activated within a short window (15 min to 24 h) or they expire |
| Shock VPN | Unsupported | — | — | No manual WireGuard config found (**unverified**) |
| StrongVPN | Config file | WireGuard config generator in the customer area | `--wg-config strongvpn=DIR` | Only a router vendor's FAQ (**unverified**) |
| SlickVPN | Unsupported | — | — | No WireGuard |
| HideMyAss | Unsupported | — | — | No manual WireGuard config found (**unverified**) |
| Bytz VPN | Unsupported | — | — | No WireGuard |
| AdGuard VPN | Unsupported | — | — | Proprietary protocol |
| Librem Tunnel | Unsupported | — | — | OpenVPN; no WireGuard listed |
| AstrillVPN | Unsupported | — | — | WireGuard inside its app only (**unverified**) |
| Urnetwork | Unsupported | — | — | Its own decentralised protocol |
| Opera VPN | Unsupported | — | — | No WireGuard |
| VP.net | Unsupported | — | — | App only (**unverified**) |
| OysterVPN | Unsupported | — | — | No manual WireGuard config found (**unverified**) |
| CactusVPN | Unsupported | — | — | No manual WireGuard config found (**unverified**) |
| PrivateVPN | Config file | WireGuard config download from the control panel | `--wg-config privatevpn=DIR` | Only third-party router guides (**unverified**) |
| Xeovo VPN | Config file | WireGuard generator on Xeovo's hub (a zip of one config per location) | `--wg-config xeovo=DIR` | Xeovo's own setup guides |
| PrivadoVPN | Config file | Dashboard → Manual Configuration → WireGuard | `--wg-config privado=DIR` | PrivadoVPN knowledge base (article 1130) |
| MEGA VPN | Unsupported | — | — | App only (**unverified**) |
| Bitdefender VPN | Unsupported | — | — | App only (**unverified**) |
| VPN Unlimited | Config file | KeepSolid User Office → VPN Unlimited → Manage → Manual Configurations (uses one device slot) | `--wg-config vpnunlimited=DIR` | KeepSolid's WireGuard manuals |
| DuckDuckGo VPN | Unsupported | — | — | WireGuard inside DuckDuckGo's apps only (**unverified**) |
| HideIPVPN | Unsupported | — | — | No WireGuard |
| Cypher VPN | Unsupported | — | — | No manual WireGuard config found (**unverified**) |
| Cloudflare WARP | Config file | A profile made with [wgcf](https://github.com/ViRb3/wgcf); no account needed | `--wg-config warp=wgcf-profile.conf` | wgcf source. Built-in registration was not added (see below) |
| StarVPN | Unsupported | — | — | No manual WireGuard config found (**unverified**) |
| Secria VPN | Unsupported | — | — | No manual WireGuard config found (**unverified**) |
| Mysterium VPN | Unsupported | — | — | A decentralised node network with per-session payment; no static configs |
| Geph | Unsupported | — | — | Its own obfuscated protocol |
| IceVPN | Unsupported | — | — | No manual WireGuard config found (**unverified**) |
| CometVPN | Unsupported | — | — | No manual WireGuard config found (**unverified**) |
| MeerGuard VPN | Unsupported | — | — | No WireGuard |
| Le VPN | Unsupported | — | — | No manual WireGuard config found (**unverified**) |
| Stellar VPN | Unsupported | — | — | No manual WireGuard config found (**unverified**) |

Totals: 10 built-in, 11 config file, 39 unsupported.

**"Unsupported (unverified)"** means we found no documented way to get a
standard WireGuard config. If your account does offer one (a `.conf` file with
`[Interface]` and a single `[Peer]`), `--wg-config` will use it.

**Configs that expire** (TorGuard, PureVPN, cryptostorm when the token ends)
work only until the provider removes the key. After that the tunnel's
handshake fails and cloak skips that server.

## Built-in providers

Every option is a flag (shown in `--help` under "VPN") and an environment
variable. Country filters take ISO 3166 codes, comma-separated (`CH,SE`; `UK`
also works for `GB`). Several providers can be configured at once; use
`--strategy provider-weighted` and `--provider-weight mullvad=2,ivpn=1` to
balance them. `--list-endpoints` prints what would be used, without
connecting.

Keep keys out of your shell history: put the variables in an env file that only
you can read.

### Mullvad

1. Log in at <https://mullvad.net/en/account> and open the **WireGuard
   configuration** generator (<https://mullvad.net/en/account/wireguard-config>).
2. Generate a key (this uses one of your account's device slots), pick any
   server, and download the config.
3. From the file's `[Interface]`, copy:
   - `PrivateKey` → `MULLVAD_PRIVATE_KEY`
   - `Address` (e.g. `10.64.12.34/32,fc00:bbbb:bbbb:bb01::1:c22/128`; paste it
     whole) → `MULLVAD_ADDRESS`

That key works on every Mullvad WireGuard server. The server list comes from
`https://api.mullvad.net/www/relays/wireguard/`. Inactive servers are skipped,
and DNS is Mullvad's in-tunnel resolver `10.64.0.1`.

Options:

- `MULLVAD_COUNTRY=SE,CH` filters servers.
- `MULLVAD_PORT` sets the UDP port: 51820 (the default), 53, 123, or most ports
  from 4000 to 60000 (`wireguard.port_ranges` in Mullvad's app API).
- `CLOAK_OBFUSCATE=tcp` (`--obfuscate tcp`) carries WireGuard over TCP to
  port 443 of the same servers, with Mullvad's udp-over-tcp; `port` uses UDP
  port 53. See [Networks that block VPNs](system-vpn.md#networks-that-block-vpns).
- `MULLVAD_OWNED_ONLY=1` uses only servers Mullvad owns.
- `MULLVAD_MULTIHOP=1` with `MULLVAD_ENTRY_COUNTRY=SE` enters at a server in
  SE and exits from one in another country (`MULLVAD_COUNTRY` filters the
  exits). This follows Mullvad's guide: the tunnel goes to the entry server's
  IP on the exit server's multihop port, with the exit server's public key.
  The entry country is required, because pairing every server with every
  other would make hundreds of thousands of endpoints.

### NordVPN

NordLynx gives every account one private key that works on every server, and
everyone uses the in-tunnel address `10.5.0.2`. Pick one of:

- **Access token (simplest):** in Nord Account go to NordVPN → **Access
  tokens** (<https://my.nordaccount.com/dashboard/nordvpn/access-tokens/>) and
  create a token. Set `NORDVPN_TOKEN`. Each time it starts, cloak fetches your
  private key from `https://api.nordvpn.com/v1/users/services/credentials`
  (basic auth, user `token`; the field is `nordlynx_private_key`).
- **Private key:** download any WireGuard config from Nord Account's manual
  configuration page and copy its `PrivateKey` into `NORDVPN_PRIVATE_KEY`. Or
  fetch it once yourself:
  `curl -u 'token:<access token>' https://api.nordvpn.com/v1/users/services/credentials`.

`NORDVPN_ADDRESS` defaults to `10.5.0.2`; change it only if your config's
`Address` differs. By default only NordVPN's "standard" servers are used.
Set `NORDVPN_P2P=1` for P2P servers instead. Dedicated-IP servers are left
out, because they need a separate subscription. DNS is `103.86.96.100` and
the port is 51820. The server list is the public `api.nordvpn.com/v1/servers`
(about 6,000 WireGuard servers).

### Surfshark

1. Log in to Surfshark and go to **VPN → Manual setup**, pick a device, then
   **WireGuard**.
2. Choose **I don't have a key pair**, name it, and **Generate a new
   keypair**. Copy the **private key** → `SURFSHARK_PRIVATE_KEY`.
3. Optional: download any location's config and check its `Address`. If it is
   not `10.14.0.2/16`, set `SURFSHARK_ADDRESS` to it.

The key and address work on every Surfshark server. Servers come from
Surfshark's public API, which lists hostnames; these are resolved with your
normal DNS when cloak starts (by the system VPN, with its own lookups of
its direct DNS servers, around its kill switch). Port 51820; DNS `162.252.172.57` (from
Surfshark's OpenWRT guide). `SURFSHARK_COUNTRY` filters. Surfshark's
"double VPN" list is empty in the public API, so multi-hop is not offered.

### Windscribe

1. Log in and open the WireGuard config generator,
   <https://windscribe.com/getconfig/wireguard>. Generate a config for any
   location.
2. From the file, copy:
   - `[Interface] PrivateKey` → `WINDSCRIBE_PRIVATE_KEY`
   - `[Interface] Address` → `WINDSCRIBE_ADDRESS`
   - `[Peer] PresharedKey` → `WINDSCRIBE_PRESHARED_KEY` (required)

These belong to your account, not the location, so they work on every
Windscribe server. Options:

- `WINDSCRIBE_COUNTRY` filters servers.
- `WINDSCRIBE_PORT` is one of 53, 80, 123, 443 (default), 1194 or 65142.
- `WINDSCRIBE_FREE_ONLY=1` uses Windscribe's free-plan server list.

DNS is `10.255.255.1`, as Windscribe's own desktop client sets it.

**Unverified:** that a free account can use WireGuard through the generator.
The free server list does include WireGuard keys.

### AirVPN

1. In the AirVPN **Client Area** open the **Config Generator**, choose
   **WireGuard**, select any server, and generate.
2. From the config, copy:
   - `[Interface] PrivateKey` → `AIRVPN_PRIVATE_KEY`
   - `[Interface] Address` (the IPv4, and optionally the IPv6) → `AIRVPN_ADDRESS`
   - `[Peer] PresharedKey` → `AIRVPN_PRESHARED_KEY` (required)

These are per device, so they work on every server. Servers come from
`https://airvpn.org/api/status/`; WireGuard is reached on each server's first
entry IP. Options:

- `AIRVPN_PORT` is 1637 (the default) or 47107.
- `AIRVPN_COUNTRY` filters servers.

MTU 1320, keepalive 15 and DNS `10.128.0.1` match AirVPN's generated configs.
All AirVPN servers share one WireGuard public key. We took that key from
gluetun, which hardcodes it; if your generated config's `[Peer] PublicKey`
differs, please report it.

### OVPN

1. Log in at ovpn.com and download a **WireGuard** configuration for any
   server. The configuration generator makes a key for you, or takes your
   public key.
2. Copy `[Interface] PrivateKey` → `OVPN_PRIVATE_KEY` and `Address` →
   `OVPN_ADDRESS`.

Servers come from OVPN's public `https://www.ovpn.com/v2/api/client/entry`:
each server's `public_key`, on UDP port 9929. `OVPN_COUNTRY` filters.

**Partly unverified:**

- That the key works on every server. OVPN registers keys and their address
  on your account, not per server, so it should.
- DNS `192.165.9.158`: its reverse DNS is `dns02.prd.tallberg.ovpn.com`, but it
  is not from an OVPN config.
- MTU 1320 comes from a third-party integration.

The API also lists a `public_key_ipv4` per server (for the public-IPv4 add-on)
and multi-hop ports. Neither is used, because we found no documentation of
how they work with WireGuard.

### AzireVPN

1. Log in and download a WireGuard config at
   <https://www.azirevpn.com/cfg/wireguard> (any location).
2. Copy `PrivateKey` → `AZIREVPN_PRIVATE_KEY` and `Address` →
   `AZIREVPN_ADDRESS`.

You can also create a device with AzireVPN's API (`POST
https://api.azirevpn.com/v3/ips` with your token and a public key). Then use
the returned `ipv4_address`, and keep the private key you made.

A device's address and keys work at every location. Locations come from the
documented, public `https://api.azirevpn.com/v3/locations`. Each location is a
hostname pool, resolved when cloak starts (as for Surfshark), on port 51820. DNS is `10.0.0.1`.
`AZIREVPN_COUNTRY` filters.

### Private Internet Access (PIA)

Set `PIA_USER` (your `p1234567` username) and `PIA_PASS`. PIA has no static
WireGuard configs: each key is registered on one server. So each time it
starts, cloak follows PIA's official manual-connections scripts:

1. Exchange the username and password for a token at
   `https://www.privateinternetaccess.com/api/client/v2/token`.
2. Download the public server list
   (`https://serverlist.piaservers.net/vpninfo/servers/v6`).
3. For one WireGuard server in each selected region, generate a new key pair
   and register it at `https://<server>:1337/addKey`. The certificate is
   checked against PIA's own CA, which is bundled. The reply gives the
   server's key and port and your in-tunnel address and DNS.

That is one registration per region, about 200 without a filter. Use
`PIA_COUNTRY=DE,NL` to keep it small. The login and registrations go
directly from your address each time (they're never cached; PIA knows you
as its customer anyway), unless PIA is the exit of a multihop route
(`--entry` another provider), when they go through the entry tunnel. The
same goes for NordVPN's credentials fetched with `NORDVPN_TOKEN`. `PIA_PORT_FORWARD_ONLY=1` keeps only
regions that support port forwarding. Regions whose server does not answer
are skipped with a warning.

**Unverified:** the login step (we have no account). The server list, and
reaching the key API over TLS with PIA's CA, were checked live; an invalid
token is refused with "Login failed!".

### IVPN

1. Log in at <https://www.ivpn.net/> and open **Account → WireGuard**.
2. Use the **WireGuard configuration file generator**: generate a key there,
   or add your own public key. Then download a config (any server).
3. Copy three values from the config's `[Interface]` section:

```sh
# ~/.config/cloak/ivpn.env
IVPN_PRIVATE_KEY   = <PrivateKey>
IVPN_PRESHARED_KEY = <PresharedKey>
IVPN_ADDRESS       = <Address, without the /32>
```

The preshared key is required. IVPN's servers pair every key with a
preshared key, and without it the handshake fails ("the server answered the
handshake but its reply did not verify").

**Post-quantum preshared key.** IVPN documents how to make the preshared
key with post-quantum KEMs when you set WireGuard up by hand: you generate
Kyber1024 and Classic-McEliece-348864 key pairs (with liboqs), register the
public keys with IVPN's WireGuard config generator, and the preshared key
it returns is SHA-256 of the two shared secrets joined
([IVPN's guide](https://www.ivpn.net/knowledgebase/general/quantum-resistant-wireguard-config/)).
cloak doesn't automate this, but a key made that way works as
`IVPN_PRESHARED_KEY` like any other, and then protects cloak's IVPN tunnels
against a future quantum computer too. (cloak's own `--quantum-resistant`
is Mullvad's in-tunnel exchange; see
[security.md](security.md#post-quantum-tunnels).)

One key works on every IVPN server; cloak downloads IVPN's public server
list itself. Options:

```sh
IVPN_MULTIHOP = 1          # route through two servers in different countries
IVPN_ENTRY_COUNTRY = US    # ...entering in these countries
IVPN_COUNTRY = CH          # only these (exit) countries
IVPN_PORT = 443            # UDP port: 53, 80, 443, 2049 (default), ...
```

With multi-hop, cloak builds every possible entry → exit pair across
countries: about 7,000 routes, each a separate endpoint.
`CLOAK_OBFUSCATE=port` uses UDP port 443.

### Proton VPN

1. Go to <https://account.protonvpn.com/downloads> → **WireGuard
   configuration**.
2. Create a config for any server: the key in it works on all of them.
3. Copy the `PrivateKey`:

```sh
# ~/.config/cloak/proton.env
PROTON_PRIVATE_KEY = <PrivateKey>
PROTON_ADDRESS     = 10.2.0.2      # the config's Address; almost always this
```

The same key works on every Proton server, so cloak builds endpoints for
all of them from a server list. That list comes from the
community-maintained [gluetun-servers](https://github.com/qdm12/gluetun-servers)
project, because Proton's own API needs a login. If you'd rather use only
configs you downloaded, set `PROTON_CONFIG_DIR` to a directory of `.conf`
files instead. Options:

```sh
PROTON_SECURE_CORE = 1   # enter via Switzerland/Iceland/Sweden, exit elsewhere
PROTON_COUNTRY = SE      # only these exit countries
PROTON_FREE_ONLY = 1     # only free-plan servers
```

## Config-file providers

Download the configs, put them in a directory, and pass it with a label:

```sh
cloak-curl --wg-config privado=~/vpn/privado/ --wg-config torguard=~/vpn/tg/ https://example.com
```

The label becomes the provider name used in logs, `--list-endpoints` and
`--provider-weight`. Without a label, endpoints are called `wireguard`. Every
`.conf` file in the directory is one server. Each must have exactly one
`[Peer]`, and a `DNS` line, which cloak needs to resolve host names inside
the tunnel. Countries are not known for config files, so country filters do
not apply to them.

### Cloudflare WARP

WARP's free tier needs no account. Make a profile with
[wgcf](https://github.com/ViRb3/wgcf), then use it:

```sh
wgcf register     # creates wgcf-account.toml (accepts Cloudflare's terms)
wgcf generate     # writes wgcf-profile.conf
cloak-curl --wg-config warp=wgcf-profile.conf https://example.com
```

The profile is a single endpoint (Cloudflare's anycast
`engage.cloudflareclient.com:2408`), with DNS `1.1.1.1` and MTU 1280.

cloak does not register with WARP itself. Cloudflare's registration API
(`https://api.cloudflareclient.com/<version>/reg`) rejects clients whose TLS
handshake does not look like the Android app (HTTP 429). wgcf works around
that with a pinned uTLS fingerprint (wgcf issue #626), and reqwest cannot
reproduce it.
