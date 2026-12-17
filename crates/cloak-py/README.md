# cloak-rs

Send Python's HTTP traffic through rotating VPN tunnels.

`cloak` loads every server of your VPN providers and sends each new connection
through the next one: round robin, random, weighted by provider, and more.
The tunnels are userspace WireGuard compiled from Rust, so there's no root, no
system VPN, nothing else on the machine is affected, and traffic never falls
back to your real connection.

Built-in providers: IVPN (including multi-hop), Proton VPN (including Secure
Core), Mullvad, NordVPN, Surfshark, Windscribe, AirVPN, OVPN, AzireVPN and
Private Internet Access, plus any WireGuard config file.

```sh
pip install cloak-rs
```

Pre-built wheels cover Linux, macOS and Windows on Python 3.9 and newer.

## Credentials

Put your VPN credentials in `~/.config/cloak/*.env` (`chmod 600` them):

```sh
# ~/.config/cloak/proton.env
PROTON_PRIVATE_KEY = <PrivateKey from a Proton WireGuard config>
```

The same files serve the `cloak-curl` and `cloak-tunnel` command line tools.
See the [main README](https://github.com/super-msv/cloak-rs#setting-up-credentials)
for each provider's setup. Environment variables and keyword arguments work
too.

## Requests

```python
import cloak

vpn = cloak.Pool()                       # every configured provider
r = vpn.get("https://ipinfo.io/json")    # each request: a new VPN endpoint
r.raise_for_status()
print(r.json()["country"])

vpn.post("https://httpbin.org/post", json={"hello": "world"})
vpn.get("https://example.com/search", params={"q": "vpn"}, headers={"Accept": "text/html"}, timeout=30)
```

Responses have `status_code`, `ok`, `reason`, `url`, `headers`, `content`,
`text`, `json()` and `raise_for_status()`. Redirects are followed.

### asyncio

```python
responses = await asyncio.gather(*(vpn.aget(url) for url in urls))
```

`arequest`, `aget` and `apost` run the request in Rust without holding the
GIL, so many can be in flight at once.

## Any other library: a local proxy

```python
with vpn.proxy() as url:   # socks5h://user:pass@127.0.0.1:port
    requests.get("https://example.com", proxies={"http": url, "https": url})   # pip install "requests[socks]"
    httpx.get("https://example.com", proxy=url)                                # pip install "httpx[socks]"
```

The proxy only listens on localhost and has random credentials. Host names are
resolved inside the VPN.

## Options

`Pool()` takes the same options as the command line tools, with `-` written as
`_`:

```python
cloak.Pool(
    country=["ch", "se"],          # only servers exiting in these countries
    strategy="random",             # round-robin (default), sequential, random, provider-weighted
    provider_weight={"ivpn": 2, "proton": 1},   # with strategy="provider-weighted"
    sticky=600,                    # keep each host on one endpoint for 10 minutes
    ivpn_multihop=True,            # any provider option, e.g. proton_secure_core=True
    wg_config=["warp=./wgcf-profile.conf"],      # extra WireGuard config files
)
```

Also: `reuse_connections=True` keeps connections open between requests
(faster, but consecutive requests to a host then share an endpoint),
`user_agent=...`, and `load_env_files=False`. `pool.endpoints` lists the
servers in the pool.

## Errors

cloak tells the VPN failing apart from the destination failing. A broken VPN
server is benched and the request retried elsewhere. Only if no tunnel works
does `VpnError` reach you.

| Exception | Meaning |
|---|---|
| `cloak.VpnError` | No working VPN tunnel could be established |
| `cloak.NameNotFound` | The host name doesn't exist |
| `cloak.ConnectionRefused` | The destination refused the connection |
| `cloak.DestinationTimeout` | The destination didn't answer, over a working tunnel |
| `cloak.Timeout` | The request exceeded its `timeout` |
| `cloak.HTTPError` | From `raise_for_status()` on a 4xx/5xx |
| `cloak.ConfigError` | Missing or invalid options |

All are subclasses of `cloak.CloakError`. The last three of the destination
errors share `cloak.DestinationError`.

## Limitations

TCP only: no HTTP/3, WebRTC or other UDP, except DNS. A VPN hides your IP
address, not your identity. Cookies, logins and fingerprints still identify you.

MIT licensed.
