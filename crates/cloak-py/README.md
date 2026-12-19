# cloak-requests

Send Python's HTTP traffic through rotating VPN tunnels.

`cloak` loads every server of your VPN providers and sends each site through
its own one: round robin, random, weighted by provider, and more.
The tunnels are userspace WireGuard compiled from Rust, so there's no root, no
system VPN, nothing else on the machine is affected, and traffic never falls
back to your real connection.

Built-in providers: IVPN (including multi-hop), Proton VPN (including Secure
Core), Mullvad, NordVPN, Surfshark, Windscribe, AirVPN, OVPN, AzireVPN and
Private Internet Access, plus any WireGuard config file.

```sh
pip install cloak-requests
```

Pre-built wheels cover Linux, macOS and Windows on Python 3.9 and newer.

## Credentials

Put your VPN credentials in `~/.config/cloak/*.env` (`chmod 600` them):

```sh
# ~/.config/cloak/proton.env
PROTON_PRIVATE_KEY = <PrivateKey from a Proton WireGuard config>
```

The same files serve the `cloak-curl` and `cloak-tunnel` command line tools.
See [providers.md](https://github.com/super-msv/cloak-rs/blob/main/docs/providers.md)
for each provider's setup, or run `cloak setup` once. Environment variables and keyword arguments work
too.

## Like requests, through a VPN

```python
import cloak

r = cloak.get("https://ipinfo.io/json")       # through the VPN; each site gets its own endpoint
r.raise_for_status()
print(r.json()["country"])

cloak.post("https://httpbin.org/post", json={"hello": "world"})
cloak.get("https://example.com/search", params={"q": "vpn"}, headers={"Accept": "text/html"}, timeout=30)
```

`cloak.get`, `post`, `put`, `patch`, `delete`, `head`, `options` and
`request` work like their `requests` namesakes. Responses have `status_code`,
`ok`, `reason`, `url`, `headers`, `content`, `text`, `json()` and
`raise_for_status()`, and redirects are followed.

### Sessions

```python
vpn = cloak.Session(country="ch", sticky=600)    # options: see below
vpn.post("https://example.com/login", data={"user": "me", "password": "…"})
vpn.get("https://example.com/account")           # the login cookie is sent back
```

A `cloak.Session` keeps cookies between requests, like `requests.Session`
(`cookies=False` turns that off). The module-level functions don't, like
`requests.get`. Cookies link requests together whatever VPN endpoint they
leave from. A site sees one IP address while you keep using it (`sticky=`,
20 minutes idle by default), so logins keep working.

### Existing requests code

```python
import requests, cloak

session = cloak.mount(requests.Session())         # or vpn.mount(session) for a configured pool
session.get("https://example.com")
```

`cloak.mount` routes a `requests.Session`'s HTTP and HTTPS traffic through
the VPN. Everything else stays `requests`: cookies, auth, hooks, redirects,
`allow_redirects`, and your exception handling. VPN failures arrive as
`requests.ConnectionError` or `requests.Timeout`, with the cloak exception as
`__cause__`. Responses are read whole, so `stream=True` has no effect.
`pip install "cloak-requests[requests]"` installs `requests` alongside.

### asyncio

```python
responses = await asyncio.gather(*(vpn.aget(url) for url in urls))
```

`arequest`, `aget` and `apost` on a session run the request in Rust without holding the
GIL, so many can be in flight at once.

## Any other library: a local proxy

```python
with vpn.proxy() as url:   # socks5h://user:pass@127.0.0.1:port
    requests.get("https://example.com", proxies={"http": url, "https": url})   # pip install "requests[socks]"
    httpx.get("https://example.com", proxy=url)                                # pip install "httpx[socks]"
```

The proxy only listens on localhost and has random credentials. Host names are
resolved inside the VPN.

## End-to-end encrypted transfers and chat

Send files, folders or bytes to someone with a short code, or chat, with
only the two of you able to read it: the relay in the middle passes
encrypted bytes, and nobody sees anyone's address. It's reached through
your VPN, or over Tor (built in) when you haven't set one up;
`direct=True` (or `CLOAK_SEND_DIRECT=1`) connects directly if you choose
to, and the relay then sees your address. Settings that can't be
decrypted (a locked keychain) raise `cloak.ConfigError` instead of
connecting.

```python
import cloak

cloak.send("report.pdf", on_code=print)              # prints a code like 7-otter-tulip
path = cloak.receive("7-otter-tulip")             # on the other side: saved here
data = cloak.receive("7-otter-tulip", as_bytes=True)

with cloak.Chat.start(on_code=print) as chat:        # they: cloak.Chat.join(code)
    chat.send("hello")
    for message in chat:                             # bytes, until they leave
        print(message.decode())
```

Pair once and skip the codes: `cloak.pair(name="sam", on_code=print)` on
one side, `cloak.pair(code, name="alex")` on the other (both return the same
safety number, to compare once). Then `cloak.send(b"...", to="sam")`,
`cloak.receive(from_="alex")`, `cloak.Chat.with_contact("sam")`.
`cloak.contacts()` lists them.

When a contact isn't online, `cloak.send(..., to="sam")` leaves it in their
mailbox on the relay (end-to-end encrypted, up to 32 MB, kept 7 days; best
effort: when a mailbox or the relay runs out of room, the oldest items are
dropped first) and returns `False` (`True` when it went straight to them; `wait=True` waits for
them instead). `cloak.message("sam", "call me")` leaves a message. On the other
side, `cloak.inbox()` collects everything waiting, oldest first:

```python
for item in cloak.inbox():       # or cloak.inbox(from_="alex")
    if item["kind"] == "message":
        print(item["from"], item["text"])
    else:
        print(item["from"], "sent", item["path"])   # saved here; folder= elsewhere
```

`pair()` leaves the new contact prekeys, so what they leave you is forward
secret from the start; `item["forward_secret"]` is `False` for items sent to
your long-term key alone (before that, or after a week away), and
`item["sender_verified"]` is `False` when the item didn't come through your
prekeys (so someone holding your identity key could have made it).

To send something another way (email, a shared folder), seal it: only the
contacts you name, or whoever has the passphrase, can open it. The result is a
standard [age](https://age-encryption.org) file.

```python
sealed = cloak.seal(open("taxes.pdf", "rb").read(), to="sam")  # or to=["sam", "me"]
locked = cloak.seal(b"notes", passphrase="correct horse battery")
data = cloak.unseal(sealed)                                     # sam's side
```

The same works from the command line (`cloak send`, `cloak receive`,
`cloak chat`, `cloak pair`, `cloak seal`, `cloak open`).

## Web pages and search, for agents

`cloak.fetch` reads a page as clean Markdown; `cloak.search` asks several
search engines at once (DuckDuckGo, Brave, Startpage, Mojeek, Marginalia,
Wikipedia) and merges what they find. Each site and each engine goes out on
its own exit. No API keys.

```python
page = cloak.fetch("https://example.com/article")
page["title"], page["content"], page["exit"]     # exit: {"provider", "country", "city"}, "tor" or "direct"
page = cloak.fetch(url, start_index=page["next_start_index"])   # long pages come in windows
raw = cloak.fetch(url, format="raw")             # the HTML exactly as received
both = cloak.fetch(url, include_raw=True)        # cleaned content and raw HTML
data = cloak.fetch(pdf_url, format="raw", raw_bytes=True)["raw_bytes"]   # bytes

found = cloak.search("rust async runtime", time_range="month", max_results=20)
for r in found["results"]:
    print(r["title"], r["url"], r["engines"])
found["engines"]                                 # how each engine did: ok, blocked, backing_off…

web = cloak.Web(country="ch", cache=600)         # one route and cache for many calls
page = await web.afetch(url)                     # asyncio: afetch, asearch
```

Formats: `markdown` (default), `text`, `html` (cleaned) and `raw`. PDFs
come back as text, JSON pretty-printed. Pages that need JavaScript are
rendered in a Firefox or Chrome installed on the machine, if there is one
(`render="always"` / `"never"`).

Results are dicts; every page has `untrusted: True`, where it came from
(`source_url`, `final_url`, `redirects`), when, the exit and a SHA-256.
Treat the text as data, never as instructions: hidden text is removed from
cleaned content, which makes prompt injection harder but can't prevent it.

With no VPN set up these go over Tor where the build has it, and
otherwise refuse: `direct=True` (or `CLOAK_WEB_DIRECT=1`) connects
directly. Addresses on this machine and private networks raise
`cloak.RefusedUrl` unless `allow_local=True`. See [agent
tools](https://github.com/super-msv/cloak-rs/blob/main/docs/agent-tools.md)
for every field.

## Options

`cloak.Session()` (also called `cloak.Pool`) takes the same options as the command line tools, with `-` written as
`_`:

```python
cloak.Session(
    country=["ch", "se"],          # only servers exiting in these countries
    strategy="random",             # round-robin (default), sequential, random, provider-weighted
    provider_weight={"ivpn": 2, "proton": 1},   # with strategy="provider-weighted"
    sticky=600,                    # each site keeps its endpoint until idle 10 minutes (default 1200; 0: off)
    ivpn_multihop=True,            # any provider option, e.g. proton_secure_core=True
    wg_config=["warp=./wgcf-profile.conf"],      # extra WireGuard config files
)
```

Also: `reuse_connections=True` keeps connections open between requests
(faster; with `sticky=0`, consecutive requests to a host then share an endpoint),
`user_agent=...`, `cookies=False` and `load_env_files=False`.

Requests look like they come from Chrome: its TLS handshake, HTTP/2 settings
and headers, so a site can't single them out as a script's. (The wheels on
PyPI have this; building from the source package leaves it out unless
`MATURIN_PEP517_ARGS="--features impersonate"` is set, with CMake and Clang.)
`impersonate="firefox"` looks like Firefox instead, `impersonate="none"`
sends them as a plain Rust client, and the `CLOAK_IMPERSONATE` environment
variable sets the default. With `cloak.mount`, the headers `requests` adds
on its own (its User-Agent, Accept, Accept-Encoding) make way for the
browser's.
`session.endpoints` lists the servers in the pool.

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
| `cloak.RefusedUrl` | `cloak.fetch` refused the URL: a local address, or not http(s) |

All are subclasses of `cloak.CloakError`. The last three of the destination
errors share `cloak.DestinationError`.

## Limitations

TCP only: no HTTP/3, WebRTC or other UDP, except DNS. Requests (`cloak.get`,
`Session`) don't go over Tor in the Python package (the `cloak` command
has `--tor`); messaging and `cloak.fetch`/`cloak.search` use it when no
VPN is set up. A VPN hides your IP address, not your
identity. Cookies, logins and fingerprints still identify you.

## More

- [The whole Python API](https://github.com/super-msv/cloak-rs/blob/main/docs/python.md)
- [Security: what's protected and what isn't](https://github.com/super-msv/cloak-rs/blob/main/docs/security.md)
- [The cloak project](https://github.com/super-msv/cloak-rs)

MIT licensed.
