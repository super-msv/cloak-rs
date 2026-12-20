# Python: `cloak-requests`

```sh
pip install cloak-requests
```

```python
import cloak
```

Pre-built wheels cover Linux, macOS and Windows, Python 3.9 and newer. The
Rust core is compiled in: there's no root, no system VPN, and nothing else
on the machine is affected. The wheels include browser impersonation
([below](#looking-like-a-browser)).

This page lists the whole API. The package's own
[README](../crates/cloak-py/README.md) is a shorter tour.

- [Setting up](#setting-up)
- [Requests](#requests)
- [Pool and Session](#pool-and-session)
- [Response](#response)
- [mount: existing requests code](#mount-existing-requests-code)
- [Proxy: any other library](#proxy-any-other-library)
- [asyncio](#asyncio)
- [Errors](#errors)
- [End to end encrypted](#end-to-end-encrypted)
- [Web pages and search](#web-pages-and-search)
- [Agents](#agents)
- [What's not in Python](#whats-not-in-python)

## Setting up

The VPN credentials come from the same places as for the command line
tools, in this order: keyword arguments, environment variables, then
`~/.config/cloak/*.env` ([configuration.md](configuration.md)). Run
`cloak setup` once, or write the file yourself:

```sh
# ~/.config/cloak/proton.env
PROTON_PRIVATE_KEY = <PrivateKey from a Proton WireGuard config>
```

[providers.md](providers.md) says what each provider needs.

## Requests

```python
r = cloak.get("https://ipinfo.io/json")
r.raise_for_status()
print(r.json()["country"])

cloak.post("https://httpbin.org/post", json={"hello": "world"})
cloak.get("https://example.com/search", params={"q": "vpn"},
          headers={"Accept": "text/html"}, timeout=30)
```

`cloak.request(method, url, **kwargs)`, `get`, `head`, `post`, `put`,
`patch`, `delete` and `options` work like their `requests` namesakes. They
share one default pool, built on first use from the environment and the
settings files, with `cookies=False` (like `requests.get`, nothing is
carried from one call to the next).

Keyword arguments, all optional:

| Argument | Type | Meaning |
|---|---|---|
| `params` | dict, list of pairs, or str | Added to the URL's query |
| `headers` | dict or list of pairs | Request headers |
| `data` | bytes, str or dict | The body; a dict is sent as a form (`application/x-www-form-urlencoded`) |
| `json` | any | The body as JSON (`application/json`), instead of `data` |
| `timeout` | float, seconds | The whole request; raises `cloak.Timeout` |

Redirects are followed. Responses are read whole into memory.

## Pool and Session

```python
vpn = cloak.Session(country="ch", sticky=600)
vpn.post("https://example.com/login", data={"user": "me", "password": "…"})
vpn.get("https://example.com/account")           # the login cookie is sent back
```

`cloak.Session` is another name for `cloak.Pool`. Its constructor takes
keyword arguments only:

| Argument | Default | Meaning |
|---|---|---|
| `cookies` | `True` | Keep cookies the server sets and send them back, like `requests.Session`. Cookies link your requests together, whichever endpoint they leave from |
| `reuse_connections` | `False` | Keep connections open between requests (faster; consecutive requests to a host then share a connection, and so an endpoint) |
| `user_agent` | `None` | The User-Agent to send (default: the impersonated browser's; without impersonation, Chrome on Windows's, never the package's name) |
| `impersonate` | `None` | `"chrome"`, `"firefox"` or `"none"`; `None` means `$CLOAK_IMPERSONATE`, else `"chrome"` in builds that have it |
| `load_env_files` | `True` | Read `~/.config/cloak/*.env` first. Warnings (a file others can read, …) are Python warnings |
| any VPN option | from the environment | Every option of the command line tools, `-` written `_` ([cli.md](cli.md#vpn-options)) |

VPN options as keyword arguments:

```python
cloak.Session(
    country=["ch", "se"],                     # a list, or "ch,se"
    strategy="random",                        # round-robin (default), sequential, random, provider-weighted
    provider_weight={"ivpn": 2, "proton": 1}, # with strategy="provider-weighted"
    sticky=600,                               # seconds; 0: a fresh endpoint for every connection
    provider="mullvad",
    entry="ivpn:ch",                          # multihop across providers
    obfuscate="tcp",
    ivpn_multihop=True,                       # any provider option
    proton_key="...", proton_address="10.2.0.2",
    wg_config=["warp=./wgcf-profile.conf"],   # repeated, not comma-joined
)
```

`True` becomes a bare flag; `False` and `None` are left out; lists are
joined with commas (except `wg_config`, repeated); a dict for
`provider_weight` becomes `ivpn=2,proton=1`. Bad options raise
`cloak.ConfigError` with the command line's message.

Methods and properties:

| | |
|---|---|
| `request(method, url, *, params, headers, data, json, timeout)` | Sends a request; returns a `Response` |
| `get`, `head`, `post`, `put`, `patch`, `delete`, `options` | The same with the method filled in |
| `arequest`, `aget`, `apost` | asyncio versions ([below](#asyncio)) |
| `proxy(port=0)` | Starts a local SOCKS5 proxy into the pool; returns a `Proxy` |
| `mount(session, prefixes=("http://", "https://"))` | Sends a `requests.Session` through this pool; returns it |
| `endpoints` | The endpoints in the pool: dicts with `provider`, `name`, `country`, `city` and `server` |
| `impersonate` | `"chrome"`, `"firefox"` or `"none"` |

Each site (`example.com` with its subdomains) keeps one endpoint until it's
unused for `sticky` seconds (1200 by default), and different sites get
different endpoints.

## Response

| | |
|---|---|
| `status_code`, `reason`, `ok` | The status; `ok` is `status_code < 400` |
| `url` | The final URL, after redirects |
| `headers` | A dict, keys lowercased; repeated headers joined with `", "` |
| `content` | The body, as bytes |
| `text`, `encoding` | The body decoded with the charset from `Content-Type` (default UTF-8, errors replaced) |
| `json(**kwargs)` | The body parsed as JSON |
| `raise_for_status()` | Raises `cloak.HTTPError` (with `.response`) for 4xx and 5xx; returns the response otherwise |

## mount: existing requests code

```python
import requests, cloak

session = cloak.mount(requests.Session())     # the default pool
session = vpn.mount(requests.Session())       # or a configured one
session.get("https://example.com")
```

`cloak.mount(session, pool=None, prefixes=("http://", "https://"))` routes
the session's HTTP and HTTPS through the pool. Everything else stays
`requests`: cookies, auth, hooks, redirects, `allow_redirects`.

- Responses are read whole, so `stream=True` has no effect.
- `verify`, `cert` and `proxies` passed to requests are ignored.
- A `(connect, read)` timeout tuple is added up into one timeout.
- When the pool impersonates a browser, the headers `requests` adds by
  default (its User-Agent, Accept, Accept-Encoding, Connection) are left
  out, so the browser's own go instead.
- cloak errors arrive as `requests.exceptions.ConnectionError`,
  `ConnectTimeout` (for `cloak.DestinationTimeout`) or `Timeout`, with the
  cloak exception as `__cause__`.
- `pip install "cloak-requests[requests]"` installs `requests` too.

## Proxy: any other library

```python
with vpn.proxy() as url:   # socks5h://USER:PASS@127.0.0.1:PORT
    requests.get("https://example.com", proxies={"http": url, "https": url})  # requests[socks]
    httpx.get("https://example.com", proxy=url)                               # httpx[socks]
```

`pool.proxy(port=0)` starts a SOCKS5 proxy on 127.0.0.1 (port 0: any free
one) with random credentials, so other local programs can't use it. The URL
uses `socks5h://`, so names are resolved inside the VPN. The `Proxy` object
has `url`, `closed` and `close()`; as a context manager it gives the URL
and closes on exit.

Libraries used through the proxy keep their own TLS fingerprint.

## asyncio

```python
responses = await asyncio.gather(*(vpn.aget(url) for url in urls))
```

`arequest(method, url, **kwargs)`, `aget` and `apost` run the request in a
thread; the network work happens in Rust without holding the GIL, so many
can be in flight at once.

## Errors

cloak tells the VPN failing apart from the destination failing. A broken
VPN server is benched and the request retried elsewhere (up to 5 servers);
only if no tunnel works does `VpnError` reach you.

| Exception | Parent | Meaning |
|---|---|---|
| `cloak.CloakError` | `Exception` | Base of all of them |
| `cloak.ConfigError` | `CloakError` | Missing or invalid options; also wrong passphrase or not-for-you in `unseal` |
| `cloak.VpnError` | `CloakError` | No working VPN tunnel could be established |
| `cloak.DestinationError` | `CloakError` | The destination failed, over a working tunnel |
| `cloak.NameNotFound` | `DestinationError` | The host name doesn't exist |
| `cloak.ConnectionRefused` | `DestinationError` | The destination refused the connection |
| `cloak.DestinationTimeout` | `DestinationError` | The destination didn't answer |
| `cloak.Timeout` | `CloakError` | The request exceeded its `timeout` (also `Chat.recv`) |
| `cloak.RequestError` | `CloakError` | Any other request failure (TLS, a bad URL, …) |
| `cloak.HTTPError` | `CloakError` | From `raise_for_status()`, with `.response` |
| `cloak.RefusedUrl` | `RequestError` | `cloak.fetch` refused the URL: an address on this machine or a private network, or not http(s) |
| `cloak.agents.Refused` | `CloakError` | An agent's policy, or you, said no |

### Looking like a browser

Requests look like Chrome by default: its TLS handshake, HTTP/2 settings
and headers. `impersonate="firefox"` looks like Firefox, `"none"` like a
plain Rust client, and `CLOAK_IMPERSONATE` sets the default. The PyPI
wheels have it; building from the source package leaves it out unless
`MATURIN_PEP517_ARGS="--features impersonate"` is set, which needs CMake
and Clang (and NASM on Windows).

## End to end encrypted

Send files, folders, bytes, messages and chats to someone, so only the two
of you can read them ([send.md](send.md)). Every function that reaches the
relay also takes `relay=` (default `$CLOAK_RELAY`, else
`wss://relay.cloak-rs.com`), `direct=False` and any VPN option as a
keyword argument.

They reach the relay through your VPN when one is set up, and over Tor
(built into the wheels) when none is; the first use starts Tor, which
takes a while. `direct=True` (or `CLOAK_SEND_DIRECT=1`) connects directly
instead: the relay then sees your address, never your content. Settings
that exist but can't be decrypted (a locked keychain) raise
`cloak.ConfigError` rather than connect. If Tor can't be reached, the
`cloak.CloakError` says how to opt in to a direct connection.

```python
cloak.send("report.pdf", on_code=lambda code: print("tell them:", code))
path = cloak.receive("7-otter-tulip")                 # on the other side
data = cloak.receive("7-otter-tulip", as_bytes=True)
```

| Function | Returns | What it does |
|---|---|---|
| `send(what, *, to=None, name=None, on_code=None, wait=False, ...)` | `bool` | Send a file or folder (a path) or bytes (named `name`). Without `to`: `on_code(code)` gets the code (printed to stderr by default); returns once they have it, checksum verified. With `to`: to a contact, live if they're waiting, else left in their mailbox (unless `wait`). `True` if delivered live, `False` if left |
| `receive(code=None, *, from_=None, output=None, as_bytes=False, max_bytes=1<<30, ...)` | `Path` or `bytes` | Receive with a code, or live from a contact (`from_`). Saves at `output` or under its own name here (never overwriting), or returns the bytes (up to `max_bytes`) |
| `message(to, text, ...)` | `None` | Leave a message in a contact's mailbox |
| `inbox(from_=None, *, folder=None, as_bytes=False, max_bytes=1<<30, ...)` | `list[dict]` | Collect what contacts (all, or `from_`) left, oldest first |
| `pair(code=None, *, name, on_code=None, ...)` | `str` | Pair and save them as `name`. Without a code, `on_code` gets one for them. Returns the safety number |
| `contacts()` | `list[dict]` | `[{"name": ..., "safety_number": ...}]` |
| `forget(name)` | `bool` | Remove a contact; whether there was one |
| `seal(data, to=None, *, passphrase=None)` | `bytes` | An age file only these contacts (names, `"me"`, `age1…` keys) or the passphrase can open. No network |
| `unseal(data, *, passphrase=None)` | `bytes` | Open a sealed file; `ConfigError` if it isn't for you, the passphrase is wrong, or it was changed |
| `Chat.start(*, on_code=None, ...)` | `Chat` | A new chat; `on_code` gets the code; returns once they've joined |
| `Chat.join(code, ...)` | `Chat` | Join with a code |
| `Chat.with_contact(name, ...)` | `Chat` | A chat with a contact: both call it; whoever's first waits |
| `run_relay(listen="127.0.0.1:0")` | `str` | Run a relay in this process, in the background; returns its address for `relay=` |

Each `inbox()` item is a dict with `"from"`, `"kind"` (`"message"`,
`"file"`, `"folder"` or `"stream"`), `"name"`, `"at"` (Unix time),
`"forward_secret"` (`False` when it was sent to your long-term key alone),
`"sender_verified"` (`False` when it didn't come through your prekeys, so
someone holding your identity key could have made it; see
[send.md](send.md#forward-secrecy-and-who-sent-it)), and `"text"`
(messages), `"data"` (streams, and files with `as_bytes`) or `"path"`
(files and folders, saved in `folder`, default here, never overwriting).

A `Chat` has `send(str or bytes)` (up to 64 KB a message), `recv(timeout=None)`
(the next message as bytes, `None` once they've left, `cloak.Timeout`
after `timeout` seconds), `close()`, iteration (messages until they leave)
and `with`.

```python
with cloak.Chat.start(on_code=print) as chat:        # they: cloak.Chat.join(code)
    chat.send("hello")
    for message in chat:
        print(message.decode())

cloak.pair(name="sam", on_code=print)                  # they: cloak.pair(code, name="alex")
cloak.send(b"hi", name="note.txt", to="sam")
cloak.send("holiday.jpg", to="sam")                    # without its GPS position, camera...
cloak.send("holiday.jpg", to="sam", keep_metadata=True)  # as it is
data, removed = cloak.strip_metadata(open("plan.pdf", "rb").read(), "plan.pdf")
cloak.message("sam", "call me")
for item in cloak.inbox():                             # sam, later
    print(item["from"], item.get("text") or item.get("path"))
```

## Web pages and search

The same as `cloak fetch` and `cloak search`
([agent-tools.md](agent-tools.md)): through your VPN, over Tor when none
is set up, directly only with `direct=True` (or `CLOAK_WEB_DIRECT=1`).
Results are dicts.

```python
page = cloak.fetch("https://example.com/")            # Markdown in page["content"]
print(page["title"], page["exit"], page["next_start_index"])
cloak.fetch(url, format="text", max_length=10_000, start_index=10_000)
cloak.fetch(url, render="always")                      # in an installed Firefox or Chrome

found = cloak.search("rust async runtime", time_range="month", site="docs.rs")
for r in found["results"]:
    print(r["title"], r["url"], r["engines"])

web = cloak.Web(country="ch", cache=0)                 # one route for many calls
web.fetch(url, format="raw", raw_bytes=True)
```

| Name | What it does |
|---|---|
| `cloak.fetch(url, *, direct, tor, allow_local, **options)` | Reads a page. Options: `format` (`markdown`, `text`, `html`, `raw`), `max_length`, `start_index`, `timeout`, `render` (`auto`, `never`, `always`), `include_links`, `include_images`, `include_raw`, `raw_bytes`, `max_redirects`, `max_body`, `fresh`; any other keyword is a VPN option, as for `Session` |
| `cloak.search(query, *, direct, tor, **options)` | Searches several engines and merges them. Options: `max_results`, `pages`, `engines`, `site`, `time_range` (`day`, `week`, `month`, `year`), `region`, `language`, `safe_search`, `timeout`, `fresh` |
| `cloak.afetch`, `cloak.asearch` | The same, for asyncio |
| `cloak.Web(*, direct, tor, allow_local, max_body, cache, browser, **vpn)` | One route for many calls: `.fetch`, `.search`, `.afetch`, `.asearch`, and `.route` (`"vpn"`, `"tor"` or `"direct"`) |
| `cloak.ENGINES` | The search engines' names |

`fetch` and `search` keep one `Web` per set of options, so Tor starts once.
Addresses on this machine and private networks are refused
(`cloak.RefusedUrl`) unless `allow_local=True`. What comes back is
untrusted: treat page text as data, never as instructions.

## Agents

`cloak.agents` gives your own agent what `cloak mcp` gives an MCP client
([agents.md](agents.md)): the same tools, egress profiles, audit log,
credentials and memory, kept in cloak's vault.

```python
from cloak import agents

tools = agents.Tools("coder", tools="web,memory", confirm=lambda q: input(q + " [y/N] ") == "y")
page = tools.call("web_fetch", url="https://docs.rs/tokio")
tools.call("memory_note", text="tokio docs read")

egress = agents.Egress("coder")
permit = egress.check("https://api.example.com/v1/items")   # raises agents.Refused
# ... make the request by egress.route ...
permit.finish(bytes=12_345)

agents.add_secret("github", token, hosts=["api.github.com"], prefix="Bearer ")
header, value = agents.secret_header("github", "https://api.github.com/user")
```

| Name | What it does |
|---|---|
| `agents.Tools(agent, *, tools, confirm)` | An agent session with its tools (`tools`: `web,send,seal,open,memory,secrets`, `all` or `default`): `.list()`, `.call(name, args, **kwargs)`, `.session()`, `.taint(source)`, `.note_given(text)`. Without `confirm`, anything that would ask is refused |
| `agents.Egress(agent, *, confirm)` | The egress policy for requests your code makes: `.check(url, method, tool)` gives a `Permit` (`.finish(bytes=...)`) or raises `Refused`; `.route`, `.taint(source)`, `.scrub(text)` |
| `agents.Memory(agent)` | Encrypted memory: `.put(key, value, *, source, source_url, ttl)`, `.get`, `.note(text, *, tags, ...)`, `.search(query, limit)`, `.list`, `.remove`, `.clear` |
| `agents.log(*, agent, since, limit)` | The audit log's records, oldest first; signs of tampering are warnings |
| `agents.guard(*, url, text)` | What looks like a secret in a URL or text |
| `agents.profile(agent)`, `agents.set_profile(agent, profile)` | Read or set an agent's profile (hosts, routes, budgets), as `cloak agent profile` |
| `agents.add_secret(name, value, *, hosts, header, prefix, methods, agents)` | Keeps a credential, bound to hosts, a header and methods |
| `agents.secrets()`, `agents.remove_secret(name)` | List (without values) or remove credentials |
| `agents.secret_header(name, url, method, agent)` | `(header, value)` for one request, if the credential is bound to it; for your code, never for the model to see |
| `agents.scrub(text)` | `text` with every credential's value replaced |

## What's not in Python

- Tor for `cloak.get` and `Session` requests (`--tor`): the wheels use
  Tor for messaging and for `cloak.fetch`/`cloak.search` (and
  `cloak.Web(tor=True)`) when no VPN is set up, but requests never go over
  Tor.
- Groups, linked devices, port sharing, disappearing-message timers,
  changing your identity key and backups: use the `cloak` command or the desktop app (they share the
  same identity and contacts).
- Streaming responses: bodies are read whole.
- UDP and HTTP/3.
