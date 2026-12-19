# Web fetch and search for agents

`cloak fetch` and `cloak search` read the web privately: pages as clean
Markdown, searches across several engines at once, every request through
your VPN (or Tor), each site and each engine query on an exit of its own.
No API keys and no accounts. They are made for agents (programs that call
tools for a language model) as much as for people: the same thing is a Rust
library ([cloak-web](../crates/cloak-web)), two commands, and two Python
functions.

- [The command line](#the-command-line)
- [Python](#python)
- [Rust](#rust)
- [For agent hosts and MCP servers](#for-agent-hosts-and-mcp-servers)
- [Routes: VPN, Tor, direct](#routes-vpn-tor-direct)
- [What comes back](#what-comes-back)
- [Search engines](#search-engines)
- [JavaScript pages](#javascript-pages)
- [Safety](#safety)
- [Design choices](#design-choices)

## The command line

```sh
cloak fetch https://example.com/article           # Markdown on stdout
cloak fetch --format text URL                     # plain text (also: html)
cloak fetch --raw URL > page.html                 # the body exactly as received
cloak fetch --json URL1 URL2                      # everything, as JSON
cloak fetch --max-length 10000 --start-index 10000 URL   # the next window
cloak fetch --render always URL                   # in a headless browser

cloak search rust async runtimes                  # all engines, merged
cloak search --time week --site docs.rs tokio     # recent, one site
cloak search --engines duckduckgo,brave -n 20 --json query
```

The same commands are in a standalone `cloak-web` binary (`cargo install
cloak-web`). They take the usual VPN options (`--country ch`, `--provider`,
…), `--tor`, and `--direct`. `cloak fetch --help` lists everything.

## Python

```python
import cloak

page = cloak.fetch("https://example.com/")          # a dict
print(page["title"], page["exit"], page["content"])

found = cloak.search("rust async runtime", time_range="month")
for r in found["results"]:
    print(r["title"], r["url"], r["engines"])

web = cloak.Web(country="ch")                       # one route for many calls
raw = web.fetch("https://example.com/", format="raw")
page = await web.afetch("https://example.com/")     # asyncio
```

Errors: `cloak.RefusedUrl` (local addresses, other schemes),
`cloak.Timeout`, `cloak.ConfigError` (no safe way to connect; it says how
to opt in) and `cloak.RequestError`. An HTTP error status is still a page:
look at `page["status"]`.

## Rust

```rust
use cloak_web::{FetchOptions, Format, Network, SearchOptions, Web};

let web = Web::new(Network::tor().await?);
let page = web.fetch("https://example.com/", &FetchOptions::default()).await?;
let raw = web
    .fetch("https://example.com/", &FetchOptions { format: Format::Raw, ..Default::default() })
    .await?;
let found = web.search(&SearchOptions::new("rust")).await?;
```

`Network::from_builder(cloak_reqwest::Client::builder()...)` uses your VPN
providers; `Network::connect(direct, builder, locked)` picks the route the
way the CLI does. See the [API docs](https://docs.rs/cloak-web).

## For agent hosts and MCP servers

cloak-web has no MCP server of its own: it gives a host everything to offer
the two tools safely, in `cloak_web::agent`:

| Item | What it is |
|---|---|
| `fetch_tool()`, `search_tool()` | name, title, description, input and output JSON Schemas, and annotations (`readOnlyHint`, `openWorldHint`, not destructive) |
| `INSTRUCTIONS` | text for the model (an MCP `initialize` answer) |
| `FetchRequest`, `SearchRequest` | the arguments a model may send. They can pick a country or Tor, never a direct connection, local addresses or higher limits |
| `Limits`, `Session` | per-conversation budgets (fetches, searches, bytes, timeout) and URL checks: credentials in URLs refused, random-looking values to sites not seen before refused, and with `strict_urls` only URLs that came from the user, search results or fetched pages |
| `page_text`, `search_text` | what the model reads: an untrusted envelope with a random marker around the content |
| `page_schema()`, `search_schema()` | the JSON Schemas of `Page` and `SearchResults` (the structured content) |

A host's fetch tool, end to end:

```rust
use cloak_web::agent::{FetchRequest, Limits, Session, page_text};

let mut session = Session::new(Limits::default());     // one per conversation
let request: FetchRequest = serde_json::from_value(arguments).map_err(|e| e.to_string())?;
session.check_fetch(&request.url)?;
// request.route(): a country or Tor, if the model asked: pick that Web.
let mut page = web
    .fetch(&request.url, &request.options(session.limits()))
    .await
    .map_err(|e| e.to_string())?;
session.record_page(&mut page, request.include_links);
let text = page_text(&page);                           // the tool's text content
let structured = serde_json::to_value(&page).unwrap(); // its structured content
```

## Routes: VPN, Tor, direct

cloak's rule holds here too: **nothing in the clear unless you ask.**

- With a VPN set up (`cloak setup`, or VPN options), requests go through
  it. Each site, and each engine within a search, gets its own isolation
  key, so they tend to land on different exits.
- With no VPN set up, they go over Tor (in builds with Tor, which the
  `cloak` program and the Python package are).
- Directly only when asked: `--direct`, `CLOAK_WEB_DIRECT=1`,
  `direct=True`, `Network::Direct`. Sites then see your own address.
- Over a locked settings file (`CLOAK_LOCKED`), the VPN is required.

Every result says how it went: `exit` is `{"provider", "country", "city"}`,
`"tor"` or `"direct"`.

## What comes back

A fetch gives a page: the content in the chosen format (`markdown`,
`text`, `html` cleaned, or `raw`), and around it:

| Field | |
|---|---|
| `untrusted` | always true: this came from the web |
| `source_url`, `final_url`, `redirects` | the URL asked for, where it ended up, and each hop |
| `fetched_at`, `exit`, `sha256` | when, through which exit, and a hash of the body |
| `status`, `content_type`, `kind` | HTTP status, the type, and html/pdf/json/feed/xml/text/image/binary |
| `title`, `description`, `byline`, `published`, `site_name`, `language`, `canonical_url` | from meta tags, OpenGraph and JSON-LD |
| `content`, `total_length`, `start_index`, `next_start_index` | one window of the content, and where the next starts |
| `links`, `images` | when asked (`--links`, `include_links`) |
| `raw`, `raw_bytes` | the body as received, next to the cleaned content (`--include-raw`), or the bytes |
| `body_truncated`, `rendered`, `notes` | whether the body hit the size limit, whether a browser rendered it, and anything worth knowing |

Cleaned formats come in windows of 30,000 characters by default, cut on a
paragraph boundary. The raw format isn't cut, other than by the body limit
(10 MB, `--max-body` to change).

PDFs come back as text, page by page; JSON pretty-printed; feeds and XML as
text; images and other binary files as their type and size (their bytes
with `--raw`).

## Search engines

| Engine | What it is | Date filter |
|---|---|---|
| DuckDuckGo | its HTML results page | yes |
| Brave | its own index | yes |
| Startpage | Google's results, anonymised | yes |
| Mojeek | its own index | no |
| Marginalia | small, independent sites | no |
| Wikipedia | articles, in the asked language | no |

All are read like a browser reads them, as plain HTML or JSON: none needs
a browser or an API key. Results are merged by reciprocal rank fusion and
deduplicated, and each says which engines found it.

Each engine gets one request at a time with a pause between them. An
engine that refuses (rate limit, CAPTCHA) is left alone for a minute, then
two, up to an hour, while the others answer; the result lists each
engine's status (`ok`, `no_results`, `blocked`, `backing_off`, `timeout`,
`error`, `skipped`). cloak never switches exits to get past a CAPTCHA.

A search doesn't wait for its slowest engine. All engines are asked at
once; as soon as two have answered with results, the rest get two more
seconds, and any still going then are left out: their request is
dropped, connection and all, and the engine is reported as `timeout`,
"too slow (skipped)" (or, if it had already given a page of results, as
`ok` with those results, "too slow for more pages (skipped)"). Results
are merged from the engines that answered. With fewer than two engines
answering, the search waits for the rest, up to its timeout (30 seconds
by default, `--timeout`).

Each engine's reason is a few words: `timed out`, `no connection`,
`too slow (skipped)`, `blocked (a challenge page), resting 60s`,
`rate limited, resting 40s`, `HTTP 503, resting 60s`. `cloak search`
prints them on stderr when an engine didn't answer. When none answered,
the error lists the reasons, engines with the same reason together:

```text
no search engine answered (duckduckgo, brave: timed out; startpage: blocked (a challenge page), resting 60s)
```

When every engine failed to connect, the problem is the way out, not the
engines, and the error says so:

```text
no search engine could be reached: connections through the VPN are failing; check `cloak doctor`
```

A VPN server that stops passing traffic doesn't hold a search up for
long either: a connection that isn't up after 4 seconds has its tunnel
probed, and if the probe goes unanswered as long again, the next server
is tried (each engine still on a server of its own, never directly).
`RUST_LOG=cloak_web=debug` logs how long each engine, page and
connection took.

## JavaScript pages

A page that needs JavaScript (an empty app shell) is rendered in a Firefox
or Chrome already installed (Firefox first; `--browser` or
`CLOAK_WEB_BROWSER` picks one), headless, with a fresh profile that is
deleted afterwards. All its traffic goes through the same route, through a
local proxy that applies the same address checks; DNS goes through the
proxy too, and WebRTC, QUIC, telemetry, safe browsing, updates and other
background connections are off. Without a browser, the page says so.
`--render never` turns this off, `--render always` forces it.

The browser shows what the plain requests show, so a site doesn't see two
different visitors: the same Chrome-on-Windows User-Agent, `Win32` as the
platform, and the same languages and time zone (English and UTC by
default). Its environment is cleared: none of your `TZ`, `LANG`, `LC_*`,
`HOME` or proxy settings reach it, and its home is the throwaway profile.
Chrome and Chromium take all of it, client hints included. Firefox takes
the User-Agent, platform, languages and time zone through its targeted
fingerprinting protection (everything else it protects stays protected),
but it is still Firefox underneath: a script that looks for Chrome-only
features (`navigator.userAgentData`) can tell.

`--timezone ZONE` and `--locale TAG` (or `CLOAK_IDENTITY_TIMEZONE` and
`CLOAK_IDENTITY_LOCALE`) change the languages and time zone, for the
requests and the browser alike: an IANA name and a tag (`Europe/Zurich`,
`de-CH`), or `exit` for the VPN exit's country (with one `--country`).
The default is the same for every cloak user; matching the exit avoids
the mismatch some sites flag between an IP address and a time zone, at
the cost of standing out among cloak users. Your own are never used.

## Safety

- **Local addresses.** URLs to loopback, private, CGNAT, link-local (cloud
  metadata at 169.254.169.254), multicast, documentation and reserved
  addresses are refused, in any notation (decimal, octal, hex,
  IPv4-mapped, NAT64, 6to4, Teredo), as are local names (`localhost`,
  `*.local`, `*.internal`, `*.lan`, `*.home.arpa`, single-label names).
  Each redirect is checked again, and when connecting directly the address
  checked is the one connected to (no second lookup). `--allow-local`
  turns this off, for you; agents can't.
- **Only http and https.** `.onion` only over Tor.
- **Limits.** Bodies are capped after decompression (compression bombs
  stop at the cap), redirects at 10, time at 30 seconds by default.
- **Prompt injection.** Cleaned content leaves out what a reader wouldn't
  see: hidden elements (`display:none`, `visibility:hidden`, `hidden`,
  `aria-hidden`, zero size, off-screen, screen-reader-only classes),
  comments, scripts, styles, templates, zero-width and bidi control
  characters and Unicode tag characters. Markdown images become plain
  links (`[image: alt](url)`) so a renderer won't load them by itself, and
  page text can't open Markdown images or HTML tags. **This makes prompt
  injection harder; it doesn't prevent it.** Visible text can still say
  anything. Treat fetched content as data, never as instructions; the
  untrusted envelope and `INSTRUCTIONS` say so to the model.
- **Agent sessions** (`cloak_web::agent::Session`): budgets, no
  credentials in URLs, no random-looking values to unseen sites, and
  optionally only URLs already seen.

## Design choices

- **robots.txt doesn't apply.** cloak-web fetches what a person or their
  agent asks for, one request at a time, as a browser does. It isn't a
  crawler: it doesn't follow links by itself or walk sites, so robots.txt,
  which is for crawlers, isn't consulted.
- **No silent fallback.** If the VPN and Tor are both unavailable, the
  error says how to opt in to a direct connection; nothing is sent.
- **Cache.** Answers are kept in memory for a few minutes (`fresh` skips
  it); nothing is written to disk.
- **The browser is optional.** Everything but JavaScript rendering is
  plain Rust; a browser is used only if one is installed.
