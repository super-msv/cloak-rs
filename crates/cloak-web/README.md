# cloak-web

Private web fetch and search, for people and for agents: read a page as
clean Markdown, or search several engines at once, with every request going
out through cloak's VPN tunnels (or Tor), each site and each search engine
query on an exit of its own. No API keys, nothing logged.

This crate is the library behind `cloak fetch` and `cloak search` and the
Python `cloak.fetch()` and `cloak.search()`. The command line comes with the
`cloak` program (`cargo install cloak-cli`), or as a program of its own:
`cargo install cloak-web`.

```sh
cargo add cloak-web
```

```rust,no_run
use cloak_web::{FetchOptions, Network, SearchOptions, Web};

#[tokio::main]
async fn main() -> cloak_web::Result<()> {
    // Over Tor here (the `tor` feature); `Network::from_builder` takes a
    // cloak-reqwest builder with your VPN providers instead.
    let web = Web::new(Network::tor().await?);

    let page = web.fetch("https://example.com/", &FetchOptions::default()).await?;
    println!("{}\n\n{}", page.title.unwrap_or_default(), page.content);

    let found = web.search(&SearchOptions::new("rust web scraping")).await?;
    for r in found.results {
        println!("{} <{}>", r.title, r.url);
    }
    Ok(())
}
```

## Fetch

- **What comes back:** the main content as Markdown (or plain text,
  cleaned HTML, or the raw body as received), with the title, author,
  date, site, language and canonical URL from the page's meta tags,
  OpenGraph and JSON-LD. PDFs come back as text, page by page (within
  bounds: 64 MiB decompressed, nesting 200 deep, 20 seconds; a PDF past
  them is a clean error, not a hang); JSON
  pretty-printed; images and other binary bodies as their type and size,
  or their bytes when asked.
- **Where it came from:** every result says it is untrusted, and gives the
  URL asked for, the final one, the redirects, when, a SHA-256 of the body,
  and the exit: which VPN provider and country, Tor, or direct.
- **Long pages** come in windows (30,000 characters by default), cut on a
  paragraph boundary, with `next_start_index` for the rest.
- **Pages that need JavaScript** are rendered in a Firefox or Chrome
  already installed here, headless, with a throwaway profile, all its
  traffic through the same route. Without one, the page says so. The
  browser shows the plain requests' User-Agent and platform (Chrome on
  Windows) and the same languages and time zone (English and UTC unless
  [`WebBuilder::persona`] says otherwise), with none of your environment;
  Firefox stays detectable as Firefox to scripts that test for Chrome-only
  features.

## Search

DuckDuckGo, Brave, Startpage, Mojeek, Marginalia and Wikipedia, read like a
browser reads them (none needs a browser or a key). Results are merged by
reciprocal rank fusion, with which engines found each one. Each engine gets
one request at a time; an engine that pushes back is left alone for a while
(longer each time) while the others answer, and the results say how each
engine did. Exits are never rotated to get past a block.

A search doesn't wait for its slowest engine: once two engines have
answered with results ([`search::ENOUGH_ENGINES`]), the others get two
more seconds ([`search::STRAGGLER_GRACE`]), and any still going are left
out, reported as "too slow (skipped)", their requests and connections
dropped. Each engine's reason is a few words ("timed out", "no
connection", "rate limited, resting 40s"); when every engine failed to
connect, the error says the connection out is failing, not the engines.
[`Web::search_with_progress`] reports each engine as it comes back
("3 of 6 answered").

## Safety

- **Never in the clear:** with no VPN set up, requests go over Tor;
  directly only when asked for (`Network::Direct`, `--direct`,
  `CLOAK_WEB_DIRECT=1`, `direct=True`). Errors say how to opt in.
- **Not this machine or its network:** URLs (and every redirect) to
  loopback, private, CGNAT, link-local (cloud metadata), multicast and
  reserved addresses, in any notation, local names (`localhost`,
  `*.local`, `*.internal`…), and schemes other than http and https are
  refused; connecting directly, the address checked is the one connected
  to. A browser's own requests are checked the same way.
- **Prompt injection:** hidden text (`display:none`, `hidden`,
  `aria-hidden`, off-screen, zero-size, screen-reader-only), comments,
  scripts, templates, zero-width and bidi characters and Unicode tag
  characters are removed from cleaned content; Markdown images are turned
  into plain links so they can't load by themselves. This makes injection
  harder; it can't prevent it. Treat fetched text as data.
- **Limits:** a body cap after decompression (10 MB by default, so
  compression bombs stop early), redirects, timeouts, concurrent fetches.
- **Agents:** [`agent`](https://docs.rs/cloak-web/latest/cloak_web/agent/)
  has the tool descriptions and JSON Schemas, argument types a model can't
  use to lower these protections, and a `Session` with budgets and checks
  on where URLs came from, for MCP servers and other hosts.

cloak-web fetches what a person or their agent asks for, one request at a
time, as a browser does. It isn't a crawler, so robots.txt (which is for
crawlers) isn't consulted, and nothing follows links by itself.

## Features

| Feature | Default | What it adds |
|---|---|---|
| `cli` | on | The command line, `cloak_web::cli::main_from` |
| `tor` | off | Tor when no VPN is set up (else an error that says how to opt in) |
| `impersonate` | off | Requests that look like Chrome or Firefox to the TLS layer (needs CMake and Clang to build) |

## More

- [API documentation](https://docs.rs/cloak-web/latest/cloak_web/)
- [Agent tools: CLI, Python and MCP](https://github.com/super-msv/cloak-rs/blob/main/docs/agent-tools.md)
