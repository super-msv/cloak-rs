# cloak-agents

Tools for agents (MCP clients, coding agents) that keep to cloak's rules, and the MCP server that
offers them (`cloak mcp`).

- **An egress policy** per agent: the hosts it may reach (deny wins over
  allow), request and byte budgets per session, and its routes: through
  the VPN (in a country, if you like) or over Tor, never straight from
  your machine unless you say so.
- **An encrypted audit log** of every request an agent asked for, allowed
  or not, and every message it sent: `cloak agent log`.
- **An exfiltration guard**: credentials, private keys and API key formats
  never leave. Once a session has read untrusted content (a web page), an
  address to a new host that carries data from your files, or
  random-looking text that came from nowhere, asks you first and shows the
  exact part. Text the session read from outside or that you typed (a
  model's name from a page it just read) goes without asking.
- **A credential broker**: tokens bound to hosts, a header and methods
  (GET only by default). An agent names one; the request gets it only if
  its host matches, and no tool ever returns it.
- **Encrypted memory** per agent: values and notes with expiry, simple
  search, and where each came from, so text saved from a web page can't
  pass for your instructions later.
- **Send to me**: messages and files, end-to-end encrypted with
  cloak-send, to your other devices or contacts you allow. Off by default.
- **Seal and open** with age: sealing is safe; opening is off unless you
  turn it on, and asks every time.

Everything is kept in cloak's vault (encrypted, with a key in your
system's keychain), and nothing goes out but through the VPN or Tor,
unless the agent's profile allows `direct`.

This crate is the library behind `cloak agent …` and `cloak mcp`; the
command line comes with the `cloak` program (`cargo install cloak-cli`),
or as a program of its own: `cargo install cloak-agents --features cli`.

```sh
cargo add cloak-agents
```

## An MCP server

```console
$ cloak mcp                              # web, seal, memory: the safe set
$ cloak mcp --agent coder --tools memory,seal,send
$ cloak mcp --http 8765                  # streamable HTTP on 127.0.0.1, prints a token
```

Over HTTP, send `Authorization: Bearer TOKEN` (set your own with
`CLOAK_MCP_TOKEN`). HTTP has no way to ask you, so questions are answered no
there; use stdio for tools that ask.

In an MCP client's settings:

```json
{"mcpServers": {"cloak": {"command": "cloak", "args": ["mcp", "--agent", "coder"]}}}
```

## In your own agent

Tools are plain Rust: a [`Registry`](https://docs.rs/cloak-agents/latest/cloak_agents/tool/struct.Registry.html) of [`Tool`](https://docs.rs/cloak-agents/latest/cloak_agents/tool/trait.Tool.html)s,
called with JSON arguments in a [`Context`](https://docs.rs/cloak-agents/latest/cloak_agents/tool/struct.Context.html) that holds the
agent's policy and session.

```rust,no_run
use std::sync::Arc;
use cloak_agents::egress::Egress;
use cloak_agents::tool::{Context, Group, Registry};
use cloak_agents::Session;

#[tokio::main]
async fn main() -> Result<(), cloak_agents::Error> {
    let dir = cloak_agents::default_dir().expect("a settings folder");
    let registry = Registry::with_groups(&Group::DEFAULT);
    let ctx = Context::new(Egress::new(&dir, Arc::new(Session::new("coder")))?);
    let saved = registry
        .call("memory_note", serde_json::json!({"text": "tests need CLOAK_KEYCHAIN=off"}), &ctx)
        .await?;
    println!("{saved}");
    Ok(())
}
```

A tool of your own that sends something out asks the policy first:

```rust,no_run
use cloak_agents::egress::Request;
use cloak_agents::tool::Context;

async fn fetch(ctx: &Context, url: &str) -> Result<(), cloak_agents::Error> {
    let route = ctx.egress().route(); // from the profile, never from the agent
    let permit = ctx
        .egress()
        .authorize(&Request::new("my_fetch", "GET", url, route), ctx.confirmer())
        .await?;
    // … the request, through cloak-reqwest on `route` …
    permit.finish(4096); // bytes moved: the audit record
    Ok(())
}
```

A host that has its own traffic (a coding agent's model API) logs it the
same way, without spending the agent's budgets, and keeps the log as long
as you set:

```rust,no_run
use std::sync::Arc;
use cloak_agents::egress::{Egress, Profile, Profiles, Route};
use cloak_agents::{Session, secrets::Scrubber};

fn model_request(dir: &std::path::Path) -> Result<(), String> {
    let profiles = Profiles::load(dir)?;
    let egress = Egress::with_profile(
        dir,
        Arc::new(Session::new("code")),
        profiles.get("code"), // yours, or `code`'s own default
        Scrubber::default(),
    )
    .with_retention(profiles.log);
    let url = "https://api.anthropic.com/v1/messages";
    let permit = egress.host_request("model:anthropic", "POST", url, &Route::Tor, Some("api.anthropic.com"))?;
    // … the request …
    permit.finish(48_213);
    Ok(())
}
```

## Features

- `link`: build the link to cloak-send's relay from your VPN settings.
- `cli`: `cloak agent …` and `cloak mcp` (and a `cloak-agents` program).
- `tor`: reach cloak-send's relay over Tor when no VPN is set up.
- `web`: the `web_fetch` and `web_search` tools (cloak-web), inside the
  agent's egress policy: each fetch and redirect is checked, logged with the
  exit it left from, and taints the session. A fetch may name a credential
  (`auth`), added only to the hops whose host it's bound to.

See the [module documentation](https://docs.rs/cloak-agents) for each part.
