# Agents: rules, credentials, memory and an MCP server

Agents (MCP clients, coding agents, your own programs that call tools for a
language model) can use cloak's tools without being trusted with your
network, your passwords or your files. The same rules apply whether an
agent uses `cloak mcp`, a program built on the Rust crate
[cloak-agents](../crates/cloak-agents), or Python's `cloak.agents`.

- [The MCP server](#the-mcp-server)
- [Profiles: what an agent may reach](#profiles-what-an-agent-may-reach)
- [The audit log](#the-audit-log)
- [Taint: after reading the web, ask first](#taint-after-reading-the-web-ask-first)
- [Credentials agents never see](#credentials-agents-never-see)
- [Memory](#memory)
- [Sending, sealing and opening](#sending-sealing-and-opening)
- [Python](#python)
- [Rust](#rust)
- [Where things are kept](#where-things-are-kept)

## The MCP server

```sh
cloak mcp                                   # web, seal, memory: the safe set
cloak mcp --agent coder                     # the profile, memory and log of `coder`
cloak mcp --tools web,memory,seal,send      # add sending (off by default)
cloak mcp --tools all
cloak mcp --http 8765                       # streamable HTTP on 127.0.0.1
cloak mcp --computer                        # add the computer tool (a sandboxed desktop)
```

In an MCP client's settings:

```json
{"mcpServers": {"cloak": {"command": "cloak", "args": ["mcp", "--agent", "coder"]}}}
```

Tool groups for `--tools`:

| Group     | Tools                                                                 | Default |
|-----------|-----------------------------------------------------------------------|---------|
| `web`     | `web_fetch`, `web_search`                                             | on      |
| `seal`    | `seal`                                                                | on      |
| `memory`  | `memory_put`, `memory_get`, `memory_note`, `memory_search`, `memory_list`, `memory_delete` | on |
| `send`    | `send_message`, `send_file`                                           | off     |
| `open`    | `open_sealed` (asks you every time)                                   | off     |
| `secrets` | `secrets_list` (names and hosts only, never values)                   | off     |
| (always)  | `egress_status`, `egress_check`, `audit_log`, `exfil_check`           | on      |
| `--computer` | `computer`: a sandboxed desktop ([below](#computer-use))           | off     |

Every tool has input and output schemas and annotations (read-only,
destructive, open-world). Results come as `structuredContent` and as text.
The server speaks protocol 2025-11-25 down to 2024-11-05, reports progress,
stops a call when the client cancels it, and asks you questions through
the client (elicitation) when the client supports it. A client without
elicitation gets "no" to every question.

Each connection is a session of its own: its own budgets and its own taint.

### Computer use

`cloak mcp --computer` adds a `computer` tool: the client's model sees a
screen and drives its mouse and keyboard (screenshot, clicks, typing,
keys, scrolling, zoom: [computer.md](computer.md#how-models-use-it) lists
the actions). It's always a **sandboxed virtual desktop** of its own,
never your screen, since nobody is there to be asked first:

- Linux only for now, with Xvfb (or Xephyr) and Chrome or Chromium
  installed, and the full sandbox (user namespaces). Without them, the
  tool's first call says what's missing.
- Its apps run in cloak code's sandbox, with no files of yours and no
  window system but their own display.
- Their connections go through a proxy of the desktop's own, decided by
  the agent's profile (`--agent`), over your VPN or Tor. Text the model
  types is checked by the exfiltration guard first, like anything sent.
- Each result is text and the screenshot, as MCP image content.
- Its screen shows in the [desktop app](desktop.md#an-agents-computer-live):
  watch it, pause the model, take over.

Over HTTP, send `Authorization: Bearer TOKEN` to `http://127.0.0.1:PORT/mcp`.
The token is printed when the server starts, or set your own (16 characters
at least) with `CLOAK_MCP_TOKEN`. Only `127.0.0.1` and `localhost` are
accepted as the Host, and an Origin only from this machine. HTTP has no way
to ask you, so questions are answered no there: use stdio for tools that ask.

## Profiles: what an agent may reach

Each agent has a profile, by name (`--agent`, or `CLOAK_AGENT`; `default`
otherwise).

```sh
cloak agent profile                          # all profiles
cloak agent profile show coder
cloak agent profile set coder --allow docs.rs --allow crates.io
cloak agent profile set coder --deny pastebin.com
cloak agent profile set coder --unlist pastebin.com   # off both lists again
cloak agent profile set coder --route vpn:ch --route tor
cloak agent profile set coder --max-requests 200 --max-bytes 50M
cloak agent profile set coder --hosts-only on
cloak agent profile remove coder
cloak agent check https://example.com/page --agent coder
```

- **Hosts**: `example.com` (and its subdomains), `=example.com` (only it),
  `*.example.com`. Deny wins over allow. Once any host is allowed, only
  allowed hosts are.
- **Private addresses** (this machine, your LAN, `.local`, `.internal`) are
  refused unless `--private-addresses on`.
- **Routes**: `vpn`, `vpn:COUNTRY`, `tor`. The default is `vpn`, then `tor`.
  `direct` (from this machine, outside the VPN) is never used unless you add
  it with `--route direct`. When a request is refused, the message says
  which option would allow it.
- **Budgets** per session: 500 requests and 200 MB unless you change them.

An agent without a profile gets the default one, except agents cloak ships
that need more room: `code` ([cloak code](code.md)) gets 5,000 requests and
5 GB a session. `cloak agent profile` lists those defaults too, and
`profile set` starts from an agent's default when it has no profile yet,
so setting one thing keeps the rest.

The tools check the profile before anything leaves. With the `web` group,
each redirect a fetch follows is checked too: a page reached through a host
the profile refuses is not returned.

## The audit log

Every request, message, opened file and refusal is written to an encrypted,
append-only log: the time, agent, session, tool, host, path, bytes, route,
the exit it left from, and the decision (allow, approved, deny, refused).

```sh
cloak agent log                              # the latest
cloak agent log --agent coder --since 2h
cloak agent log --json -n 500
cloak agent retention 30d --max 20000        # keep 30 days, 20,000 records
```

Records are chained, so a removed or changed record shows up as a problem
when the log is read. Query strings are never logged; with `--hosts-only on`
paths aren't either. The log is kept 90 days (50,000 records) by default.

## Taint: after reading the web, ask first

Once a session has read something from outside (a web page, a search, a
memory entry that came from the web, an opened file), it is tainted. After
that, actions that could carry data out ask you first:

- a request whose URL carries something that looks like data or a secret,
  to a host neither you nor a search gave it;
- sending a message or a file;
- opening a sealed file (which always asks).

Some things are refused outright, tainted or not: URLs with a password in
them, known secret formats (cloud keys, tokens, private keys) and the values
of your stored credentials, in URLs, queries or messages.

## Credentials agents never see

Store a credential once, bound to the hosts it's for. Agents name it; the
tool adds it to requests to those hosts, and only if the request's final host
matches. The value is never shown to the agent, and it's taken out of
anything a tool returns.

```sh
cloak agent secret add github --host api.github.com --agent coder
# (the value is read from a prompt, or from stdin: never from the command line)
cloak agent secret add npm --host registry.npmjs.org --header Authorization --prefix "Bearer " --method GET --method PUT
cloak agent secret list
cloak agent secret remove github
```

Credentials go only over HTTPS, and only with GET unless you name other
methods.

`web_fetch` takes a credential's name (`{"url": "https://api.github.com/user",
"auth": "github"}`). It's refused before anything is sent if the credential
isn't for that host, method or agent; otherwise it's added to each request
the fetch makes whose host it's bound to, and left off the rest, so a
redirect to another host goes without it (the page's notes say so). Such a
fetch isn't cached and isn't rendered in a browser.

## Memory

Each agent has an encrypted memory: keys and values, and notes with tags,
with optional expiry and full-text search. Every entry records where it came
from (you, a tool, or the web). Reading an entry that came from the web
taints the session, and the tool says so.

```sh
cloak agent memory --agent coder list
cloak agent memory --agent coder search release steps
cloak agent memory --agent coder forget build-cmd
cloak agent memory --agent coder clear
cloak agent memory namespaces
```

## Sending, sealing and opening

- `send_message` and `send_file` send to you (your linked devices) or a
  contact through cloak send. They're off until you name who the agent may
  send to: `cloak agent profile set coder --send-to me,sam`, and the server
  is started with `--tools …,send`.
- `seal` encrypts text or a file for you, your contacts or age keys. For
  you and your contacts it's on by default and doesn't ask: only you and
  they can open what it makes. An `age1…` key could be anyone's, so
  sealing for one asks you every time (an MCP client that can't ask can
  only seal for you and contacts). Every seal is in the audit log. In
  cloak code, a file it seals from outside the project, or one of your
  secret files (`~/.ssh`, `~/.aws`, …), asks like `read` does.
- `open_sealed` decrypts a file for the agent and asks you every time
  (`--tools …,open`).

## Python

```python
import json
from cloak import agents

tools = agents.Tools("coder", tools="web,memory", confirm=lambda q: input(q + " [y/N] ") == "y")
print([t["name"] for t in tools.list()])
page = tools.call("web_fetch", {"url": "https://example.com/"})

egress = agents.Egress("coder")
permit = egress.check("https://api.example.com/v1/items")   # raises agents.Refused
permit.finish(1234)

agents.add_secret("github", "ghp_…", hosts=["api.github.com"])
print(agents.log(agent="coder", since="1h"))
```

## Rust

```rust
use std::sync::Arc;
use cloak_agents::Session;
use cloak_agents::egress::Egress;
use cloak_agents::tool::{Context, Group, Registry};

async fn run() -> Result<(), cloak_agents::Error> {
    let dir = cloak_agents::default_dir().unwrap();
    let egress = Egress::new(&dir, Arc::new(Session::new("coder")))?;
    let ctx = Context::new(egress);
    let tools = Registry::with_groups(&Group::DEFAULT);
    let found = tools
        .call("memory_search", serde_json::json!({"query": "release"}), &ctx)
        .await?;
    println!("{found}");
    Ok(())
}
```

With the `web` feature, call `cloak_agents::web::install_default()` first
so the `web` group has its tools (or add `WebTools::tools()` yourself).

A program with its own tools implements the `Tool` trait and adds them to a
`Registry`; `mcp::Server` serves any registry over stdio or HTTP. For your
own outbound requests, `Egress::authorize` gives a `Permit` (or a refusal),
and the permit writes the audit record when it's finished; for the host's
own traffic (a coding agent's model API), `Egress::host_request` does the
same without the budgets, and `Egress::local_request` only logs. `Egress::with_profile`
takes a profile (`Profile::for_agent` gives an agent's default) and
`with_retention` the log's retention (`Profiles::load(dir)?.log`).
`DefaultWebs::from_args` builds the web tools' routes from a command
line's VPN options, and `link::over` the relay link over a connector you
already have. See the crate's documentation for the rest.

## Where things are kept

In the `agents` folder of cloak's settings folder, encrypted with the vault
under a key of its own:

| File                | What                         |
|---------------------|------------------------------|
| `profiles.json`     | profiles and log retention   |
| `secrets.json`      | credentials                  |
| `memory-NAME.json`  | each agent's memory          |
| `audit.log`         | the audit log                |

`cloak vault` covers these files like the rest of your settings.
