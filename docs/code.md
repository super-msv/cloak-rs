# cloak code

`cloak code` (or `cloak-code`) is a coding agent that works in your
terminal, in your project. It reads and edits files, runs commands and
tests, and explains what it did. It's private by default:

- **Cloud models only through cloak's routes**: your VPN, or Tor when no
  VPN is set up. To connect directly, pass `--direct` (or set
  `CLOAK_CODE_DIRECT=1`, or `direct = true` in the settings): it's never
  done for you, and the status line shows it in yellow.
- **Local models directly**: a model on this machine (`127.0.0.1`, `::1`,
  `localhost`) is reached without any tunnel. `localhost` is never looked
  up (RFC 6761): it's both `127.0.0.1` and `::1`, each tried, so a server
  that listens on IPv4 only is reached even where `::1` comes first, as
  with curl; no hosts file can point it anywhere else. A model
  elsewhere on your network (`192.168.x.x`, `10.x.x.x`...) needs
  `local = true` in its settings; without it you get an error saying so.
  `local = true` on an address that isn't on your network (a public IP or
  name) is refused, since it would go there in the clear from your IP
  address; with `--direct` it's allowed, and the status line says
  `direct to HOST` in yellow.
- **Commands run sandboxed**, their network only through cloak's proxy.
- **API keys, secrets, sessions and your settings are encrypted** in
  cloak's vault: `code.toml`, `keybindings.json` and everything under
  `code/` (see [What it keeps on disk](#what-it-keeps-on-disk)).

```sh
cloak code                       # start in this folder
cloak code "fix the failing test"  # start with a prompt
cloak code -c                    # continue the last session here
cloak code -r                    # pick a session to continue (type to filter)
cloak code --ephemeral           # leave nothing on disk
cloak code -p "explain main.rs"  # one answer, then exit
cloak code --llm anthropic       # another provider (--provider is the VPN's)
cloak code login anthropic       # save an API key, encrypted
cloak code config-example        # an example settings file
```

On this page:

- **Getting started:** [Trying it with Ollama](#trying-it-with-ollama),
  [Settings](#settings) ([MCP servers](#mcp-servers)),
  [Providers](#providers) (local models, cloud APIs, and your installed
  [claude](#claude-cli-your-installed-claude-command-line),
  [codex](#codex-cli-your-installed-codex-command-line) and
  [gemini](#gemini-cli-your-installed-gemini-command-line) CLIs)
- **Safety and privacy:** [Permissions](#permissions), [Secrets](#secrets),
  [Privacy controls](#privacy-controls-offline-mode-route-redaction)
  (offline mode, `/route`, placeholders, `/audit sent`, the presented
  identity), [The sandbox](#the-sandbox) ([devices and
  hardware](#devices-the-gpu-and-others)), [Web, memory, sealing and
  messages](#web-memory-sealing-and-messages) ([the browser](#the-browser))
- **Using it:** [In the terminal](#in-the-terminal),
  [`/walkthrough`](#walkthrough-what-a-turn-did),
  [Checkpoints](#checkpoints-rewind-and-undo), [Mentions](#mentions),
  [Images](#images)
- **Extending it:** [Your own commands](#your-own-commands),
  [Hooks](#hooks), [Plugins](#plugins), [Skills](#skills),
  [Instructions and memory](#instructions-and-memory),
  [Subagents](#subagents), [Specs](#specs-spec)
- **Long work:** [`/loop`, `/goal` and
  schedules](#long-runs-loop-goal-and-schedules),
  [Worktrees](#worktrees---worktree), [Sessions](#sessions) (crash
  recovery, export), [Background sessions](#background-sessions)
- **Automation:** [Headless `-p`](#headless--p-for-scripts-and-other-programs),
  [In your editor (ACP)](#in-your-editor-cloak-code-acp),
  [For scripts and tests](#for-scripts-and-tests)
- [For contributors: where things live in the
  UI](#for-contributors-where-things-live-in-the-ui)

## Trying it with Ollama

```sh
ollama pull qwen3-coder
cloak code
```

`ollama` is the default provider, at `http://127.0.0.1:11434/v1`. Nothing
leaves your machine; the status line says `local`.

## Settings

`~/.config/cloak/code.toml` holds your settings (`cloak code
config-example` prints an annotated example). It's encrypted in cloak's vault,
like your keys: change it with `cloak vault edit code.toml` (your editor
gets a private plaintext copy, encrypted back when you save), or save a
plaintext `code.toml` there yourself and cloak-code encrypts it, over
the plain copy, the next time it starts. A project can have its own
`.cloak/code.toml`, but since it comes with the code you're working on it
can only narrow things: set the effort, add `deny` and `ask` rules,
choose a stricter mode, turn offline mode on, keep more from the model
(`[privacy]`: placeholders on, more names and terms, a stricter
`secret_output`), ask for devices (`[sandbox] allow`, only once you
approve it) and bring hooks (which run only once you approve them). It can't choose where your prompts go: a
`provider` or `model` in it is only shown as a suggestion ("The project
suggests --llm X --model Y"), which you take by adding it to the command
line or your own code.toml. Anything else in it is ignored, with a
warning.

```toml
provider = "ollama"          # which provider (see below)
# model = "qwen3-coder"      # overrides the provider's model
effort = "medium"            # low, medium, high, xhigh, max
mode = "ask"                 # ask, accept-edits, auto, plan
# untrusted = "ask"          # after web pages, search results or MCP answers:
#                            # "ask" before risky actions and odd outgoing
#                            # data, even in auto mode; "allow" only records
#                            # it (/taint), for runs nobody watches
# ask_timeout = "5m"         # a permission question nobody answers counts as
#                            # "no" after this, and the run carries on
#                            # (unset: waits)
# question_timeout = "30m"   # the model's own questions: unanswered, left to
#                            # its judgment after this (unset: waits)
# unattended = false         # true: nothing waits for you (overnight runs):
#                            # every question is answered yes, this once,
#                            # plans approved, auto mode; deny rules still
#                            # refuse. Or --unattended, /unattended on
# direct = false             # cloud models directly, not through the VPN/Tor
# statusline = "my-status"   # its first line replaces the footer's second row:
#                            # gets the session as JSON on stdin, runs sandboxed
#                            # with no network, at most 2s
# paste_chip_lines = 10      # a longer paste shows as a [Pasted N lines] chip
# editor_mode = "vim"        # normal (readline's keys) or vim; /vim switches
# output_style = "explanatory" # default, explanatory, learning, or your own;
#                            # /output-style picks

[permissions]
allow = ["shell(git status*)", "shell(cargo test*)"]
ask = ["shell(git push*)"]   # always asks, in every mode
deny = ["edit(.env*)"]

[sandbox]
enabled = true               # commands run sandboxed
network = "proxy"            # proxy (through cloak's routes, logged) or none
# allow_write = ["~/.cargo/registry"]
# direct_commands = false    # where the network can't be held to the proxy,
#                            # run commands anyway (see --direct-commands)
# real_locale = false        # pass your LANG and TZ to commands (else [identity]'s)
# overlay = false            # Linux: run commands over an overlay of the project, so
#                            # /rewind undoes exactly what they changed
# allow = ["gpu"]            # devices commands may use: gpu, audio, camera, serial,
#                            # usb, display, kvm, or "/dev/PATH" (see Devices)

[tools]
groups = ["web", "seal", "memory"]   # add "send", "open", "secrets" to turn them on

[memory]
auto = true                  # the model keeps notes in cloak's encrypted memory

[context]
autocompact = 85             # summarize older turns past 85% of the window
                             # (10 to 95, or "off"); --autocompact overrides it,
                             # [providers.NAME] autocompact wins for that provider

[ui]
agents = "below"             # subagents and background commands: below the
                             # prompt, above it, or off

[mcp.servers.github]
command = "github-mcp-server"
args = ["stdio"]
env = { GITHUB_PERSONAL_ACCESS_TOKEN = "GITHUB_TOKEN" }  # secret names, not values
# sandbox = "default"        # or "workspace-write", or "off" (warned about)
# timeout = 120              # seconds a call may take

[mcp.servers.docs]
url = "https://mcp.example.com/mcp"   # streamable HTTP; transport = "sse" for the older one
bearer = "DOCS_TOKEN"        # a secret's name: sent as Authorization: Bearer ...
                             # (without one, a server that wants it: /mcp login docs)
# client_id = "..."          # for /mcp login where the sign-in server can't register apps
# headers = { "X-Api-Key" = "DOCS_KEY" }   # header = secret name
# local = true               # on this machine's network: reached directly
# direct = true              # this server alone not through the VPN/Tor (warned about)

# [mcp]
# max_output_tokens = 10000  # a tool's answer is cut after this, with a note
```

### MCP servers

A project's server started by a package launcher (`npx`, `uvx`, `bunx`,
`pnpm dlx`, `pipx run`, `docker run`) without one exact version says so
when it asks for approval: without a pin it runs whatever version is
newest each time it starts, so its code can change without asking you.
Pin it in `.mcp.json` (`pkg@1.2.3`, `pkg==1.2.3`, `image@sha256:...`). The
approval holds for the definition as written, so a different pinned
version asks again. A pinned version is only as fixed as the registry
keeps it: cloak doesn't check the package's own hash.

A server is a program (`command`, spoken to over stdio) or a URL (`url`).
Its tools appear as `mcp__NAME__TOOL`, its resources in the `@` menu as
`@NAME:URI`, and its prompts as commands `/mcp__NAME__PROMPT ARGS...`.
When a server says its lists changed, they're read again at once.

A program runs in the same kind of sandbox as commands: the
project read-only (`sandbox = "workspace-write"` makes it writable), a
scratch folder of its own, no home folder under the full sandbox, and its
network only through a proxy of its own, so through the VPN or Tor, decided
by the `code` egress profile and logged as `mcp:NAME` (`cloak agent log
--agent code`, `/audit mcp`). `sandbox = "off"` runs it unsandboxed, and
cloak-code says so at the start; since nothing then holds its network to
the proxy, it starts only with the system VPN on or `--direct-commands`
(as commands do where the sandbox can't hold them: see
[The sandbox](#the-sandbox)).

A server at a URL is reached as models are: on this machine directly; on
your local network directly, only with `local = true`; anywhere else
through the VPN or Tor, never in the clear unless you ask, with `direct =
true` for that server alone (or `--direct` for everything). If there's no
route, it isn't reached, and the error says how to opt in. Every request
goes through the `code` egress profile (its deny list wins) and the audit
log as `mcp:NAME`, with the route it took. Headers come from the vault by
name: `bearer = "SECRET"`, `headers = { HEADER = "SECRET" }`. A redirect
is followed only on the server's own origin (scheme, host and port), five
times at most; one to anywhere else is refused with an error naming it, so
no token or header goes there (model APIs are treated the same way).

**Signing in (OAuth).** A server at a URL that answers `401` without a
token of yours (no `bearer` or `Authorization` header) shows as "needs
sign-in". `/mcp login NAME` signs in the way the MCP spec says: OAuth 2.1
with PKCE, the sign-in server found from the server's protected-resource
metadata, and the app registered there when it allows that (otherwise set
`client_id = "..."` for the server). Every one of these requests takes the
server's route (VPN or Tor; directly only where you allowed it), through
the egress profile and the audit log as `mcp:NAME`. cloak-code never opens
a browser: it shows the address to open (with an option to copy it
through the terminal, as `/copy` does) and waits for the browser to come
back to `127.0.0.1` on a random port, taking only that sign-in's `state`,
for five minutes at most. A browser on another machine can't reach that
address: copy the address it ended on and paste it (or `/mcp login NAME
ADDRESS`). The tokens are kept in the vault under the server's name (in
memory only with `--ephemeral`), tied to its URL; they're sent only to
that server and, to refresh them, to the token endpoint they came from,
and scrubbed from errors, tool results and logs. `/mcp logout NAME`
forgets them (here only: the sign-in server isn't told). A project's
server must be approved before it can sign in. With `--ephemeral`, a
sign-in from the vault is used but never refreshed: a refresh would give
the server a new token and leave the vault's copy dead. Once it
expires, `/mcp login NAME` signs in again for that session only.

Its environment is a few safe variables (`PATH`, `LANG`...), the proxy, and
the secrets it names: `env = ["GITHUB_TOKEN"]` gives it `$GITHUB_TOKEN`,
`env = { VAR = "SECRET" }` gives it `$VAR`, both from the vault (`cloak code
secret set NAME`). Values never go in `code.toml`.

A call that takes longer than `timeout` seconds (default 120) fails, and
the server is told to give it up. A server that stops is started again at
the next call, after 1, 2, 4... seconds (up to 30), five times at most. All
of its processes stop when the session ends. Everything a server returns
counts as untrusted content. A tool's answer longer than `[mcp]
max_output_tokens` (10,000 by default, about 4 characters each; or
`MAX_MCP_OUTPUT_TOKENS`) is cut, with a note saying so.

A resource or prompt you attach marks the session as having read outside
content (as a fetched page does), with secrets' values scrubbed out of it;
the exfiltration guard counts a remote server's words as public, a
program's as this machine's.

**A project's `.mcp.json`** (Claude Code's format) adds its servers, but
none runs until you approve it: cloak-code asks at the start, and `/mcp`
lists it as waiting. An approval is for that definition: if it changes,
you're asked again. A project's server always gets the default sandbox
and is never `local` or `direct`; a server of yours with the same name
wins. Plain values in its `env` or `headers` go to the server as they are.
It gets **none of your vault's secrets** (`${VAR}` in its `env` or
`headers`, a bearer token) unless you give each one by name: the approval
lists every secret, variable and header it would get, in full, and asks
about each secret separately (no is the default). What you gave is kept
with the approval, so a changed definition asks again; a secret you said
no to is simply left out (the variable is empty). The same holds for a
plugin's servers. With `--safe-mode` or
`--strict-mcp-config`, a project's `.mcp.json` isn't read at all.

**`/mcp`** lists the servers: connected, failed (with why), waiting for
approval, needing a sign-in, or off; signed in or not; their tools,
resources and prompts; each one's sandbox and route. Pick one (or `/mcp
NAME`) to reconnect it, turn it off or on for this session, approve it,
or sign in or out; or directly `/mcp reconnect NAME`, `/mcp disable NAME`,
`/mcp enable NAME`, `/mcp approve NAME`, `/mcp login NAME`, `/mcp logout
NAME`.

**`cloak code mcp`** edits code.toml, keeping your comments:

```sh
cloak code mcp add github --env GITHUB_PERSONAL_ACCESS_TOKEN=GITHUB_TOKEN -- github-mcp-server stdio
cloak code mcp add docs --bearer DOCS_TOKEN https://mcp.example.com/mcp
cloak code mcp add old --transport sse https://old.example.com/sse
cloak code mcp list            # yours and the project's, approved or waiting
cloak code mcp get docs
cloak code mcp remove docs
cloak code mcp import          # from Claude Code (~/.claude.json, .mcp.json)
cloak code mcp import --from claude-desktop
cloak code mcp import --from ./servers.json github
```

`import` shows what it would add and asks first (`--yes` when nobody can
answer). Plain values (a token in a header or `env`) go into the vault,
and code.toml gets their names.

## Providers

Every provider streams, calls tools, reports token usage, stops when you
press Esc, and retries with backoff when it's busy or rate-limited. Keys
come from `cloak code login NAME` (encrypted in the vault), else the
environment variable named by `key_env`.

### Ollama, llama.cpp, LM Studio, vLLM (local)

Built in as `ollama`, `llamacpp`, `lmstudio` and `vllm`, at their usual
ports on `127.0.0.1`.

```toml
[providers.ollama]
kind = "openai-compatible"
base_url = "http://127.0.0.1:11434/v1"
model = "qwen3-coder"
context_window = 32768
```

On another computer on your network:

```toml
[providers.gpu-box]
kind = "openai-compatible"
base_url = "http://192.168.1.20:8000/v1"
model = "qwen3-coder"
local = true                 # reach it directly, not through the VPN
```

A local model that takes images (`llava`, `qwen2.5vl`, `gemma3`...) says
so with `vision = true`; then pasted and mentioned images go to it (see
[Images](#images)).

### OpenRouter

```sh
cloak code login openrouter
```

```toml
[providers.openrouter]
kind = "openai-compatible"
base_url = "https://openrouter.ai/api/v1"
model = "anthropic/claude-opus-5-5"
key_env = "OPENROUTER_API_KEY"
```

### OpenAI

```toml
[providers.openai]
kind = "openai"
model = "gpt-5"
# effort sets reasoning_effort
```

### Anthropic

The Messages API, with prompt caching (the system prompt and the
conversation so far are cached between requests), adaptive thinking with
summaries, and `effort`.

```sh
cloak code login anthropic
```

```toml
[providers.anthropic]
kind = "anthropic"
model = "claude-opus-5-5"
# thinking = "adaptive"      # the default; or "default", or a token budget
#                            # for older models
```

### Gemini

Google's Gemini API, natively (`generativelanguage.googleapis.com`, not
Vertex AI): streaming, function calling, images, and thinking with
summaries. The effort sets the thinking: a token budget on Gemini 2.5
(`low` 1,024, `medium` 8,192, `high` 24,576, `xhigh` and `max` the most
the model takes), a level on Gemini 3 (`low`, or `high` for the rest).
Gemini's signed reasoning goes back with the parts it came with, and to no
other provider if you switch. The key is sent in a header, never in the
URL.

```sh
cloak code login gemini      # or GEMINI_API_KEY
```

```toml
[providers.gemini]
kind = "gemini"
model = "gemini-3.1-pro-preview"   # the default
# thinking = "effort"        # the default; or "default" (the model's own,
#                            # no summaries), or a token budget
```

Google sees your prompts; on the free tier its terms let it use them to
improve its products. `/cost` uses Google's listed prices for its current
models (Gemini 4 Carbon, Neon and Hydrogen, Helium, 3.8 and 3.6 Flash,
3.5 and 3.1 Flash-Lite, 3.1 Pro preview) and for the deprecated 2.5
models, which Google now bills at the price of the model it sends them
to. Prompts over 200K tokens cost more on some models, which isn't
counted. On the Gemini 4 models and Helium, cloak-code doesn't set the
thinking yet: they think as the model does by default, without
summaries.

### AWS Bedrock

ConverseStream, signed with SigV4. Credentials come from the environment
(`AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_SESSION_TOKEN`), then
`cloak code login bedrock` (encrypted), then `~/.aws/credentials`.

```toml
[providers.bedrock]
kind = "bedrock"
region = "eu-central-1"
model = "anthropic.claude-opus-5-5"
# profile = "work"           # in ~/.aws/credentials
```

### claude-cli: your installed `claude` command line

```toml
provider = "claude-cli"

[providers.claude-cli]
kind = "claude-cli"
# model = "opus"
# path = "~/.local/bin/claude"   # default: found on PATH, or CLOAK_CODE_CLAUDE
```

This drives the `claude` command line you installed, signed in with your
own subscription. cloak-code runs it as its agent: its own tools are turned
off and cloak-code's are given to it instead (over MCP), so every file
change and command goes through the same permission questions, sandbox,
secret handling and scrubbing as with any other provider. The `claude`
process itself runs sandboxed where there's a sandbox, with its network
only through a proxy of its own, so through your VPN or Tor; the status
line says which.

**Your subscription account identifies you to Anthropic, whatever the
route.** The VPN or Tor hides only your IP address and location. cloak-code
says this in full the first time you pick claude-cli, and in one line after
that. What else the CLI can tell Anthropic (the project's path outside
Linux's full sandbox, your OS and kernel version) is listed under
[What the CLI vendors can still learn](#what-the-cli-vendors-can-still-learn).

Its model: `model =` above, `--model`, or `/model` in a session, which
offers `default` (whatever your claude CLI uses), the aliases `opus`,
`sonnet` and `haiku`, or a full model id. Changing it mid-conversation
carries on the same conversation with the new model (the CLI is started
again with `--resume`). The banner, status line and `/model` show the
model the CLI says it's using, by name and id; until it has said, the model
you asked for, or "model shown after your first message". The CLI is
started with the session, without a prompt, so its model usually shows
before your first message: what it reports when it starts, or else the
`model` in your `~/.claude/settings.json`. Nothing is billed for this.

Moving to or from claude-cli in a session (with `/model`) starts a new
conversation, since the CLI keeps its own: cloak-code asks first, saves the
current one (`/resume` brings it back) and carries on in the same process.

What the CLI sees and reaches:

- **Settings.** It's started with `--setting-sources user`, so it never
  loads the project's `.claude/settings.json` or `settings.local.json` (a
  repository's hooks, `env` or API address), and with `--settings` giving
  cloak-code's own on top: `disableAllHooks`, no project MCP servers, and
  cloak-code's environment (the proxy). Of your own `~/.claude/settings.json`
  only the `model` is copied in: your Claude Code hooks don't run inside
  the CLI (cloak-code runs them itself, sandboxed, once you've approved
  them: see [Hooks](#hooks)). It does still read the project's
  `CLAUDE.md` as guidance, as cloak-code does: `--setting-sources` doesn't
  cover that file. Under `--safe-mode` it runs in an empty folder, so it
  doesn't read it either.
- **Files.** Its `HOME` is a private folder for the session with its own
  `.claude`: a copy of your sign-in (`.credentials.json`, put back if the
  CLI refreshes it), the sign-in part of `~/.claude.json` (your account,
  not your project history; never copied back), your `~/.claude/CLAUDE.md`
  read-only, and a link to `~/.claude/projects` (its transcripts, the one
  part of your home it may write; not with `--ephemeral`). Its transcripts
  are the CLI's own: plain JSON, not encrypted by cloak. Under the full
  sandbox nothing else of your home is visible to it; the project is
  read-only to it, since its edits go through cloak-code's tools.
- **Where it can't be kept to the proxy** (no sandbox, Windows, Linux
  without user namespaces and Landlock 4+), it doesn't start unless the
  system-wide cloak VPN covers it (`sudo cloak up`) or you allow
  direct connections (`--direct-commands` or `--direct`); the status line
  then says `(system VPN)` or `(proxy env)`. The codex CLI the same.
- **Network.** Its connections go through the proxy (`HTTPS_PROXY`, with
  `NODE_USE_ENV_PROXY=1` for Node's own fetch), decided by the `code`
  egress profile and logged as `claude-cli` in `cloak agent log --agent
  code`, sign-in refreshes included. It needs `api.anthropic.com`,
  `console.anthropic.com` and `platform.claude.com` (sign-in refresh) and
  `claude.ai`; if your profile has an allow list, these are added to it
  for the CLI only (a deny list still wins). Telemetry, error reports and
  self-updates are turned off (`CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC`,
  `DISABLE_AUTOUPDATER`, `DISABLE_ERROR_REPORTING`,
  `CLAUDE_CODE_DISABLE_FEEDBACK_SURVEY`).
- **Sessions.** `-c` and `--resume` continue the CLI's own session too; if
  the CLI no longer has it, it starts afresh and says so. Esc asks it to
  stop; if it hasn't within five seconds it's ended, and the next message
  resumes the session.
- **Usage.** After each turn: tokens, and the cost the CLI reports (what
  the API would charge; a subscription isn't billed per turn).
- **Errors.** Signed out: sign in yourself with `cloak run -- claude` and
  `/login` (plain `claude` works too, but connects directly). A usage
  limit: when it resets, if the CLI says. A refused connection: where to
  look in the audit log.

### codex-cli: your installed `codex` command line

```toml
provider = "codex-cli"

[providers.codex-cli]
kind = "codex-cli"
# model = "gpt-5.5"
# path = "~/.local/bin/codex"    # default: found on PATH, or CLOAK_CODE_CODEX
```

This drives the `codex` command line you installed, signed in with your
ChatGPT plan (or an OpenAI API key you signed it in with), through `codex
app-server`, the protocol Codex's editor integrations use. As with
claude-cli, cloak-code's tools are given to it over MCP (the server
`cloak`), and Codex is told to use them for all file and command work.

**Your ChatGPT or OpenAI account identifies you to OpenAI, whatever the
route.** The VPN or Tor hides only your IP address and location. cloak-code
says this in full the first time you pick codex-cli, in one line after
that, and in full in `/model`.

- **Its own tools.** Its shell tool, web search, apps, subagents, memories
  and hooks are turned off in the settings it runs with. What's left asks
  first (Codex runs with `approval_policy = "on-request"` and a read-only
  sandbox of its own), and cloak-code answers: a command goes through the
  same rules, mode and permission picker as cloak-code's `shell` tool, but
  a command that wants the network, a change to a file and a request for
  more permissions are always declined (Codex is told to use cloak-code's
  edit and write tools instead). Only questions from the `cloak` MCP server
  are answered yes.
- **Files.** Its `HOME` and `CODEX_HOME` are a private folder for the
  session, with its own `config.toml` (yours isn't used), a copy of your
  `~/.codex/auth.json` (put back when it stops, unless your own `codex`
  changed it meanwhile) and a link to `~/.codex/sessions`, so `-c` and
  `--resume` continue the same Codex thread. It needs the sign-in in a
  file: sign in with `cloak run -- codex -c cli_auth_credentials_store=file
  login` (a sign-in kept in the system keyring can't be reached from the
  sandbox).
- **Network.** Its connections go through the proxy, decided by the `code`
  egress profile and logged as `codex-cli`. It needs `chatgpt.com`,
  `auth.openai.com` and `api.openai.com`, added to an allow list for Codex
  only (a deny list still wins). Its analytics, OpenTelemetry export,
  feedback and update checks are turned off. Because not every connection
  Codex makes is known to honour `HTTPS_PROXY`, codex-cli starts only where
  the sandbox keeps its network to the proxy, where the system-wide cloak
  VPN covers it, or with `--direct-commands` (or `--direct`); elsewhere it
  refuses and says so.
- **Model.** `model =`, `--model` or `/model`, which lists the models your
  Codex offers. Codex is started with the session, without a prompt, so
  the footer shows its model before your first message. A change applies
  from the next message, in the same thread.
- **Usage.** Tokens after each turn; a ChatGPT plan isn't billed per turn,
  so `/cost` says so instead of a price.
- **Errors.** Signed out, a usage limit, a refused connection: said with
  what to do.

cloak-code never reads, passes on or logs the CLI's sign-in; it stays in
the CLI's own files (or the macOS keychain). Whether and how you may use
your subscription this way is for each provider's current terms
(Anthropic's, OpenAI's, Google's) to say: check them.

### gemini-cli: your installed `gemini` command line

```toml
provider = "gemini-cli"

[providers.gemini-cli]
kind = "gemini-cli"
# model = "gemini-3.1-pro-preview"
# path = "~/.local/bin/gemini"   # default: found on PATH, or CLOAK_CODE_GEMINI
```

This drives Gemini CLI, signed in with your Google account, one headless
run per message: the message goes in on stdin (never on its command line,
where other programs could read it), the answer comes back as stream-json,
and the next message continues the same conversation with `--resume`. Esc
ends the run; the next message resumes. As with claude-cli, cloak-code's
tools are given to it over MCP (the server `cloak`), and it is told to use
them for all file and command work.

**Your Google account identifies you to Google, whatever the route.** The
VPN or Tor hides only your IP address and location, and on the free tier
Google may use your prompts to improve its products. cloak-code says this
in full the first time you pick gemini-cli, in one line after that, and in
full in `/model`.

- **Its settings are cloak-code's.** It runs with a `settings.json`
  written for the session and also given as the system settings
  (`GEMINI_CLI_SYSTEM_SETTINGS_PATH`), which override a project's
  `.gemini/settings.json`. Folder trust is on and the project isn't
  trusted, so the project's settings, `.env` and MCP servers aren't loaded
  either; your environment can't make it trusted
  (`GEMINI_CLI_TRUST_WORKSPACE=false` is set for it). Hooks are off. Your own `~/.gemini/settings.json`, `GEMINI.md`
  and extensions aren't used.
- **Its own tools.** Its shell, file, search, web fetch, web search and
  to-do tools are excluded, and so are subagents (`invoke_agent`), skills,
  its internal docs, its own questions to you, plan mode and its task
  tracker, extensions are off (`--extensions none`), and
  `cloak` is the only MCP server it may use, trusted so cloak-code asks for
  permission itself. Anything else it tries needs an approval nobody can
  give in a headless run (`--approval-mode default`), so it's refused, and
  you're told it tried. The project is read-only to it anyway.
- **Safe mode** (`--safe-mode`): it runs in an empty folder, under a
  context file name no project has, so not even the project's `GEMINI.md`
  is read; only cloak-code's own instructions.
- **Files.** Its `HOME` is a private folder for the session, with copies
  of `~/.gemini/oauth_creds.json` and `google_accounts.json` (put back
  after a token refresh, unless your own `gemini` changed them meanwhile)
  and a link to `~/.gemini/tmp`, where it keeps its conversations, so `-c`
  and `--resume` continue them (with `--ephemeral`, a folder of its own
  instead, removed when the session ends: nothing of your home is
  writable to it). Sign in once yourself with `cloak run -- gemini` and
  "Sign in with Google".
- **Network.** Its connections go through the proxy, decided by the `code`
  egress profile and logged as `gemini-cli`. It needs
  `cloudcode-pa.googleapis.com`, `generativelanguage.googleapis.com`,
  `oauth2.googleapis.com`, `accounts.google.com` and `www.googleapis.com`,
  added to an allow list for it only (a deny list still wins); these are
  inferred from its documentation and source: `/audit gemini` shows what it really
  connects to. Usage statistics, telemetry, update checks and
  checkpointing are off, and its own Docker or Seatbelt sandbox isn't
  used. Like the other CLIs, it starts only where the sandbox keeps its
  network to the proxy, or where the system-wide cloak VPN covers it, or
  with `--direct-commands` (or `--direct`); elsewhere it refuses and says
  so.
- **Model.** `model =`, `--model` or `/model`. The model and the session id
  are joined to their flags (`--model=NAME`), so a model name can't turn
  into a flag of its own. Gemini CLI has no effort setting: the effort
  isn't passed on.
- **Usage.** Tokens after each turn (cached input apart); `/cost` says a
  Google sign-in isn't billed per turn.
- **Errors.** Signed out, quota used up, a refused connection, a session
  it no longer has (it starts afresh, and says so): said with what to do.

Not yet: the Antigravity CLI (`agy`), which Google says replaces Gemini
CLI for consumers. Its headless interface is documented, but not how to
turn its own tools off, so it waits.

### What the CLI vendors can still learn

A vendor's CLI builds its own context (its system prompt, the folder it
works in, git status, its own reports) and sends it to the vendor;
cloak-code's redaction can't reach that, so the CLI is given a neutral
view instead:

- **The project's folder.** In Linux's full sandbox the CLI sees the
  project at `/home/user/project` (read-only, through the sandbox's own
  view of the file system) and works there; paths cloak-code's tools send
  back to it are shown there too, and the paths it sends are moved back.
  Elsewhere (macOS, Windows, the restricted Linux sandbox, `--safe-mode`'s
  empty folder aside) it works in the real folder, so **the vendor learns
  the project's path**, and with it your user name and folder names.
- **Your git name and email.** The CLI's private home has a `.gitconfig`
  with a neutral identity (`user`, an `.invalid` address) instead of
  yours, on every system. `[privacy] cli_git_identity = true` gives it
  yours (it then sends them).
- **Your user name, language and time zone.** `USER`, `LANG` and `TZ` are
  the `[identity]` ones; nothing else of your environment is passed on. In
  the full sandbox the files that say the same (`/etc/passwd`,
  `/etc/localtime`, the host name) are neutral too, and your home is
  `/home/user`.
- **What it still learns:** your account, always (the sign-in identifies
  you, whatever the route); the operating system and its version, which
  the CLIs put in their own context (Claude Code reports the OS and kernel
  version, `uname -r`; the sandbox doesn't hide the kernel); the CLI's own
  version; the project's files and folder listing as far as it reads
  them (Gemini CLI lists the folder by itself); the names in the project's
  git history (authors of past commits), which are the project's; and,
  with transcripts kept (not `--ephemeral`), its transcript folder's real
  path (`~/.claude/projects`, `~/.codex/sessions`, `~/.gemini/tmp`) is
  visible to it inside the sandbox, though the CLIs don't report it.
- `/doctor` asks each CLI its version with none of your environment, an
  empty home and a proxy that answers nothing, so a wrapper's update
  check can't go out directly.

## Permissions

Four modes, cycled with shift+tab (in this order) or set with `/mode`.
The footer shows the mode as a badge under the prompt:

| Mode | Badge | Reads | Edits in the project | Commands |
|---|---|---|---|---|
| `ask` | `ask before edits` (dim) | yes | ask | ask |
| `accept-edits` | `⏵⏵ accept edits on` (green) | yes | yes | ask |
| `plan` | `⏸ plan mode on` (blue) | yes | no | no |
| `auto` | `⏵⏵⏵ auto mode on` (yellow) | yes | yes | yes, except risky ones |

In plan mode the model looks around, then presents its plan (with the
`exit_plan` tool). The plan is shown in a box with four choices: **yes,
and accept edits**, **yes, auto**, **yes, and ask each time** (each
switches to that mode and the model carries the plan out), or **no, keep
planning**, where you type what to change. Esc leaves it unapproved. Plans
are kept, encrypted, with the session: `/plan` shows the latest, `/plan N`
an earlier one, with what you answered.

Rules come in three lists: `deny` wins, then `ask`, then `allow`, then
the mode decides. An `ask` rule asks in every mode, auto included, even
when an `allow` rule also matches. A rule is a tool name (`*` wildcards:
`mcp__github__*`) or one of these kinds:

| Rule | Covers |
|---|---|
| `shell(git push*)` | commands, each part by prefix (`*` anywhere; see below) |
| `read(src/**)` | reading files (`read`, `glob`, `grep`), by glob |
| `edit(docs/*.md)` | changing files (`edit`, `write`), by glob |
| `web(domain:docs.rs)` | the web tools, by host (and its subdomains; `domain:*.x` only those), read from the URL exactly as the fetch reads it |
| `mcp(github:search*)` | MCP tools, by server and tool; `mcp(github)` is all of one server's |

Claude Code's spelling works too (`Bash(npm test:*)`, `Read(./.env)`,
`WebFetch(domain:x)`), so its rules can be copied over.

Shell rules match **each part** of a command: the pieces between `&&`,
`||`, `;`, `|`, `&` and subshell parentheses, and what runs inside
`$(...)`, backticks, `<(...)`, `if`/`while`/`for` bodies and `{ ...; }`.
An `allow` rule lets a command run only when every part is allowed (by
it or another allow rule): `shell(cd*)` covers `cd sub`, not
`cd . && rm -rf ~`. Programs that run other commands (`sh -c`, `bash`,
`eval`, `xargs`, `env`, `sudo`, `timeout`...) or a part that sets
variables first (`X=1 make`) match only a rule naming them exactly. A
wildcard allow rule doesn't cover options that run code or write files
either: `shell(find*)` covers `find . -name x`, not `find . -exec rm {} +`
(nor `-delete`, `rg --pre`, `sed -i` or `sed`'s `e`, `awk`'s `system`,
`tar --to-command`, `git -c`, `git log --output`, `cargo --config`,
`rsync -e`, `ssh -o ProxyCommand`...); `/permissions add` says so when
you add such a rule.

`deny` and `ask` rules see through respellings. Each part is also read
the way the shell would run it: quotes and backslashes removed, leading
variable assignments and redirections set aside, the program reduced to
its name (`/usr/bin/git`, `\git`, `"git"` are `git`), wrappers unwrapped
(`command`, `builtin`, `exec`, `env`, `nice`, `nohup`, `setsid`,
`timeout`, `stdbuf`, `ionice`, `sudo`, `doas`, `xargs`), git's global
options (`-C DIR`, `-c k=v`, `--git-dir`...) and cargo's `+toolchain`
skipped, and the text of `sh -c`, `bash -c`, `eval` and `find -exec`
read as commands too. So `deny shell(git push*)` also refuses
`env X=1 /usr/bin/git -C . push`, `if true; then git push; fi` and
`sh -c 'git push'`; mentioning it (`echo git push`) doesn't count.

What can't be read with confidence fails closed: a shell or `eval` running
text built at run time, `source`, a function or alias defined inline,
`case`, here-documents, `$'...'` quoting, a program (or git subcommand)
that comes from a variable, a substitution or a pattern (`$x push`,
`g*t push`), unbalanced quotes. Such a command is never covered by a
wildcard allow rule (only `shell` itself or a rule naming the whole line),
and while you have any `deny` or `ask` rule for commands it asks every
time, saying it can't be checked against them. This is a careful reading,
not a shell: a determined respelling it doesn't know (a program that runs
code from a file it wrote earlier, say) gets past a deny rule, which is
why risky commands, protected paths and the sandbox stand behind it.

A **risky** command (recursive deletes, force-pushes, `sudo`, a download
piped into a shell, writes outside the project...) asks even when allow
rules cover it, unless one names that exact command; it's found in
substitutions, `sh -c` text and behind wrappers too.

**Protected paths always ask**, in every mode, whatever the allow rules
say, and "don't ask again" isn't offered for them: changing the project's
`.git`, `.cloak`, `.claude`, `.vscode`, `.idea`, `.husky`, `.mcp.json` or
`.envrc`, or git's configured hooks folder (`core.hooksPath`): they run or
configure things outside the sandbox; a shell startup file (`~/.bashrc`,
`~/.zshrc`, `~/.profile`, fish's config...); a home file that sets up
programs that run later (`~/.claude`, `~/.claude.json`, `~/.codex`,
`~/.gitconfig`, `~/.config/git`, `~/.local/bin`, `~/.config/autostart`,
`~/.config/systemd/user`, `~/Library/LaunchAgents`, editor startup files)
or a crontab; a credentials folder (`~/.ssh`, `~/.aws`, `~/.gnupg`,
`~/.config/cloak`...) or a `.env` file; and reading a credentials folder,
the claude and codex CLIs' sign-in files or a `.env` file. A command that
writes there (`echo ... >> .git/hooks/pre-push`, `cp x ~/.bashrc`), or
links to or moves one (`ln -s .git g`, `mv .git old`), counts too, as do
`>|`, `N>`, `cp -t`, `dd of=`, `curl -o`, `wget -O`, `tar -C`,
`unzip -d`, `sed -i`, `perl -i` and `git config` writing a setting. A
`deny` rule still wins.

A write the command's text doesn't show (`d=.git; echo x >> $d/config`,
a `cd` first, a script) is caught afterwards where the sandbox doesn't
hold these paths read-only (Landlock alone, Windows, `--no-sandbox`):
before each command the project's protected paths are copied (those not
made yet included) and afterwards anything changed, added or removed
there is put back, and you and the model are told. In an existing
`.git` that means its hooks and settings only, as the sandbox holds
them (the hooks, `config`, `config.worktree`, `info/attributes`,
submodules' and worktrees' hooks and settings, a `core.hooksPath`
folder), not its objects, refs or index: `git commit`, `git fetch` and
the like keep their results. A `.git` that didn't exist before the
command is removed whole. A command whose text
shows it changes one was asked about and keeps its changes. A
background job's are put back when it ends. Limits: up to 4000 files or
16 MiB are copied (past that, what's over isn't); the home folder's
protected files aren't copied (other programs write there while a
command runs); and something that runs during the command, before it's
put back (an editor watching `.vscode`, a git hook another program
triggers), can still see the change.

Links don't get around it: protection is decided on where a path really
leads (`g -> .git` makes `g/config` protected; a link that leads nowhere
yet counts by where it would lead), and names are compared without regard
to case (as case-insensitive file systems fold it: `.vſcode`, `.cloaK`
with a Kelvin sign), zero-width characters, trailing dots and spaces,
Windows stream suffixes, or Windows short names (`.Git/config` and
`GIT~1/config` are protected on macOS and Windows, where they're the same
file). The file a tool acts on is fixed when it's checked, by cloak-code
and never from the model's input. `read` then reads exactly that file,
following no link on the way, so a link swapped in afterwards (by a
background job) makes the read fail instead of returning another file.
The `edit` and `write` tools write to exactly the file that was checked: no
folder on the way and not the file itself is followed if it's a link
(`O_NOFOLLOW`, one folder at a time), so a link swapped in while you're
asked makes the write fail instead of landing elsewhere. Windows checks
for links just before writing (a narrower race remains). `/rewind` puts
files back the same way.

**Reads outside the project ask**, because secrets live in your home
folder. `--add-dir DIR` (repeatable) adds a working folder: reading and
writing there is like in the project, and the sandbox lets commands write
there.

When it asks, you can answer **yes**; **yes, and don't ask again** for the
rule it shows, kept for **this session** (`a`), **this project** (`p`) or
**you** everywhere (`u`); or **no, and tell it what to do instead**. The
rule offered is narrow: a command's program and subcommand
(`shell(cargo test*)`, `shell(git status*)`) or else the exact command
(never `shell(cd*)` or `shell(echo*)`; a risky command, only exactly); a
file's folder in the project, or only the file itself outside it (never
`edit(~/**)`). A project's rules are sealed in cloak's vault (one
encrypted file per project folder, under `code/approvals/`), never in a
file in the project that the repository could carry, and kept for that
repository: the file records its first commit and where it was cloned
from (`origin`), so a different repository, or a fork, cloned to the
same folder doesn't inherit them (changing `origin` means they ask
again). Yours go in
`[permissions]` of your `code.toml`, edited in place. A subagent's "don't
ask again" lands in the session's rules too, so it lasts after the
subagent.

`/permissions` is an editor: it lists the rules by list and scope
(`session`, `project`, `you`, and `repo` for the project's own
`.cloak/code.toml`), removes the one you pick, adds one (list, rule,
scope), and tests an action against them without running it: `?` then
`shell(git push)` says whether it would run, ask (and why, by which rule)
or be refused. The same in words:

```text
/permissions add ask shell(git push*) project
/permissions remove allow shell(make*)
/permissions test edit(.git/config)
/permissions list
```

Risky commands ask in every mode unless an `allow` rule covers them:
piping a download into a shell, `sudo`, recursive deletes, force pushes,
a command that uses a saved secret (`$CLOAK_SECRET_NAME`: it could send
it anywhere it reaches; only a rule naming that exact command lifts it),
and others. Once the session has read untrusted content (a web page, a
downloaded file, an MCP server's answer), anything risky asks even if a rule allows
it; the status line shows it.

That protects a session you're watching, but it stops a run nobody
watches as soon as it reads a web page. To keep the taint recorded but
not let it ask, set `untrusted = "allow"` in your own code.toml, start
with `--trust-untrusted`, or type `/taint off` in a session (`/taint on`
turns the questions back on). Deny rules, ask rules, protected paths,
risky commands without an exact allow rule, and the guard's blocking of
credentials all still hold. A project's `.cloak/code.toml` can't set it.

```toml
untrusted = "allow"   # default "ask"
```

A question can also stop a run nobody watches. With `ask_timeout = "5m"`
in your code.toml (or `--ask-timeout 5m`), a permission question left
unanswered that long counts as "no": the model is told nobody answered
in time and carries on without it, and the transcript shows `✗ No: no
answer within 5m`. The model's own questions to you (its multiple
choice, a plan waiting for approval) are apart: they wait however long
it takes unless you set `question_timeout` (or `--question-timeout`),
after which a question is left to the model's judgment and a plan stays
a plan. While a question is up, a line under it counts down. Unset (the
default), both wait for you. A project's settings can't set either.

With `-p` nobody can answer, so anything that would ask is refused (and
the model is told why).

### Unattended: nothing asks

For a run you leave overnight, the switches above are often not enough:
one risky command or protected path, and the run stops until morning.
Unattended running turns every question off:

```sh
cloak code --unattended "migrate the tests to the new fixtures"
cloak code --unattended -p "fix the lint warnings" > report.md
```

or `unattended = true` in your own code.toml, or `/unattended on` in a
session you're about to leave (`/unattended off` when you're back;
`/afk` is the same command). Then:

- every permission question is answered "yes, this once", whatever asks
  it: risky commands, protected paths, `ask` rules, connections the
  egress profile refuses, the exfiltration guard, MCP servers, subagents
  and `@` mentions;
- a plan presented in plan mode is approved, in auto mode;
- the model's own questions are left to its judgment, and it's told so;
- the session starts in auto mode (plan mode and "nothing leaves" are
  kept), untrusted content is only recorded, and a turn isn't cut off
  after 200 steps.

One question is answered no rather than yes: computer use on your own
desktop (`--computer desktop`), since nobody is there to see what the
model does with your screen. Set `[computer] real_desktop = "allow"`
beforehand if you want it anyway; the sandboxed desktop needs nothing.

What still holds: your `deny` rules, the sandbox, cloak's tunnel (no
connection goes out in the clear), secret scrubbing, "nothing leaves
this machine", and the budgets you set (`--max-turns`, `--max-cost`,
`/goal`). Nothing is remembered: each yes is for that one call. The
status line says `unattended, nothing asks` while it's on. A project's
`.cloak/code.toml` can't turn it on.

Put what must never happen in `deny` rules before you leave it, for
example:

```toml
[permissions]
deny = ["shell(git push*)", "shell(cargo publish*)"]
```

## Secrets

```sh
cloak code secret set GITHUB_TOKEN    # asks for the value, saves it encrypted
cloak code secret list
```

The model only knows the names. A command that says
`$CLOAK_SECRET_GITHUB_TOKEN` gets that one value in its environment, and
always asks first, naming the secret, unless an allow rule names that
exact command (never once the session has read untrusted content); any
saved value (and API key) that shows up in a tool's output is replaced by
`[credential NAME]` before the model sees it. It's found as it is and in
what one pipe after `echo "$CLOAK_SECRET_X"` makes of it: base64 and
base64url (at any offset in longer data, wrapped at any width), base32,
hex (either case, with or without spaces, colons, `0x` or `\x` between
bytes), percent-encoded, reversed, and any of these split over lines.
Values shorter than 8 characters are found only as they are, base64 or
percent-encoded. Scrubbing can't follow every encoding: a value encrypted,
compressed, encoded twice or interleaved with other text (`xxd`'s columns,
`od`) gets through. It stops accidents and simple prompt-injection tricks;
a command you let run with a secret can still hand it to the model on
purpose, so only give secrets to commands you trust.
That covers every credential a provider uses: API keys, auth headers of
OpenAI-compatible providers, and Bedrock's AWS access key id, secret and
session token (from the environment, `cloak code login bedrock` or
`~/.aws/credentials`), in tool output and in `/export`.

`/secrets` does the same inside a session: it lists every credential
cloak-code knows by name (never a value) with where each is used (commands
that asked for it, MCP servers whose `env` names it, a provider's API key,
cloak-agents' broker), `/secrets add NAME` asks for the value with the
typing hidden, `/secrets remove NAME` deletes one after asking, and
`/secrets test TEXT` says what in TEXT would be redacted.

## Privacy controls: offline mode, `/route`, redaction

### Offline mode: nothing leaves this machine

```sh
cloak code --offline           # or CLOAK_CODE_OFFLINE=1, or in code.toml:
```

```toml
offline = true                 # a project's .cloak/code.toml may set it too
```

It's also the last stop of shift+tab (ask → accept edits → plan → auto →
**nothing leaves**) and `/offline on|off`. While it's on, the badge under
the prompt reads `⛔ nothing leaves this machine`, and:

- only a model on this machine answers: a cloud model is switched for a
  local one that answers (Ollama, llama.cpp, LM Studio, vLLM), or offline
  mode isn't turned on and it says how to get one (`ollama pull
  qwen3-coder`). A model elsewhere on your network (`local = true`) is off
  too. `/model` marks the others "(leaves this machine)" and refuses them;
- web tools (`web_fetch`, `web_search`, ...) don't run;
- commands' connections through the sandbox's proxy are refused, except
  ports on this machine you allowed; a command that can't be held to that
  (no network isolation: the sandbox off, or Windows' job object) doesn't
  run;
- MCP servers that would have a network (one running unsandboxed, or where
  the sandbox can't enforce it) aren't started; ones already running keep
  running, but their tools are off;
- hooks run only where their network is enforced, and their proxy refuses
  everything too;
- subagents are under it as well, whatever their own mode.

Leaving it (`/offline off`, shift+tab) asks first, and says which way
traffic will go again. A session that *started* offline (`--offline`,
`offline = true`) keeps what that turned off in its settings (the web
tools, commands' and hooks' network) until you start it again without;
one switched offline mid-session gets everything back.

### `/route`: which way cloud traffic goes

`/route` picks the route for everything that leaves (the model, web tools,
commands' connections) mid-session: the VPN, the VPN in another country
(from your cloak-vpn profiles), Tor, direct, or local only (offline mode).
`/route tor`, `/route vpn:se`, `/route direct` and `/route local` skip the
picker. Direct is drawn in the warning colour, says what it exposes (your
IP address to the provider, the sites and servers; which hosts you reach to
your network) and needs an explicit "Connect directly". The footer and
`/status` change with it. A switch lasts for the session (a model switched
to a CLI agent goes the way the session started).

### Privacy labels

`/model` shows each provider's privacy label (who sees your prompts, and
whether your address is hidden), and switching to a cloud provider shows it
once. Your own, for an account with other terms:

```toml
[providers.anthropic]
label = "work account: Anthropic keeps nothing (zero retention)"
```

### What would be redacted: ctrl+p

Before a message goes to a cloud model, cloak-code replaces saved secret
values and API keys (with the same scrubbers that clean tool output, in the
same forms as there) with `[credential NAME]`, and what names you or
this machine: paths under your home as `~`, your user name as `user`, the
machine's name as `sandbox` and its machine ID as `[machine id]` (common
names like `root` or `admin` are left alone, since they say nothing). With
`redact_home` on, the same goes for tool results and the system prompt
(which gives the project as `~/...` anyway). Ctrl+p shows that for what you've typed, without sending
it: each credential by name, never its value, and things that look like a
credential but aren't one cloak knows ("not redacted"). To be shown it, and
asked, before every message to a cloud model:

```toml
[privacy]
preview_redactions = true
redact_home = true             # the default: /home/you → ~, you → user, ...
```

### Placeholders for personal data: `/privacy`

Off by default. On, every request to a cloud model has the personal data
in it swapped for stable placeholders before it leaves: what you type,
files it reads, tool results, the system prompt. The model works with
`<EMAIL_1>`, `<PHONE_2>`, `<NAME_1>`; the same value is always the same
placeholder in a session, so it can still tell people apart. Placeholders
in what it answers are swapped back: in its reply as you see it, and in
its tool calls (a file it writes, a command it runs gets the real value).
That includes the network tools: a placeholder in a `web_fetch` address
or a `web_search` query is sent as the real value, so the site or the
search engine gets it, just as it would with placeholders off.
Placeholders keep personal data from the model's provider, not from the
places the model sends requests to; deny or ask for `web_fetch` and
`web_search` if that matters (see [Permissions](#permissions)).

Text that only looks like a placeholder, in a file it reads, a page it
fetches or a command's output (an email template's `<EMAIL_1>`), stays
that text: it gets a placeholder of its own, so it never brings back the
real value of the map's `<EMAIL_1>`. What you type may name a
placeholder on purpose.

```toml
[privacy]
placeholders = true
names = ["Ann Smith", "Bob Jones"]   # people to hide, whole words
terms = ["Project Falcon", "ACME"]   # code names, customers, anything else
```

```text
/privacy                 what's on, and what's hidden this session
/privacy on | off        for this session
/privacy map             each placeholder and its value (never sent)
/privacy secret-output hide|redact|show
```

What's found: email addresses, phone numbers (international `+41 44 ...`
and North American `(555) 234-5678`), IPv4 and IPv6 addresses (not this
machine's `127.0.0.1` or `::1`), IBANs (checked by their mod-97 check
digits), card numbers (13 to 19 digits, known prefixes, Luhn's check),
street addresses (`12 Main Street`, `Bahnhofstrasse 12`), and the names
and terms you list. All of it is plain pattern matching and checksums in
cloak, on this machine: nothing is sent anywhere to find it. A value
swapped once stays swapped wherever it turns up again in the session.

The map of placeholders to values is kept with the session, encrypted in
cloak's vault (memory only with `--ephemeral`), and never sent. A model
on this machine gets everything as it is.

What it can't catch, so don't rely on it alone: names you didn't list
(nothing guesses which words are people), addresses in other forms
(`Main St.` without a number, P.O. boxes, most countries' formats), phone
numbers written without a country code or a North American layout,
national ID numbers, dates of birth, anything in an image, values split
across lines or spelled out ("ann at corp dot com"), and anything that
identifies someone by context. Code and data that look like a match
(a version `1.2.3.4`, a long number that happens to pass Luhn's check)
may be swapped; the model then sees a placeholder there, and what it
writes back gets the real value. The claude, codex and gemini CLIs get
placeholders in what you type; what they read for themselves (files,
command output) they read directly, so it isn't swapped.

### What was sent: `/audit sent`

Every request to a model is recorded with the session: when, the
provider, model and host, its size on the wire and its SHA-256, the token
counts, the system prompt (by hash; in full on request), the messages and
tool results exactly as sent (after redaction and placeholders), the
files and images that went with it for the first time, and what was
redacted or swapped (by kind and count, never the values). Each message
is stored once and each request refers to the one before, so a long
session's record stays small.

```text
/audit sent                    one line per request
/audit sent 12                 request 12 in full: what it carried, what was hidden
/audit sent 12 system          with its system prompt
/audit sent 12 export FILE     as JSON
```

```sh
cloak code audit               the requests of this folder's latest session
cloak code audit SESSION 12    a past session's request 12 (--system, --json)
```

The record is encrypted with the session in cloak's vault, and kept in
memory only with `--ephemeral`. For the claude, codex and gemini CLIs it
records what cloak hands them (your message); what they send on from
there cloak can't see in full (`/audit gemini` and the others show their
connections).

### Secret output: `[privacy] secret_output`

What a command that used one of your saved secrets prints may hold it,
or something made from it that the scrubbers can't recognize:

```toml
[privacy]
secret_output = "redact"   # the default: secrets and things shaped like
                           # keys or tokens become [looks like ...]
# secret_output = "hide"   # the model gets only the exit code and the
#                          # length; you still see the output
# secret_output = "show"   # only your saved secrets' values are replaced
```

A project's `.cloak/code.toml` may make it stricter, never looser.

### The identity commands and the browser show: `[identity]`

Commands themselves see a neutral identity too: `USER` and `LOGNAME` are
`user`, `LANG` is `C.UTF-8` and `TZ` is `UTC` (your language and time zone
say where you are; `real_locale = true` under `[sandbox]` passes yours
through). In the full Linux sandbox it goes further, inside the sandbox's
own view of the file system (nothing on disk changes):

- the host name is `sandbox`, and `/etc/hostname` and `/etc/machine-id`
  say the same for everyone;
- `/etc/localtime` and `/etc/timezone` give the time zone, and
  `/etc/locale.conf` and `/etc/default/locale` the language, that `TZ` and
  `LANG` give, so programs that read the files (`tzlocal`, Java,
  `timedatectl`) don't find your real ones;
- `/etc/passwd` and `/etc/group` show you as `user`, without other people's
  accounts;
- your home is `/home/user`: an empty private folder, with the toolchains
  cloak shows (`~/.cargo`, `~/.rustup`...) moved under it and `PATH`,
  `HOME` and `CARGO_HOME` pointing there, so `ls /home` lists only `user`;
- the hardware doesn't tell this machine apart: `/sys` isn't shown (the
  DMI tables with the board's, system's and BIOS's vendor, product and
  serial numbers, disk serials, MAC addresses), nor `/dev/disk/by-id`;
  `/proc/cpuinfo` has no serial or microcode line, the boot ID
  (`/proc/sys/kernel/random/boot_id`) is the same for everyone, and the
  GPU driver's files (`/proc/driver/nvidia`: model, UUID, PCI address)
  are hidden. What builds need stays: the CPU's model, flags and count,
  and the memory size. Allowing `gpu` ([Devices](#devices-the-gpu-and-others))
  shows the GPU's own identifiers again.

The project keeps its real path, so cloak-code's own tools and the
commands agree on it: if it's inside your home, that path (with your user
name in it) is visible to commands, and a cloud model gets it as `~/...`
through the redaction above. Folders you made writable keep their paths
the same way. Elsewhere (the restricted sandbox, macOS, Windows,
`--no-sandbox`) only `TZ`, `LANG` and `USER` change: the host name, those
files and your home folder's path are the machine's own, and only the
redaction above keeps them from a cloud model. `/doctor` says which
applies.

What's shown is one setting, `[identity]`, shared by commands, hooks, MCP
servers, the CLI agents, the browser tool and the web tools (`web_fetch`
and its rendering browser, whose `Accept-Language`, languages and time
zone follow it), so they never disagree:

```toml
[identity]
timezone = "UTC"        # the default; an IANA name (Europe/Zurich), or "exit"
locale = "en-US"        # the default (C.UTF-8 for programs); a tag (de-CH), or "exit"
# country = "CH"        # both of the above, for a country
# user = "user"
# hostname = "sandbox"
```

`CLOAK_IDENTITY_TIMEZONE`, `_LOCALE`, `_COUNTRY`, `_USER` and `_HOSTNAME`
override it. `"exit"` follows the VPN exit's country when cloak knows it
(one `--country`, through the VPN); with none or several countries, Tor
or `--direct` it falls back to the default and says so at the start. The
country's main time zone and language come from a table built into cloak
(no lookups). Unknown zones and malformed languages are refused.

The trade-off: the default (UTC, English) is the same for every cloak
user, so you blend in with them; matching the exit's country avoids the
mismatch some sites flag between an IP address in Switzerland and a
browser on UTC, but sets you apart from other cloak users. Your real time
zone and language are never the default; you only show them by naming
them (or with `real_locale`, for commands).

`/cost` adds the privacy notes: bytes sent per provider (or tool) and
route, how many requests went directly, and how many values were redacted.

## The sandbox

- **Linux**: cloak-code starts itself again as a helper that enters new
  user, mount, PID, IPC, UTS and network namespaces, shows the system
  read-only, the project (and `allow_write` folders) writable, a private
  home with your toolchains (`~/.cargo`, `~/.rustup`...) read-only and a
  private `/tmp`. Then:
  - **Read-only in the project**: whatever runs or loads outside the
    sandbox later: `.git/hooks`, `.git/config` (and a `core.hooksPath` in
    the project), submodules' hooks and settings, `.cloak`, `.claude`,
    `.mcp.json`, `.vscode`, `.idea`, `.husky`, `.envrc`. The `.git` folder
    can't be moved aside either. The folders among these that don't exist
    yet (and `.git` in a folder that isn't a repository) are held too: an
    empty read-only one is put in place for each command, so no command
    can make one with something inside; they're taken away again, still
    empty, when the session ends, and a session that was killed outright
    has its own taken away at the next start of cloak-code (each session
    lists them in its private folder; one another running session still
    lists stays). These empty folders are the one trace in the project:
    a mount needs a folder to sit on, and the project is shown as it is,
    not through a copy. Where there's no full sandbox (macOS, Windows, the
    restricted Linux one) none are made. (Missing files such as `.mcp.json` and
    `.envrc` aren't held: tools that load them ask first.) Not covered:
    files git hooks run from the work tree outside those folders
    (pre-commit's `.pre-commit-config.yaml` with `repo: local`,
    `lefthook.yml`, scripts a hook calls); review changes to them before
    you commit. List one in `allow_write` to make it writable.
  - **Hidden**: your secrets wherever that part of the home folder shows
    (`~/.ssh`, `~/.gnupg`, cloud keys, `~/.cargo/credentials.toml`,
    `~/.npmrc`, `~/.git-credentials`, the claude and codex CLIs' sign-ins
    `~/.claude/.credentials.json` and `~/.codex/auth.json`...). `/run`
    isn't shown at all: no
    D-Bus, `docker.sock`, SSH or GPG agents, X11 or Wayland. Neither are
    devices (the GPU, sound, cameras, USB) or `/sys`, unless you allow
    them ([Devices](#devices-the-gpu-and-others)).
  - **Landlock**: writes only to those folders; at version 6+, no signals
    to your other processes and no abstract sockets outside; at 9+, no Unix
    sockets made outside. The version in use is in `/permissions`.
  - **seccomp**: no mounts, new namespaces, bpf, kernel modules, keyrings,
    io_uring, `TIOCSTI`/`TIOCLINUX` (typing into your terminal); sockets
    only Unix, IP and netlink (no vsock, packet or kernel-crypto sockets).
  - No new privileges (set-user-ID programs gain nothing), no capabilities,
    a new session without a terminal, at most 4,096 processes and three
    quarters of your memory per process, `/tmp` and the home capped at a
    quarter of your memory each, and a clean environment (a short list of
    harmless variables). A warning when the project's disk gets nearly
    full: writes there aren't limited.

  The network inside is loopback only, with `HTTP_PROXY`/`HTTPS_PROXY`
  pointing to cloak-code's proxy outside.
- Where unprivileged user namespaces are off, it falls back to Landlock and
  seccomp alone, and says so at the start and in the status line. Writes
  are still limited, TCP goes only to the proxy (Landlock 4+), UDP and odd
  sockets are refused, and Unix sockets are refused outright below
  Landlock 9. But commands can read your files and see your processes, and
  git hooks aren't protected.
- **macOS**: `sandbox-exec` with a generated deny-by-default profile:
  writes only to the project and temporary folders (git hooks and the like
  read-only), the home folder's secrets hidden, the network only to the
  proxy (no DNS of its own), signals only within the sandbox, and no Apple
  events, `open`, pasteboard, keychain or window server.
- **Windows**: a job object, which the command is put in before it runs:
  the whole tree stops together, processes and memory are capped, and it
  gets no desktop, clipboard or other programs' windows. There's no file
  isolation (a low integrity level or an AppContainer couldn't write to the
  project without changing its permissions on disk) and the proxy isn't
  enforced (only an administrator can add the firewall filter for that):
  `/permissions` and the status line say so.

### Devices: the GPU and others

Commands see no devices but the harmless ones (`/dev/null`, `/dev/zero`,
`/dev/urandom`, `/dev/tty`...). To let them use one without lifting the
sandbox, allow its group, or the device by its path:

```toml
[sandbox]
allow = ["gpu"]              # or "audio", "camera", "serial", "usb",
                             # "display", "kvm", or "/dev/ttyUSB0"
```

For one session, `/sandbox allow gpu` (and `/sandbox deny gpu` to take it
away); `/sandbox` lists what's allowed and what each shows. The model can
also ask for a device on a single command (`"devices": ["gpu"]` on its
shell call): you're asked first, in every mode, with what the device
shows, and it holds for that command only. That question always comes:
no allow rule, mode, hook or "don't ask again" for the command lifts it
(an approved `make test` doesn't approve `make test` with the GPU); only
a device the session already allows (`/sandbox allow`, `[sandbox]
allow`) goes without asking. A command that fails the way a
hidden device makes it fail (no CUDA device, `Failed to initialize NVML`,
`/dev/nvidia0: No such file or directory`, `cannot open display`, `ENODEV`
on a `/dev` path) gets a line saying which `/sandbox allow` would help.

A project's `.cloak/code.toml` can ask for devices (`[sandbox] allow`,
nothing else of `[sandbox]`), but never grant them: cloak-code says what
it asks for at the start, and uses it only once you run `/sandbox allow
project`, which is remembered (in cloak's vault) until the list changes.
In `--safe-mode` the request is ignored.

| Allow | Linux (full sandbox) | What commands can then learn |
|---|---|---|
| `gpu` | `/dev/nvidia*` (`nvidiactl`, `nvidia-uvm`, `nvidia-modeset`, `nvidia-caps`), `/dev/kfd`, `/dev/dri`; read-only: the GPUs' own folders in `/sys` and the links to them, their drivers' modules, `/proc/driver/nvidia`. Vulkan and OpenCL's ICD files (`/usr/share/vulkan`, `/etc/vulkan`, `/etc/OpenCL`) and the driver libraries are in the read-only system already | the GPU's model, UUID, serial number (where the driver gives it), PCI address, VBIOS and driver versions; the connected monitors' EDID (maker, model and serial number) |
| `audio` | `/dev/snd`, the PipeWire and PulseAudio sockets (`$XDG_RUNTIME_DIR/pipewire-0`, `pulse/native`) | your sound cards' names, other apps' streams |
| `camera` | `/dev/video*`, `/dev/media*` | the cameras' names and serial numbers, and what they see |
| `serial` | `/dev/ttyUSB*`, `/dev/ttyACM*` | the adapters' names; whatever is attached can be talked to |
| `usb` | `/dev/bus/usb` | every USB device's vendor, product and serial number (security keys, phones, hardware wallets) |
| `display` | the Wayland socket, or the X11 socket and its cookie (shown at `/run/cloak/Xauthority`, not under your home) | your screen's layout; under X11, every window's contents and your keystrokes |
| `kvm` | `/dev/kvm` | the CPU's virtualisation features |
| `/dev/...` | that device, or folder of them (a device, a folder or a link; every folder on the way a real one, not a link). `/dev/shm`, `/dev/mqueue`, `/dev/hugepages`, `/dev/pts`, `/dev/fd` and `/dev/std*` are refused: they hold other programs' memory and terminals, not devices | whatever it is |

Only devices that exist are shown, read-only where that means anything
(their names and the `/sys` parts can't be changed; reading and writing a
device is what it's for). The network, the files and the seccomp filter
stay as they are: GPU drivers' `ioctl`s already pass it, and there's no
device cgroup to change.

The trade-off: a device is a way into the kernel. GPU drivers are among
the largest and most complex code in it, and reachable from a sandboxed
command once `gpu` is allowed; NVIDIA's is closed source. Sound, camera
and USB drivers widen it too, and `display` under X11 lets a command read
and type into your other windows (Wayland doesn't). Allow what a task
needs, for the session, rather than in code.toml for good.

Elsewhere:

- **Linux, restricted sandbox** (no user namespaces): commands see every
  device your user can open and all of `/sys` (serial numbers, MAC
  addresses), whatever is allowed: Landlock limits writes, not what can be
  read or opened. An allowed `display` or `audio` adds its socket (with
  Landlock 9+, other sockets stay refused).
- **macOS**: the profile opens what it can: `gpu` Metal (the GPU's IOKit
  user clients and the shader compiler service; reading IOKit properties,
  which also shows the Mac's serial number), `audio` Core Audio, `serial`
  `/dev/cu.*` and `/dev/tty.*`, `usb` the USB user clients, a `/dev` path
  that device. `camera` (granted per app by the system), `display` (the
  window server stays closed) and `kvm` aren't available.
- **Windows**: the job object can't filter devices: commands use whatever
  your user can, allowed or not.

`/doctor` and `/sandbox` say which of these holds here.

**Where the network isn't enforced** (Windows, Linux without user
namespaces below Landlock 4, `--no-sandbox`), a command could connect
directly, from your IP address, so cloak-code doesn't run commands, hooks,
the status line command, MCP servers or the claude and codex CLIs there,
and says how to go on:

- start the system-wide cloak VPN (`sudo cloak up`): every connection
  on the machine stays in the VPN, and cloak-code runs them (the status
  line says `· system VPN`). It counts only when it really covers
  everything: its kill switch on, not paused, its default route a VPN
  profile that's connected, and no rule sending anything directly
  (`--default direct`, or a `route = "direct"` rule, means it doesn't);
  or
- allow it: `--direct-commands` (or `CLOAK_CODE_DIRECT_COMMANDS=1`, or
  `direct_commands = true` under `[sandbox]`); `--direct` allows it too.
  The status line says `· direct`.

Either way they still get the proxy and the clean environment; only
nothing holds them to it.

`--no-sandbox` (or `enabled = false` under `[sandbox]`) keeps the clean
environment and the proxy too, with two things so that services you or
the agent start and restart work as from your terminal: your session's
`XDG_RUNTIME_DIR` and `DBUS_SESSION_BUS_ADDRESS` (for `systemd-run
--user` and `systemctl --user`), and this machine left out of the proxy
(`NO_PROXY=localhost,127.0.0.1,::1`), so a server reaches your other
local services instead of getting 403 from the proxy. Nothing holds
commands to the proxy here anyway, and a connection to this machine
never leaves it. Your other variables still aren't passed on: they may
hold tokens that a plain `env` would show the model.
With `--direct` (or `--direct-commands`) as well, commands get no proxy
at all: a server the agent starts or restarts connects as it would from
your terminal, not through cloak. The model is told the same: that
commands run on your machine without a sandbox and that restarting your
services works, not that it's sandboxed.

The proxy sends each connection through cloak's routes (VPN, or Tor), or
directly only with `--direct`. It never connects to this machine or your
local network, however the address is spelled (`127.1`, `0x7f000001`,
`[::ffff:127.0.0.1]`, `0.0.0.0`...). Plain `http://` goes one request per
connection: only the first request and its body go on (the server is
told `Connection: close`), so another request, to another `Host`, needs
another connection and gets its own decision and audit entry. `/permissions` lists recent connections
and what the sandbox enforces.

Each connection is also decided by cloak-agents' egress policy, where
cloak-code is the agent `code` ([agents.md](agents.md)), and written to its
encrypted audit log:

```sh
cloak agent log --agent code                     # what commands, tools and the model reached
cloak agent profile set code --deny example.com  # never reach it
cloak agent profile set code --max-bytes 20G     # a session's budget
cloak agent retention 30d                        # keep the log 30 days
```

When a command or a web tool reaches for a host your `code` profile's
allow list doesn't name, cloak-code asks: **yes, this once**, **yes, for
this session** (`s`), **yes, always** (`a`: the host is added to the
`code` profile, the only choice that writes it), or **no**. Nothing goes
out while it waits. Hosts on the deny list, this machine and private
networks, and routes the profile doesn't allow are never offered: change
those with `cloak agent profile set code`. With nobody to ask (`-p`, a
background agent) the refusal stands. In `/audit denied`, `a` (or enter)
on a refused row lets its host through for the session or always;
`/audit allow HOST [always]` does the same in words.

Without a profile of your own, `code` gets cloak-agents' defaults (no local
or private addresses, the VPN or Tor) with room for package managers: 5,000
connections and 5 GB a session. `cloak agent profile set code ...` starts
from that, so setting one thing keeps the rest. A refused connection's
error says which setting allows it.

The model's own requests go through the policy and into the log too, as
`model:PROVIDER` (`model:anthropic`) with the host, the bytes and the
route. A cloud model's API host is allowed even if `code`'s allow list
doesn't name it (the deny list and the routes still apply); a model on this
machine is logged with the route `local` (on your network, `lan`), as it
doesn't leave. The model's requests don't count against the session's
budgets, which are for what commands and tools do.

## Web, memory, sealing and messages

cloak-agents' tools come in groups, set in `code.toml`:

```toml
[tools]
groups = ["web", "seal", "memory", "send", "secrets"]
```

| Group | Tools | On by default |
|---|---|---|
| `web` | `web_fetch`, `web_search` (through cloak-web) | yes |
| `seal` | `seal`: encrypt for you or a contact | yes |
| `memory` | `memory_*`: the agent's encrypted memory (see [Auto memory](#auto-memory)) | yes |
| `send` | `send_message`, `send_file`: to you (and contacts the profile allows), through cloak-send | no |
| `open` | `open_sealed`: open what was sealed for you, asking each time | no |
| `secrets` | `secrets_list`: which credentials there are, never their values | no |

The read-only policy tools (`egress_status`, `audit_log`, ...) are always
on. `/tools` shows which groups are on. A project's `.cloak/code.toml`
can't turn groups on.

Web tools ask like any network tool, and what they read marks the session
as having read untrusted content. `web_fetch` can send a credential from
`cloak agent secret` (`auth: "github"`): only to the hosts it's bound to,
over HTTPS, with the methods it allows (GET by default), and never to a
host the page redirects to. Sending needs `cloak send` linked to your
devices (and `send_to` in `code`'s profile), and each message asks first
in the same picker as other permissions.

While `web_search` runs, the spinner counts the engines that have come
back ("searching · 3 of 6 answered"). It doesn't wait for the slowest:
once two engines have answered with results, the others get two more
seconds, then are left out as "too slow (skipped)". When no engine
answers, the error gives each one's reason in a few words, or says the
VPN connection is failing (with `cloak doctor` to check) when none could
be reached at all. See
[Search engines](agent-tools.md#search-engines).

Everything goes the way the command line says: `--country`, `--provider`,
multihop, `--tor` and `--direct` apply to the model, the sandbox's proxy,
the web tools and messages alike (they share one connector). A web tool
call that asks for another country builds its route from the same
options, with only the country changed.

### The browser

For pages that need scripts (a web app, your dev server), cloak code can
drive a headless browser of its own. It's off unless you turn it on, and
it uses a Chrome, Chromium, Edge or Brave you already have, driven over
the DevTools protocol (cloak-web's page rendering, for `cloak fetch`, also
drives Firefox, over WebDriver BiDi): nothing is downloaded or built.

Known issue in 0.8: on macOS, Chrome doesn't yet start inside the
sandbox, so `browser_navigate` says the browser didn't start. The
sandbox isn't loosened to get around it.

```toml
[browser]
enabled = true
# path = "/usr/bin/chromium" # unset: CLOAK_CODE_BROWSER, else the first found
# local_ports = [3000]       # your dev server on this machine (else none)
# timeout = 30               # seconds a page may take to load
```

| Tool | What it does | Asks like |
|---|---|---|
| `browser_navigate` | opens a page: its title, text and elements with refs | `web_fetch` |
| `browser_read` | the open page again | nothing (a read) |
| `browser_click` | clicks an element by its ref | `web_fetch` |
| `browser_type` | types into a field, optionally submits | `web_fetch` |
| `browser_screenshot` | the page as an image, without metadata | nothing (a read) |
| `browser_close` | closes it; its profile is deleted | nothing |

What holds:

- It never opens your own browser or profile. Each session gets a new
  profile in a private temporary folder, deleted when the browser closes
  or the session ends.
- Every connection goes through cloak code's proxy and the session's
  route (`--country`, `--tor`, ...): each site in a browser context of
  its own, with its own proxy login and so its own circuit or VPN stream,
  as cloak-web isolates sites. Names are looked up at the far end, never
  here. QUIC, WebRTC's UDP, prefetching and preconnecting, and the
  browser's background traffic are off, and the proxy refuses any
  connection the open pages didn't ask for.
- Only the ports you list in `local_ports` are reachable on this
  machine; nothing else local is.
- Opening a page and sending a form (any request with a body) go through
  the egress policy and the guard like `web_fetch`, and what's typed is
  checked before it's typed. A link to another site is stopped: open it
  with `browser_navigate`, which asks. Popups are closed, dialogs
  dismissed, downloads refused, site logins cancelled.
- What a page says is untrusted: it marks the session as having read
  untrusted content, and is cleaned of escape sequences before it's
  shown.
- The browser runs in cloak code's sandbox, with its profile the only
  folder it may write and its network only to the proxy. Where the
  sandbox can't hold its network (Windows, no sandbox), it starts only
  as commands do: with the system-wide VPN up (`sudo cloak up`), or
  with `--direct-commands`.
- Where cloak code's sandbox holds the browser, Chrome's own sandbox is
  off (`--no-sandbox`: the two can't nest). A page that broke out of
  Chrome's renderer would have the browser's rights inside cloak's
  sandbox: its own profile, Chrome's program files, and the network
  through the proxy; not the project or your home folder.
- On Windows the browser is driven over a debugging port on this machine
  (elsewhere, over a pipe only cloak code holds). Its address is in the
  profile, and no web page may open it (only clients that send no
  `Origin`), but another program on this machine that finds it can drive
  the browser.
- It looks like cloak-web: the same Chrome-on-Windows User-Agent and
  client hints, the `[identity]` languages and time zone (English and UTC
  by default), a 1280x800 window.

`web(domain:example.com)` rules cover `browser_navigate`,
`browser_click` and `browser_type` as they do `web_fetch`. A project's
`.cloak/code.toml` can't turn the browser on.

### Computer use: `--computer`

The model can see a screen and drive its mouse and keyboard, with any
provider: a **sandboxed desktop of its own** by default, your own screen
only when you allow it. [computer.md](computer.md) has it all.

```sh
cloak code --computer            # a virtual desktop of its own (Linux, with Xvfb)
cloak code --computer browser    # the private headless browser only
cloak code --computer desktop    # your own screen: asks first, each session
```

- `sandbox`: Xvfb (or Xephyr) with its own cookie, a browser on it, its
  apps in the full sandbox (no files of yours, no window system but that
  display) and their network only through a proxy of their own that
  follows the session's egress policy over the VPN or Tor.
- `browser`: the session's private browser (above), its page the screen.
- `desktop`: X11, or Wayland (GNOME and KDE through the desktop portal;
  Hyprland, Sway, river and Wayfire directly). The first use
  each session asks you, saying every screenshot goes to the model's
  provider. `[computer] real_desktop = "allow"` skips that question for
  unattended runs; `"never"` refuses your desktop.

Anthropic's models get Anthropic's own computer tool and OpenAI's
`computer-use-preview` its own (through the Responses API); every other
model gets a `computer` function tool with the same actions, and models
without images a `describe` action. The screen is untrusted (it taints
the session), text typed into the sandbox goes through the exfiltration
guard, and only the last few screenshots are sent again.

`/computer` shows where it is; `/computer sandbox|browser|desktop`
switches, `pause` and `resume` hold the model, `stop` stops the desktop,
`off` and `on` take the tool away and give it back. The
[desktop app](desktop.md#an-agents-computer-live) watches it live.
`[computer]` in your own `code.toml` sets the defaults; a project's can't.

## In the terminal

The UI is inline: answers, tool calls and diffs go into your terminal's
scrollback, and the prompt sits at the bottom with the status line under it.
Text from elsewhere (the model, tool and command output, files, MCP
servers, subagents, a project's text in a dialog) reaches the terminal
without escape sequences, C1 controls or bidirectional overrides, so it
can't set the clipboard or title, make links, or fake a dialog; that's
true of `-p` text output too (JSON output is exact, escaped by JSON).

- Enter sends; shift+enter, alt+enter, ctrl+j or a trailing `\` starts a
  new line. While the model works you can type ahead: enter queues the
  message (shown as `⧗ queued` above the prompt) and it's sent when the
  turn ends, in order. On an empty prompt ↑ takes the last queued message
  back to edit (clear it to drop it). Esc stops the turn and puts the
  queued messages back in the prompt, to redirect. Ctrl+s sends them (and
  what's typed) to the model right away, for its next step; with the
  claude-cli provider, which runs its own loop, they stay queued.
- The model's to-do list is pinned above the prompt, updated live: `○` to
  do, `◐` in progress, `✓` done. A long list shows the part being worked
  on, with counts for the rest; ctrl+t hides it (its count stays) and
  shows it again. It goes away once everything is done.
- The model can ask you a question (the `ask_user` tool): a few numbered
  choices plus "Other", where you type an answer, or just a line to type.
  Esc dismisses it; ctrl+c stops the turn.
- ↑ and ↓ go through this project's history (kept encrypted in the vault,
  like sessions). Ctrl+r searches it as you type, the newest match first
  with the matched part underlined; ctrl+r again goes to older ones,
  enter (or ←/→) keeps the match to edit, esc or ctrl+g puts back what
  you had.
- A long paste (more than ten lines, or 800 characters) shows as a
  `[Pasted 42 lines]` chip; the whole text is sent, exactly as pasted.
  Backspace on the chip removes all of it (ctrl+_ brings it back).
  `paste_chip_lines = N` in your `code.toml` changes the ten.
- `?` on an empty prompt lists every key under the prompt; any key closes
  the list (`?` again types a `?`).
- Ctrl+g opens the prompt in your own editor (`$VISUAL`, else `$EDITOR`;
  `code --wait` style commands work). The text goes to a file only you
  can read, in a private folder under `$XDG_RUNTIME_DIR` (usually memory)
  or the temporary folder, removed as soon as the editor exits; what you
  save there becomes the prompt. With neither variable set, ctrl+g says
  to set one.
- Typing `/` or `@` opens a menu: commands with what they do, or the
  project's files and folders (fuzzy, minding `.gitignore`, the ones you
  mentioned lately and the most recently changed first). ↑↓ choose, tab
  completes. A message that mentions `@path` sends that file along (see
  [Mentions](#mentions)).
- `!command` runs a command yourself (sandboxed); its output goes into the
  conversation. Ctrl+b while it runs moves it to the background as a job
  (`/jobs`), with its output so far.
- Subagents and background commands are a list under the prompt, a row
  each with a spinner of its own, what it's doing (`queued`, `waiting
  for the model`, `streaming`, `running Grep "fn main"`, or `no reply for
  90s` when a model has sent nothing for a while), its time, tool calls,
  tokens and route. ↓ on an empty prompt moves the keys into it: ↑↓
  select, enter opens a live view of one (see
  [Subagents](#subagents)), `s` stops it, `b` sends a foreground agent
  to the background, esc goes back to the prompt. Ctrl+b during a turn
  sends the foreground agents and the command running to the
  background.
- Readline's keys: alt+b/f (or ctrl+←/→) move by word, ctrl+w and
  alt+backspace delete a word back, alt+d one forward, ctrl+a/e go to the
  line's start and end, ctrl+u/k cut to them. What you cut goes in a kill
  ring (cuts in a row join into one): ctrl+y pastes the latest, and alt+y
  right after swaps it for older ones. Ctrl+_ undoes an edit (a word
  typed, a run of deletes, a cut, a paste, a menu choice), back to the
  last message sent. Esc twice clears the prompt; on an empty prompt, Esc
  twice opens `/rewind`.
- Ctrl+c with text in the prompt clears it, and keeps it: ↑ (or ctrl+_)
  brings it back. On an empty prompt ctrl+c twice (or ctrl+d) leaves.
- Esc interrupts a reply or a tool; ctrl+z suspends (the terminal is
  given back until `fg`); ctrl+l clears the screen and redraws.
- However the session ends (exit, a panic, SIGTERM or SIGHUP), the
  terminal is put back as it was. SIGTERM and SIGHUP save the session
  first and exit with 143 and 129; if saving takes more than three
  seconds, or a second signal comes, it leaves without.
- Ctrl+O shows the last tool's whole output just above the prompt (↑↓ and
  pgup/pgdn scroll it when it's long); ctrl+o again, or Esc, hides it. It's
  never printed into the scrollback, so hiding it leaves the session as it
  was. (On a plain terminal, which can't take text back, it's printed.)
- While it works, the spinner says what it's doing and for how long, with
  the turn's tokens as they come in: `⠋ Writing… (12s · ↑ 3.2k ↓ 410 · esc
  to interrupt)`.
- Tool calls show a one-line header with how long the tool took (`● Read
  src/main.rs · 0.1s`) and a few lines of result; edits show a coloured
  diff with line numbers. Answers are Markdown: code is highlighted, tables are drawn,
  links are shown as text and never opened.
- Permission questions say why they ask (the reason, the mode, whether a
  rule matched, the sandbox, untrusted content) and show the diff or the
  whole command. Answer with ↑↓ and enter, a number, `y`, `a` (yes, and
  allow the exact rule shown for this session) or `n`; the third choice
  asks what it should do instead.
- After each turn, one line sums it up: how long it took, the tools run,
  new tokens in, then (+ cached) how many more were read from the prompt
  cache (each request sends the conversation again, mostly from the
  cache, so this grows fast and isn't the context's size: `context N%`
  in the footer is), tokens out, what it cost,
  the route, the bytes sent to the model's provider and how many secret
  values were redacted from tool output:

  ```text
  ✓ 41s · 5 tools · ↑ 6.2k (+12k cached) ↓ 1.4k · ≈$0.031 · VPN ch · 412 KB sent to anthropic · 0 redacted
  ```

  The cost comes from a price table bundled with cloak-code (Anthropic's and Google's Gemini APIs for now; nothing is fetched), and isn't shown for models it
  doesn't list or that run locally. With the claude CLI it's the CLI's own
  estimate, marked as such: a subscription isn't billed per turn.
- The footer has two rows. The first is the mode's badge and its hints;
  the second the session: provider and model, route (`⇄ VPN ch`, `⇄
  local`, or `⇄ DIRECT` in the warning colour), sandbox, untrusted
  content, context, tokens and cost, background jobs, effort. On a narrow
  terminal the least important parts go first; the route always stays.
- `statusline = "COMMAND"` in your `code.toml` replaces the second row
  with the first line the command prints. It gets the session as JSON on
  stdin (`model.id`, `mode`, `cost.total_cost_usd`,
  `context_window.used_percentage`, `route.label`, `route.direct`,
  `sandbox.level`, `taint`, and more; the field names follow Claude
  Code's where they mean the same), runs sandboxed with no network and
  the project read-only, and has two seconds. If it fails the built-in
  row shows (why is in the debug log). A project's `.cloak/code.toml`
  can't set it.
- `NO_COLOR` turns colour off; `TERM=dumb` gets plain lines (questions are
  answered by typing); output that isn't a terminal gets `-p`. On a light
  background, set `CLOAK_THEME=light` if your terminal doesn't say so in
  `COLORFGBG`: colours switch to darker ones that stay readable.

Typing `/` lists the commands under the prompt (↑↓ to choose, enter runs,
typing filters, esc closes). The filter is fuzzy: the exact name comes
first, then names that start with what you typed, then a namespace's part
(`/comp` finds `/frontend:component`), aliases (`/quit` finds `/exit`, and
says so), loose matches, and last the commands whose description has the
word. Your own commands and skills are listed after the built-in ones,
marked `project`, `user`, `project skill` and so on. After `/model `,
`/mode `, `/effort `, `/resume ` (saved sessions by title and age) or
`/help ` the menu lists their choices the same way; a command of your own
that takes arguments shows its hint (`/review <file>`) and waits for them
when you pick it.

| Command | |
|---|---|
| `/help` (`/?`) | the commands and keys, and your own commands; `/help NAME` shows one (for your own: what it takes, its file, what it may run, its model) |
| `/model` | pick a provider, then its model; each says whether it's ready (checked on this computer only: a local server answering, a saved key, the claude CLI installed) and what to do if not. A local server's list is its installed models. `/model PROVIDER [MODEL]` or `/model MODEL` switches directly |
| `/mode` | pick a mode, or `/mode NAME` |
| `/offline` (`/local-only`) | nothing leaves this machine: a local model, no web, no network; `/offline off` asks first. See [Offline mode](#offline-mode-nothing-leaves-this-machine) |
| `/route` | switch the way cloud traffic goes: a VPN country, Tor, `direct` (asks), local only. See [`/route`](#route-which-way-cloud-traffic-goes) |
| `/plan` | the plan from plan mode, and what you answered; `/plan N` an earlier one |
| `/spec` (`/specs`) | spec-driven work: `/spec NAME IDEA` drafts requirements, design and tasks, each approved before the next; `/spec run [NAME] [task N\|all]` runs the tasks in subagents; `/spec` lists them, `/spec show NAME` shows one. See [Specs](#specs-spec) |
| `/goal` | work on an objective on its own until it's done, within a budget. See [`/goal`](#goal-work-until-its-done) |
| `/loop` | run a prompt or `/command` again on an interval, or self-paced. See [`/loop`](#loop-again-and-again-while-the-session-is-open) |
| `/effort` | pick the thinking effort, or `/effort LEVEL` |
| `/compact` | summarize older turns to free context. It also happens by itself past `[context] autocompact` (85% of the window by default; a provider's own `autocompact` wins, handy for a local model's small window; `--autocompact` overrides both); `/context` and the footer's `context 72% · /compact` suggest it 15 points before |
| `/new` | a new conversation (the current one is saved) |
| `/clear` | the same as `/new` |
| `/resume` | pick a saved session: type to filter by title, folder or id, tab for every folder's, a preview of its last messages; `/resume N` or `/resume ID` (the start of one is enough) continues one |
| `/rename` (`/name`) | name the session (its title in `/resume` and `sessions`); `/rename -` drops the name |
| `/branch` (`/fork`) | carry on in a copy of this conversation, with its own checkpoints; the original stays as it was |
| `/export` | the conversation as Markdown, sealed with age to your own key (`FILE.md.age`); `--passphrase`, `--to age1...`, `--plain`; `--full` (all tool output), `--no-tools`; credentials as `[credential NAME]` |
| `/privacy` (`/placeholders`) | placeholders for personal data: `on`, `off`, `map`, `secret-output hide\|redact\|show` |
| `/copy` | the last answer to the clipboard through the terminal (OSC 52), credentials redacted |
| `/cost` (`/usage`) | per provider and model: tokens in, from the cache and out, and the cost (or why it isn't known); bytes sent to each model; secrets redacted; how full the context is |
| `/mcp` | MCP servers: status, counts, sandbox and route; reconnect, turn off or on, approve a project's (`/mcp reconnect NAME`...) |
| `/mcp__SERVER__PROMPT` | an MCP server's prompt, with its arguments in order (the last takes the rest), sent as your message |
| `/tools` | cloak-agents' tool groups: which are on |
| `/plugin` (`/plugins`) | plugins: list, install, enable, disable, remove, approve, update (pinned to a commit); marketplaces. See [Plugins](#plugins) |
| `/permissions` (`/allowed-tools`) | the rules by scope: add, remove, test an action (`/permissions test shell(git push)`); mode, sandbox, connections (`/permissions list`) |
| `/secrets` (`/secret`) | credentials by name and where they're used; add, remove, test a string. See [Secrets](#secrets) |
| `/status` | version, provider and model with what the provider can see, route, sandbox, mode, project, session, settings files, instruction files, MCP servers |
| `/context` | what fills the context window, part by part, and when to `/compact` |
| `/memory` | instruction files loaded and why, rules waiting to apply, cloak's encrypted memory; open one in `$EDITOR`, turn auto memory on or off. See [Instructions and memory](#instructions-and-memory) |
| `/rules` (`/steering`) | rule (steering) files and when each applies; `/rules NAME` sends one with your next message |
| `/init` | the model writes an `AGENTS.md` from a read-only look at the project; you see it before it's written |
| `/doctor` | checks settings, providers, sandbox, route, kill switch and terminal, each with its fix; `/doctor net` also starts the route |
| `/sandbox` | what the sandbox enforces now, what it doesn't here and how to get it |
| `/hooks` | the hooks set for this session and how they last ran; `/hooks trust` approves this project's. See [Hooks](#hooks) |
| `/audit` (`/egress`) | this session's connections, with routes and decisions; `/audit denied`, `model`, `shell`, `mcp`, `web` or a host filter; `/audit follow` pins the latest above the prompt; in `/audit denied`, `a` lets a refused host through; `/audit allow HOST [always]`; `/audit sent [N]`: what each request to the model carried |
| `/taint` (`/trust`) | whether the session read untrusted content, from where, and what that changes; `/taint off` stops it asking, `/taint on` asks again |
| `/computer` | computer use: where it is and whether it runs; `sandbox`, `browser`, `desktop` switch, `pause` and `resume` hold the model, `stop` stops the desktop, `off` and `on` take the tool away and give it back. See [Computer use](#computer-use---computer) |
| `/theme` (`/themes`) | colours: dark, light, colour-blind, night (saved). See [Themes](#themes) |
| `/output-style` (`/style`) | how it talks to you: default, explanatory, learning, or your own (saved). See [Output styles](#output-styles) |
| `/vim` | vim keys in the prompt, on or off (saved). See [Your keys and vim mode](#your-keys-and-vim-mode) |
| `/keybindings` (`/keys`) | your keys: `keybindings.json` (Claude Code's format) in your editor |
| `/jobs` | background commands (they're also in the list under the prompt: enter shows their output live, `s` stops one) |
| `/agents` (`/subagents`) | this session's subagents and background commands, with the keys on the list: enter watches one live, `s` stops, `b` sends a foreground agent to the background; `/agents manage` to see an agent's details, edit it or make one. See [Subagents](#subagents) |
| `/bg` (`/background`) | carry this session on in the background (`/bg run the tests and fix them` with a task). See [Background sessions](#background-sessions) |
| `/sessions` | background sessions: status, questions, cost, route; attach, answer, stop |
| `/rewind` (`/checkpoint`) | go back to before one of your messages: the files and the conversation, the conversation only, or the files only (also Esc twice on an empty prompt). See [Checkpoints](#checkpoints-rewind-and-undo) |
| `/undo` | undo the last turn's file changes; `/undo edit` only the last file change |
| `/walkthrough` (`/changes`) | what the last turn changed and ran, and what left this machine; `/walkthrough 2` the one before. See [`/walkthrough`](#walkthrough-what-a-turn-did) |
| `/exit` (`/quit`) | leave |

### Notifications

When a turn ends, or a question waits for you (a permission, an
`ask_user` question, a plan), and you aren't looking at the terminal, it
says so. Terminals that report focus tell cloak-code whether you are;
with one that doesn't, a turn notifies once it has run 30 seconds.

```toml
[notify]
method = "auto"   # auto, bell, osc, system, off
detail = false
after = 30        # seconds, where the terminal can't say if you're looking
```

`auto` uses the terminal's own notification where it has one (OSC 9 in
iTerm2, WezTerm, Ghostty, kitty and Windows Terminal; OSC 777 in foot and
rxvt-unicode) and the bell elsewhere; inside tmux the sequence is passed
through. `system` uses the system's instead: `notify-send`, `osascript`
or a Windows toast.

What a notification says is generic: "cloak code: done", "cloak code:
needs your answer". Desktop notifications are logged by the system and
shown on lock screens, so your prompt, the answer, file names and the
question stay out of them; `detail = true` adds the start of the answer
or the question. `Notification` hooks fire as well (`idle_prompt` when a
turn ends, `elicitation_dialog` for a question, `permission_prompt` for a
permission).

### Themes

`/theme` picks the colours: `dark` (cloak's), `light`, `dark-colorblind`
and `light-colorblind` (blue and orange where the others use green and
red: added and removed lines, done and blocked), and `night` (the
desktop app's neon on night blue). The picker draws itself and a sample
diff and footer in the theme you're on; enter keeps it, saved as
`theme = "night"` in your `code.toml` (`/theme night` picks it directly).
Unset, cloak-code picks dark or light from the terminal's background.
`CLOAK_THEME=night` picks one for a single run, and `NO_COLOR` turns
colours off whatever the theme.

### Output styles

An output style changes how the model talks to you, as a section of the
system prompt. `/output-style` lists them (or `/output-style learning`
picks one directly), saved as `output_style = "..."` in your `code.toml`:

- `default`: cloak-code as it is.
- `explanatory`: it also explains its choices and how the codebase works,
  in short `★ Insight` notes before and after the code it writes.
- `learning`: as explanatory, and it leaves small, meaningful pieces (2 to
  10 lines) for you to write, marked `TODO(human)`, then builds on them.

Your own are Markdown files, in Claude Code's format, in
`~/.config/cloak/output-styles/` (or `~/.claude/output-styles/`), a
project's `.cloak/output-styles/` (or `.claude/output-styles/`; not in
`--safe-mode`), and an enabled plugin's `output-styles/`:

```markdown
---
name: Terse
description: Short answers, no summaries
keep-coding-instructions: true
---
Answer in as few words as will do. No summary at the end.
```

Without `keep-coding-instructions: true`, a style of your own replaces
cloak-code's "How to work" section; the privacy and environment sections
always stay. Switching mid-session rebuilds the system prompt (the
model's prompt cache starts over) and tells the model.

### Your keys and vim mode

`/keybindings` opens `~/.config/cloak/keybindings.json` in `$VISUAL` or
`$EDITOR` (made from a template the first time), in Claude Code's format,
and reads it again when the editor closes. The file is encrypted in the
vault: the editor gets a plaintext copy in a private folder (in memory on
most Linux systems), removed when it closes, and what you saved is
encrypted back. Without an editor, `cloak vault edit keybindings.json`:

```json
{
  "bindings": [
    {
      "context": "Chat",
      "bindings": {
        "ctrl+e": "chat:externalEditor",
        "alt+p": "cloak:previewRedactions",
        "ctrl+l": null
      }
    }
  ]
}
```

A key named here does that action (and loses what it did before); `null`
unbinds it; the defaults you don't name stay. The actions are Claude
Code's names where there's one (`chat:cycleMode`, `app:toggleTranscript`,
`app:toggleTodos`, `chat:externalEditor`, `chat:imagePaste`, `app:redraw`,
`app:suspend`) and cloak's for the rest (`cloak:steerNow`,
`cloak:previewRedactions`). What it got wrong or changed is said when a
session starts and after `/keybindings`: a key bound twice (the last
wins), a default key or an editing key (ctrl+a ...) taken over, an
unknown action or key, a chord (`ctrl+x ctrl+k`: single keys only so
far), and the keys that can't move (ctrl+c, ctrl+d, enter, esc, plain
characters). `/help` and the `?` panel show the keys as you bound them.

`/vim` (or `editor_mode = "vim"`) gives the prompt vim's modes: each
prompt starts in insert mode; esc goes to normal mode, `v` and `V` to
visual. In normal mode: `h j k l w b e W B E 0 ^ $ gg G f F t T ; ,`,
the operators `d c y` with a motion, doubled (`dd`) or a text object
(`iw aw iW aW i" a" i' a' i( a( ib i[ a[ i{ a{ iB i< a<`), `x X s S D C Y
p P r J ~ i a I A o O`, `u` and ctrl+r, counts (`3dw`, `d2w`, `5x`), `.`
to repeat the last change, and registers (`"ayw`, `"Ayw` appends, `"0p`
the last yank, `"_d` drops). Registers live in memory only: nothing goes
to the system clipboard or to disk. Enter sends from any mode, ↑/↓ walk
the history, and esc in normal mode with nothing pending is the usual
esc. The mode shows under the prompt (`-- NORMAL --`).

### Seeing what it does

Six commands show the session from the privacy side. None of them sends
anything anywhere (`/doctor net` is the one exception, and says so).

- **`/status`** puts the facts in one place. Next to the model it says
  what that provider can see: "local: nothing leaves this machine" for a
  model on this computer; "OpenRouter sees your prompts, and so does the
  model's host it passes them to; your IP address hidden by the VPN or
  Tor"; for the claude CLI, that your subscription identifies you and only
  your IP address is hidden. With `--direct` it says the provider sees
  your IP address too, in the warning colour.
- **`/context`** splits the context into cloak-code's own instructions,
  your instruction files (each named, with why it's loaded: always,
  nested, matched by a glob, imports; and those loaded since), cloak's
  memory in the prompt, the skills' descriptions, the
  tools, the MCP servers' tools and the conversation, as a bar and a
  table. The parts add up to the total (the provider's count after a
  reply, an estimate before). Past 70% it suggests `/compact`. With the
  claude CLI only the total is known: it keeps its own context.
- **`/doctor`** checks, on this computer only: that `code.toml` (yours and
  the project's) still reads; each provider (local servers probed on
  loopback, keys in the vault, the claude CLI on PATH and its version);
  what the sandbox can use (user namespaces, the Landlock version,
  seccomp); whether a route is set up for cloud traffic; the kill switch;
  the terminal. Each problem comes with its fix. When there's no route it
  gives the way out without any network: set the VPN up (`cloak setup`),
  use a model on this machine (`/model ollama`), go over Tor, or connect
  directly as a choice (`--direct`). `/doctor net` also starts the route
  for real, to see that it works. It also lists empty `.claude`, `.cloak`,
  `.husky`, `.idea`, `.vscode` or `.git/hooks` folders in the project that
  no running session holds: older versions' sandbox made them as
  placeholders and, when a session was killed, didn't keep a list to take
  them away by, so cloak-code can't tell them from yours. It removes
  nothing; it gives the `rmdir` that does (which only removes empty
  folders).
- **`/sandbox`** is a checklist of what's enforced for commands now
  (project writable, system read-only, home hidden, network only through
  cloak's proxy and the route it leaves by, no new privileges...). On a
  weaker level, what's missing is in yellow with the exact fix, such as
  `sudo sysctl kernel.unprivileged_userns_clone=1`. It also lists the MCP
  servers' sandboxes and how to change the settings.
- **`/audit`** lists this session's connections as cloak-agents' audit
  log has them: time (UTC), who (`model:PROVIDER`, `shell` for commands,
  `mcp:NAME`, `claude-cli`, `web_fetch`...), where, the route (direct in
  yellow), bytes, and whether it was allowed; refusals in red with the
  reason and how to allow a host (`cloak agent profile set code --allow
  HOST`). Connections the proxy turns away before asking the profile (this
  machine, the local network, a route that won't start) are logged too.
  The rows come from the session's own copy in memory, the same records
  the encrypted log gets; `cloak agent log --agent code` reads the log.
- **`/taint`** says whether the session has read untrusted content (web
  pages, search results, MCP servers' answers, files in a downloads
  folder, sealed files), lists every source with its time, and what that
  changes: risky actions always ask, even with an allow rule or in auto
  mode, and cloak-agents' tools ask before sending data you didn't give.
  Taint lasts for the session; `/new` starts a clean one. `/taint off`
  keeps recording it but stops it asking (for unattended runs; the same
  as `untrusted = "allow"`), and `/taint on` asks again.
- **The exfiltration guard's question.** After taint, a request to a host
  the session hasn't used yet asks when it carries random-looking data
  that came from nowhere the session read, or distinctive text read on
  this computer (a file, a command's output). Text copied from a page or
  search results it read, or that you typed, doesn't ask: the outside
  had it already. Names such as `NemoChonk-Nano-95B-A7B-Preview-GGUF`
  don't count as random. Secrets the broker keeps are refused whatever
  you answer. The question says what would go out and why, once, with
  the exact text highlighted:

  ```
  ? Fetch huggingface.co/ggml-org/NemoChonk-…?download=Xq9Lp2Wm7Rt4Yz8Kv3Bn6Hs1?
    This session read web search results earlier, and this address contains text
    that didn't come from you or from anything it read:
    "Xq9Lp2Wm7Rt4Yz8Kv3Bn6Hs1".
    A page could be trying to make the model send your data out this way.
  ```

  Yes sends it this once; "don't ask again" trusts that host for the
  session. With `-p` nothing can ask, so it's refused, and the tool's
  line says how to allow it (put the address, or any on that host, in
  your prompt).

  The guard sees what cloak-code's own tools send (web tools, MCP
  servers through it). It doesn't see inside a command's traffic: the
  sandbox's proxy sees only the host a command connects to (HTTPS is
  end-to-end), so a `curl` with data in it is decided by the egress
  profile and the host, and logged, but not checked for what it carries.
  Approve commands that reach the network the way you'd approve sending
  the data yourself.

## `/walkthrough`: what a turn did

`/walkthrough` (or `/changes`) shows the last turn as one view to check it
by:

- what you asked;
- the files it changed: new, changed or deleted, and the command that did
  it when one did (and changes a command made that couldn't be tracked);
- the commands it ran, each with how it ended, and the other tools it
  called;
- the checks among the commands (tests, builds, linters) with whether they
  passed, or a note that nothing was tested;
- what left this machine during the turn: each destination with its
  requests and bytes, over which route (direct in the warning colour), a
  local model's requests marked as never having left; and the secrets the
  commands used by reference (their names: the values never left).

```
  Walkthrough
  asked     add a note tool:NOTES.md

  What changed
  · new      NOTES.md

  What ran
  ✓ Write NOTES.md

  How to check it
    Nothing was tested or built this turn: ask for it, or run your checks.

  What left this machine
  route     vpn (ch)
  gemini-cli 3 requests, 41 KB
```

`/walkthrough 2` shows the turn before the last (what left the machine is
kept for the last turn only; `/audit` lists every connection). It is made
from the checkpoints and the conversation, so nothing new is stored, and
it stays in the session unless you copy it out.

## Checkpoints: `/rewind` and `/undo`

Each message you send makes a checkpoint: where the conversation was, and
every file the model then writes, edits or creates (with its content
before). `/rewind`, or Esc twice on an empty prompt, lists your messages,
newest first, with when and how many files changed after each (↑↓ shows
which). Pick one, then:

- **Restore code and conversation**: the files go back to how they were
  before that message, and the conversation from it on is dropped. The
  message is put back in the prompt, to edit or send again.
- **Restore conversation**: the conversation only; the files stay.
- **Restore code**: the files only; the model is told they changed.

Before any file changes, cloak code lists each file and what happens to
it (`~ src/main.rs  +3 −1`, `− notes.md  removed (it was new)`, `+ old.txt
put back`) and asks. A file changed outside cloak code since (in your
editor, or by a `!command` of yours) is never overwritten: it's marked,
and "Show the differences" shows what's there now against what it was.
`/undo` takes back the last turn's file changes at once; `/undo edit`
only the last single change.

What commands change can't be followed write by write. Around each of the
model's commands the project is scanned (sizes and times, minding
`.gitignore`; small files' contents are held in memory between commands),
and what changed is recorded as well as it can be: a file the scan hadn't
read (binary, over 2 MB, or a project over 20,000 files) can't be put
back, and rewinding says so: changes made by commands may not be fully
restorable. Commands left running in the background aren't tracked.

### Overlay rewind: commands' changes, exactly (Linux)

```toml
[sandbox]
overlay = true
```

With this, each of the model's commands runs over an overlay of the
project (unprivileged overlayfs in the sandbox's user namespace): it sees
and changes the project as usual, but its writes land in a folder of
cloak code's. When it ends (or times out, or you stop it), cloak code
applies them to the project itself, reading each file's content just
before replacing or removing it, so the checkpoint knows every change
exactly and `/rewind` puts commands' changes back like an edit's, with no
"may not be fully restorable". Writes are applied without following links
on the way. `.git` and the top-level folders `.gitignore` ignores
(`target`, `node_modules`...) aren't overlaid: commands write those
directly, as before, and they aren't tracked.

It needs the full sandbox on Linux 5.11 or later, a file system with user
extended attributes for the temporary folder (tmpfs has them since Linux
6.6), and a project path without `,`, `:` or `\`. It's tried for real when
the session starts; where it can't work, the session says why and keeps
scanning, and `/rewind` says so too. It's off by default: renaming a
folder the project already had is refused inside the overlay (`EXDEV`; `mv`
copies instead, but a program that only renames fails), commands left
running in the background still change the project directly, and
something else changing a file while a command runs over it may see its
change replaced. The cost is small: in a test of ten commands, about the
same time per command with and without it (the sandbox's start
dominates), plus one sandbox start when the session begins.

Checkpoints are stored encrypted in the vault, next to the session
(`code/checkpoints/SESSION`, under the `code` key), so they survive
`/resume` and `-c`. Each content is stored once, under a random name; files
outside the project, binary files and files over 2 MB are noted, not
stored. A session keeps its last 100 checkpoints and at most 64 MB of
contents; the newest 50 sessions of the last 30 days keep theirs. A fork
(`/branch`, `--fork`) gets its own copy; removing a session
(`cloak code sessions purge`, `[sessions]`) removes its checkpoints.

### Mentions

`@path` in a message attaches the file (its text, up to 100 KB; a longer
one is cut at a line with a note saying how much was left out, so the
model can read on with its `read` tool), or a folder's listing. One
message carries at most 400 KB of them; binary files are left out with a
note, and images go as images (see [Images](#images)). A line under your message says what went along. What's attached is
scrubbed of your secrets, like a tool's output, and a file from a
downloads folder marks the session as having read untrusted content.

Each mention goes through the permission rules as a `read`: a deny rule
(`deny = ["read(.env)"]`) keeps it out; one outside the project, or a file
that may hold credentials (`~/.ssh`, `~/.aws` ...), asks first, unless an
allow rule covers it. A word with an `@` that isn't a file (an email
address) is left alone.

`@SERVER:URI` attaches an MCP server's resource (the `@` menu lists them,
as `@docs:notes://readme`): cut to 100 KB, scrubbed of your secrets, and it
marks the session as having read outside content.

### Images

Models that take images (Anthropic, OpenAI, Gemini, Bedrock, OpenRouter's
vision models, and a local model you mark with `vision = true` under its
`[providers.NAME]`) can be sent them three ways:

- **Paste or drop the file.** Most terminals paste a dropped file as its
  path (quoted, with `\ ` for spaces, or as `file://...`): a paste that
  names only image files becomes a chip in the prompt,
  `[Image 1: screenshot.png 120.0 KB, metadata removed]`. Backspace on
  the chip removes it.
- **Ctrl+v** (alt+v on Windows, where ctrl+v is the terminal's paste)
  asks the terminal for its clipboard over OSC 52, where the terminal
  shares it, and attaches the image file it names. Nothing else is
  asked: no clipboard program or daemon. A terminal that doesn't answer
  gets a line saying to paste or drop the file instead.
- **`@shot.png`** in a message, like any other mention (and through the
  same permission rules).

The model's `read` tool reads images too: the model gets the picture
after the tool's result.

Every image is decoded and encoded again before it goes anywhere, with
pure-Rust codecs (PNG, JPEG, WebP and GIF in; PNG or JPEG out), so only
the pixels survive: the EXIF block (GPS position, camera, time), XMP,
ICC profiles, PNG text chunks and JPEG comments are left behind, which is
what "metadata removed" in the chip and the attach line says. The EXIF
orientation is applied first, so photos stay upright. Images bigger than
1568 pixels on their long side are scaled down (the chip says to what),
each is kept under 3.75 MB, files over 20 MB aren't read, and one message
carries at most 20.

A model that doesn't take images is never sent one: a message with
images is refused before anything goes, with how to pick another model
(`/model`) or mark this one (`vision = true`); a picture the `read` tool
found is left out, and the model is told so. The CLI providers
(claude-cli, codex-cli, gemini-cli) aren't sent images.

Only the metadata goes: what the picture shows is sent as it is. A
screenshot with a password or a key on it sends that too, and the
redaction preview (ctrl+p) doesn't look inside images.

## Your own commands

A Markdown file in `.cloak/commands/` (this project) or
`~/.config/cloak/commands/` (yours, every project) is a command: `review.md`
is `/review`, and a subfolder is a namespace (`frontend/component.md` is
`/frontend:component`). Claude Code's `.claude/commands/` and
`~/.claude/commands/` are read too. When two have the same name, the
project's wins over yours, and `.cloak` over `.claude`; the built-in
commands can't be replaced. Skills can be called the same way: `/lint`
runs the `lint` skill with what follows as its arguments.

```markdown
---
description: Review a file against our style guide
argument-hint: <file> [focus]
allowed-tools: Bash(git diff:*), Bash(git log:*)
model: claude-haiku-4-5
---
Review $1, looking hardest at $2.

The diff: !`git diff --stat`
Recent history: !`git log --oneline -5`
Our guide: @docs/style.md
```

- `$ARGUMENTS` is everything after the name; `$1` to `$9` are its words
  (quotes group them: `/review "src/a b.rs"`), `$ARGUMENTS[0]` the first.
  With none of these in the file, the arguments are added at the end as
  `ARGUMENTS: ...`.
- `` !`command` `` runs the command before anything is sent (sandboxed,
  asking like any shell call) and puts its output in its place. The
  arguments are never put into these commands. `allowed-tools` lists what
  may run without asking (Claude Code's form, `Bash(git diff:*)`, or
  cloak's, `shell(git diff*)`), for this command's own run only: its
  `` !`command` ``s and the turn it sends. They're held apart from your
  rules (never listed in `/permissions` or saved) and dropped when the
  turn ends; deny and ask rules, protected paths and risky commands still
  ask.
- `@path` attaches the file, as in a message.
- `model` uses that model for this one turn, then goes back.
- `description` and `argument-hint` are what the `/` menu shows.

A project's commands come with the repository, so cloak treats them as
someone else's text: the first time you run one (and whenever its file,
or a project script one of its `` !`command` ``s runs, changes) it prints
its whole text, however long, says how many lines that is, what it runs
and what it may run without asking, and asks. Nothing of it reaches the
model before that. Your own commands (`~/.config/cloak/commands`, `~/.claude/commands`)
just run.

## Hooks

Hooks are your commands, run when something happens: before a tool runs
(they can block it, change its input, or decide whether you're asked),
after it, when you send a message, when the model stops, before older
turns are summarized, when the session starts and ends. They speak Claude
Code's protocol, so hook scripts written for it work unchanged, and
cloak-code reads the `hooks` in Claude Code's `~/.claude/settings.json`
and the project's `.claude/settings.json` and `.claude/settings.local.json`
as well as its own `[hooks]`.

```toml
[hooks]
# network = false     # hooks may connect at all (through cloak's proxy)
# write = false       # hooks may change the project
# timeout = 60        # seconds
# claude = true       # also read Claude Code's settings.json hooks
# disabled = false    # no hooks at all

[[hooks.PreToolUse]]
matcher = "Bash"      # Claude Code's tool names work: Bash is `shell`
command = "~/.config/cloak/hooks/no-force-push.sh"

[[hooks.PostToolUse]]
matcher = "Edit|Write"
name = "fmt"          # as it shows in /hooks and the audit log
write = true          # this one may change the project
command = "cargo fmt"
```

Claude Code's nested form works too (`matcher` with `hooks = [{ type =
"command", command = "...", timeout = 30 }]`). Only `command` hooks run
so far; `http`, `prompt` and `agent` ones are skipped with a warning.

**What they get and say.** The event as JSON on stdin, with
`session_id`, `cwd`, `permission_mode`, `hook_event_name` and the event's
own fields (`tool_name` is Claude Code's name for the tool when it has
one, `cloak_tool` cloak's; the file tools' input has `file_path` as well
as `path`). `transcript_path` is `null`: sessions are kept encrypted.
Exit 0 is fine, and stdout may be JSON: `continue: false` with
`stopReason` stops the turn, `systemMessage` is shown to you,
`suppressOutput`, `decision: "block"` with `reason`, and under
`hookSpecificOutput`: `permissionDecision` (`allow`, `deny`, `ask`) with
`permissionDecisionReason`, `updatedInput`, `additionalContext`. Exit 2
blocks, and stderr is the reason (the model reads it; for a prompt, you
do). Any other exit is an error you're told about; the session carries
on. A hook's `allow` skips the question, never a deny rule, plan mode, or
what a session that read untrusted content must ask about. Everything a
hook says (the block reason, its context, its messages and stop reason)
has your home folder shown as `~` and your user and machine names as the
sandbox's, where it enters, before the model or the screen sees it; the
tool input it changes is passed on as it is. Keys of
`updatedInput` that start with `_` and that the tool doesn't name are
dropped, as they are from the model's input.

| Event | When | The matcher is matched against |
|---|---|---|
| `SessionStart` | the session starts (its stdout goes with your first message) | `startup`, `resume` |
| `UserPromptSubmit` | you send a message (it can stop it, or add context) | |
| `PreToolUse` | a tool is about to run | the tool's name |
| `PermissionRequest` | you're about to be asked about a call (it can answer) | the tool's name |
| `PostToolUse`, `PostToolUseFailure` | a tool ran (or failed) | the tool's name |
| `FileChanged` | a tool changed a file | its path, or its file name |
| `Notification` | cloak-code wants your attention | `permission_prompt` |
| `Stop` | the model finished (it can send it back to work) | |
| `SubagentStart`, `SubagentStop` | a subagent starts or finishes | its type |
| `PreCompact`, `PostCompact` | around summarizing older turns | `manual`, `auto` |
| `SessionEnd` | the session ends | `prompt_input_exit`, `other` |
| `PreEgress` | a connection through cloak's proxy is about to be made (from a command, an MCP server, the claude CLI); it gets `host`, `port`, `route` and `who`, and exit 2 or `deny` refuses it | the host |

A matcher is a regular expression for the whole name (`Edit|Write`,
`mcp__github__.*`); empty or `*` is everything.

**They run in the sandbox.** Claude Code runs hooks as you; cloak-code
runs them like commands, narrower still: the project read-only (`write =
true` for a hook that formats or fixes), no network (`network = true` for
one that must connect, and then only through cloak's proxy and route,
each connection decided by the `code` egress profile), at most
`timeout` seconds, with `CLOAK_PROJECT_DIR`, `CLAUDE_PROJECT_DIR`, `CLOAK_HOOK_EVENT` (the
event's name) and `CLOAK_HOOK_NAME` set.
Each run is in the audit log as `hook:NAME` (`/audit`, `cloak agent log
--agent code`). Where there's no sandbox (`--no-sandbox`, or none on this
machine), hooks don't run; `unsandboxed = true` under `[hooks]` runs your
own anyway.

**A project's hooks wait for you.** Hooks from `.cloak/code.toml` or
`.claude/` came with the repository. Those in Claude Code's
`~/.claude/settings.json` wait too, since other programs (and anything
you've run) write that file: only your code.toml's `[hooks]` run without
asking. None runs until you approve it: an
interactive session lists them at the start and asks, `/hooks trust` asks
again, and a changed hook asks again, including a change to a script in
the project its command runs (`./scripts/check.sh`,
`"$CLAUDE_PROJECT_DIR"/.claude/hooks/x.sh`: the approval covers the
file's SHA-256, so a pull or an edit that changes it asks again).
Approvals are kept sealed in the vault. A project's hook gets the network or a writable project only if
your own `[hooks]` allows it, can deny or ask but never allow a tool
call, and what it says to the model taints the session. With `-p`,
unapproved ones are skipped with a warning.

`/hooks` lists them by event: where each comes from, whether it's
approved, what it may do, and how its last run went.

## Plugins

A plugin bundles commands, agents, skills, hooks, MCP servers and output
styles in one folder, in Claude Code's layout, so its plugins load as
they are:

```text
my-plugin/
├── .claude-plugin/plugin.json   {"name", "version", "description", "author", ...}
├── commands/*.md                /my-plugin:NAME
├── agents/*.md                  subagents
├── skills/NAME/SKILL.md         skills
├── output-styles/*.md           output styles
├── hooks/hooks.json             {"hooks": {"PostToolUse": [...]}}
└── .mcp.json                    {"mcpServers": {...}}
```

The manifest's `commands`, `agents`, `hooks`, `mcpServers` and
`outputStyles` may name other paths inside the plugin (never outside
it), or hold the hooks and servers themselves; `${CLAUDE_PLUGIN_ROOT}` in
a hook's command or a server's definition is the plugin's folder.

```sh
cloak code --plugin-dir ./my-plugin     # this session only, from where it is
```

```text
/plugin                         what's installed, on, and approved
/plugin install ./my-plugin     a folder (copied)
/plugin install https://git.example/team/kit.git
/plugin install https://git.example/team/kit.git#v1.2     a tag (or #COMMIT)
/plugin update NAME [REV]       fetch again: shows what changed, asks
/plugin install owner/repo      GitHub's
/plugin install kit@tools       from a marketplace
/plugin enable|disable NAME     on or off, from the next session
/plugin remove NAME             uninstall
/plugin approve NAME            approve what it brings, as it is now
/plugin marketplace add SOURCE  a list of plugins (.claude-plugin/marketplace.json)
/plugin marketplace [list]      the marketplaces and their plugins
/plugin marketplace remove NAME
```

Installed plugins live in `~/.config/cloak/plugins/NAME`, listed in
`~/.config/cloak/plugins/plugins.json` (encrypted in the vault; the
plugins themselves are published code, run by path, and aren't). A URL is fetched with `git`
through cloak's proxy and your route (VPN or Tor), logged as `plugin`:
`https` only (an `ssh` URL would connect outside the proxy, so it's
refused, saying to use the https one), with your own git config left out
so nothing rewrites it. Nothing is ever fetched by itself: no automatic
updates, no marketplace until you add one, nothing in offline mode.

A plugin from git is pinned to the commit it was installed at, and its
files to a hash of them. A branch or tag that moves upstream changes
nothing; a file changed on disk keeps the plugin from loading ("its files
changed since it was installed"). `/plugin update NAME` fetches it again,
lists the files added, removed and changed (with lines, and those that
run first: hooks, MCP servers, commands), and asks; only then are the
new files put in place, pinned to the new commit, and their hooks,
servers and commands wait for approval again.

To require a signature on what you install from git, list the keys you
trust:

```toml
[plugins]
trusted_keys = [
  "~/.config/cloak/keys/team.asc",          # an OpenPGP public key file
  "ssh-ed25519 AAAAC3Nza... release-key",    # an SSH public key
]
```

Then the commit, or the tag you named (`URL#v1.2`), must be signed by
one of them, or nothing is installed or updated. A signed tag counts only
when it names the very commit fetched: a branch named like the tag, or
an older signed tag served beside a newer commit, doesn't vouch for that
commit, and then the commit's own signature decides. cloak's git never runs a
signing program (`gpg.program` is off for it): cloak reads the signed
object and checks the signature with a tool that only verifies, against
only the keys listed: `gpgv` with an empty temporary home and a keyring
of just those keys, or `ssh-keygen -Y verify` with an allowed-signers
file of just those keys. Neither comes with cloak; without the one a
signature needs, the install fails and says which. Without
`trusted_keys`, the commit pin and the file hash are the protection.

A plugin is somebody else's code, so it's treated like a project's. Its
hooks, MCP servers and commands don't run until you approve them: a
session asks once per plugin, listing each hook, server and command (and
what the commands run) under the plugin's name. The approval holds for
the plugin's content as it was, a hash of every file: change any file
and it asks again ("changed since you approved it"). Its hooks and
servers run sandboxed with a project's limits (the project read-only,
the network only through cloak's proxy and only where your `[hooks]`
allows it); what they say to the model taints the session. Its agents,
skills and output styles are text, loaded while it's on. `--safe-mode`
loads no plugins at all. With `-p`, a plugin's command that isn't
approved yet is refused, saying how to approve it.

## Headless: `-p`, for scripts and other programs

```sh
cloak code -p "list the TODOs"                          # the answer's text
cloak code -p --output-format json "..."                # one JSON object at the end
cloak code -p --output-format stream-json "..." | jq .  # a JSON object per event
echo "explain this" | cloak code -p                     # the prompt on stdin
cloak code -p "/review src/lib.rs"                      # one of your commands
```

A prompt on the command line (`-p "..."`, `cloak code "..."`, `--bg`,
`schedule add`) can be read by other users of this machine while it runs
(`/proc/PID/cmdline`, unless `/proc` is mounted with `hidepid`); give a
sensitive one on stdin instead (`cloak code -p < prompt.txt`).

Nobody can answer questions with `-p`: anything that would ask is refused
(the model is told why, and how you could allow it), `ask_user` tells the
model to decide and say what it assumed, and in plan mode a plan is saved
with the session, unapproved, and the model ends with it as its answer.
Your own `/commands` work; a project's only once you've approved it in
an interactive session, and none that runs commands (`` !`...` ``).

### Output: Claude Code's shapes

`--output-format json` and `stream-json` use Claude Code's event shapes,
so programs written for `claude -p` read cloak-code's unchanged. cloak's
own fields are extra, and ignored by them.

```sh
cloak code -p --output-format stream-json "fix the failing test"
```

```json
{"type":"system","subtype":"init","session_id":"…","cwd":"/src/app","model":"qwen3-coder",
 "tools":["edit","glob","grep","read","shell","task","…"],"mcp_servers":[{"name":"gh","status":"connected"}],
 "permissionMode":"default","agents":["explore","general","plan"],
 "provider":"ollama","route":"local","direct":false,"sandbox":"…","sandbox_level":"full",
 "offline":false,"safe_mode":false,"limits":{"max_turns":null,"max_cost_usd":null,"max_egress_bytes":null}}
{"type":"assistant","message":{"role":"assistant","content":[{"type":"text","text":"Reading."},
 {"type":"tool_use","id":"t1","name":"read","input":{"path":"src/lib.rs"}}],"usage":{…}},"session_id":"…"}
{"type":"user","message":{"role":"user","content":[{"type":"tool_result","tool_use_id":"t1","content":"…","is_error":false}]}}
{"type":"assistant","message":{"role":"assistant","content":[{"type":"text","text":"Fixed it."}]},…}
{"type":"result","subtype":"success","is_error":false,"num_turns":2,"result":"Fixed it.",
 "session_id":"…","total_cost_usd":null,"usage":{…},"permission_denials":[],"duration_ms":5120,
 "stop":"end_turn","exit_code":0,"route":"local","egress_bytes":null}
```

- `init` comes first: the session, model, tools, MCP servers (and
  whether each started) and permission mode, plus cloak's route (`local`,
  `VPN ch`, `Tor`, `direct`), whether it's direct, the sandbox and its
  level, offline and safe mode, and the limits.
- `assistant` is each model reply (text, `thinking`, `tool_use`), `user`
  the tool results going back.
- `result` ends each turn: the last reply's text as `result`, the tool
  calls refused for permission as `permission_denials` (tool, id, input,
  and cloak's `reason`), cost and tokens, and cloak's `stop`, `exit_code`,
  `route` and `egress_bytes` (with `--max-egress-bytes`).
- cloak's other events are `system` ones: `notice`, `error`,
  `subagent` (a subagent finished), `api_retry`,
  `structured_output_retry`.
- `--include-partial-messages` adds the text as it streams, as
  `{"type":"stream_event","event":{"type":"content_block_delta","delta":{"type":"text_delta","text":"…"}}}`.

`--output-format json` prints the last `result` object only.

### Input: a conversation over stdin

With `--input-format stream-json`, user messages come on stdin as JSON
lines, a turn each, all in one session, until stdin closes; a `result`
follows each turn. It goes with `--output-format stream-json`.

```sh
cloak code -p --input-format stream-json --output-format stream-json <<'EOF'
{"type":"user","message":{"role":"user","content":"read src/lib.rs"}}
{"type":"user","message":{"role":"user","content":[{"type":"text","text":"now add a test for parse()"}]}}
EOF
```

A program can keep the pipe open and write the next message after
reading the last `result`. Mid-turn, `{"type":"control_request",
"request_id":"r1","request":{"subtype":"interrupt"}}` stops the turn
(answered with a `control_response`); other lines are skipped. A prompt
given as arguments goes first.

### Limits

```sh
cloak code -p --max-turns 10 "..."              # at most 10 model requests
cloak code -p --max-cost 0.50 "..."             # stop before it passes $0.50
cloak code -p --max-egress-bytes 2M "..."       # stop before 2 MB would leave
cloak code -p --max-turns 30 --max-cost 2 --max-egress-bytes 500k "..."
```

Each limit is checked before every model request, and a request that
would pass it isn't sent: the turn stops, says why, and the run exits
with the limit's code (below).

- `--max-turns`: the main agent's model requests (a subagent's don't
  count).
- `--max-cost` (`--max-budget-usd` works too): US dollars, from the
  price list cloak-code keeps for each provider's models (and what the
  claude or codex CLI reports). With no price for the model (a local
  one, or one the list lacks) the cost can't be counted: `-p` warns, and
  the limit stops nothing after the start.
- `--max-egress-bytes` (cloak's own; `500k`, `2M`, `1G` work): every
  request body sent to the model (a local model's too: it left
  cloak-code), plus what tools, commands, MCP servers and subagents sent
  out through cloak's proxy and its web tools. A model request is
  counted before it's sent; a tool's traffic only once it's done, so the
  budget can be passed by at most one tool's request, and once it's spent
  no further tool runs. (`cloak-sim` checks this under random budgets:
  `egress_budget_respected`.)

Limits hold in an interactive session too.

### Structured output: `--json-schema`

```sh
cloak code -p --output-format json --json-schema '{
  "type": "object",
  "properties": {
    "bugs": {"type": "array", "items": {"type": "object",
      "properties": {"file": {"type": "string"}, "line": {"type": "integer"}},
      "required": ["file", "line"]}}
  },
  "required": ["bugs"]
}' "find the bugs in src/" | jq .structured_output
cloak code -p --json-schema schema.json "..."     # or a file
```

The model is told to end with only a JSON value matching the schema.
Its answer (alone, in a fenced block, or the outermost `{…}`/`[…]` in it)
is checked; when it doesn't match, the model is told what's wrong and
asked again, twice at most (each retry a `structured_output_retry`
event). The value that matches is the result's `structured_output`; with
none, the run exits with 8. The checker covers `type`, `enum`, `const`,
`properties`, `required`, `additionalProperties`, `items`,
`prefixItems`, lengths, sizes and bounds, `pattern`, `multipleOf`,
`allOf`/`anyOf`/`oneOf`/`not` and `$ref` within the schema.

### Tools and permissions

```sh
cloak code -p --tools read,grep,glob "..."                 # exactly these
cloak code -p --tools "Read,Grep" "..."                    # Claude Code's names work
cloak code -p --tools web,read "..."                       # kinds: web, mcp, edit…
cloak code -p --tools "" "..."                             # none
cloak code -p --disallowed-tools shell,web_fetch "..."     # taken away
cloak code -p --allowed-tools "shell(cargo test*) shell(git diff*)" "..."   # no asking
cloak code -p --allowedTools "Bash(npm test:*)" "Edit" "..."               # Claude Code's spelling
cloak code -p --disallowed-tools "edit(.github/**)" "..."  # a rule: denied, tool kept
cloak code -p --mode accept-edits --allowed-tools "shell(make*)" "build it"
```

`--allowed-tools` and `--disallowed-tools` take the rules of
[Permissions](#permissions) (repeat them, or separate with commas or
spaces) and hold for this session; deny still wins over allow, and
protected paths and ask rules still ask (and so are refused in `-p`). A
name without a pattern in `--disallowed-tools` takes the tool away from
the model altogether.

### The system prompt

```sh
cloak code -p --append-system-prompt "Answer in French." "..."
cloak code -p --append-system-prompt-file ./house-style.md "..."
cloak code -p --system-prompt "You are a terse code reviewer." "..."   # replaces cloak-code's
```

`--system-prompt` replaces cloak-code's own (which describes the sandbox,
your instructions files, skills and secrets); appended text comes after
it. With the claude CLI provider, appended text goes with what cloak-code
tells it, and its own prompt stays.

### Settings, MCP servers and agents from the command line

```sh
cloak code -p --settings ./ci.toml "..."              # like code.toml, laid over it
cloak code -p --settings ./.claude/settings.json "..."  # Claude Code's settings
cloak code -p --settings '{"permissions": {"deny": ["Bash(rm:*)"], "defaultMode": "acceptEdits"}}' "..."
cloak code -p --mcp-config ./mcp.json "..."           # {"mcpServers": {...}}
cloak code -p --mcp-config '{"mcpServers": {"gh": {"command": "github-mcp", "env": {"TOKEN": "${GITHUB_TOKEN}"}}}}' "..."
cloak code -p --strict-mcp-config --mcp-config ./only.json "..."   # none from code.toml
cloak code -p --agents '{"reviewer": {"description": "Reviews diffs", "prompt": "You review code.", "tools": ["Read", "Grep"]}}' \
  "use the reviewer on my last commit"
cloak code -p --agent reviewer "review src/parse.rs"  # run as that agent
```

- `--settings` is yours, like code.toml, and laid over it: tables merge,
  lists add up, single values replace. From Claude Code's settings.json
  it takes `permissions` (`allow`, `ask`, `deny`, `defaultMode`),
  `model`, `hooks`, `disableAllHooks` and `mcpServers`, plus any of
  code.toml's own keys; `env` and the rest are ignored, with a warning.
  The project's `.cloak/code.toml` still comes on top, and still only
  narrows.
- `--mcp-config` takes Claude Code's form (a file or the JSON, repeat for
  more) or a `.toml` file with `[mcp.servers]`. Secrets are passed by
  name only: an `env` value `"${NAME}"` is the vault's secret `NAME`
  (`cloak code secret set NAME`); a value written out isn't passed, with
  a warning saying so (the same for `headers`; `Authorization: Bearer
  ${NAME}` becomes `bearer`). Programs and URLs (`"type": "http"` or
  `"sse"`) both work: it's the same reading as `cloak code mcp import`.
  `--strict-mcp-config` also leaves out the project's `.mcp.json`.
- `--agents` adds agents (Claude Code's form, plus cloak's `route` and
  `mode`), before the files' and the built-in ones of the same name.
- `--agent NAME` runs the session as that agent: its instructions after
  cloak-code's, its tools, its model (unless `--llm`/`--model` say
  otherwise), its mode if stricter, and with `route: local` only a model
  on this machine.

### Safe mode and offline

```sh
cloak code --safe-mode                        # in a repository you don't trust
cloak code -p --safe-mode "summarize this repo"
cloak code -p --offline --llm ollama "..."     # nothing leaves this machine
```

`--safe-mode` loads nothing from the project that could act or instruct:
none of its hooks (approved or not), commands, skills, agents, MCP
servers, output styles or instruction files (`AGENTS.md`, `CLAUDE.md`),
and no plugins (installed or `--plugin-dir`). Your own still
load; the project's `.cloak/code.toml` still narrows.

`--offline` (or `offline = true` in code.toml): only a model on this
machine (a cloud provider is swapped for a local one that answers, or
refused, saying how to get one), no web tools or anything that sends,
commands and hooks without a network, nothing through cloak's proxy (MCP
servers' included: a program still starts, but can't connect out), MCP
servers at a URL off unless on this machine (or the LAN with `local =
true`; never `direct`, never a project's), and subagents only on local
models. See [offline mode](#offline-mode-nothing-leaves-this-machine)
for turning it on and off mid-session.

### Summarizing and debugging

```sh
cloak code -p --autocompact off "..."          # never summarize older turns by itself
cloak code -p --autocompact 60 "..."           # at 60% of the context window
cloak code -p --no-wait-agents "..."           # the result without waiting for background subagents
cloak code -p --debug-file /tmp/cc.log "..."   # a debug log, and every event as JSON
RUST_LOG=cloak_code=trace cloak code -p --debug-file /tmp/cc.log "..."
```

The debug file is yours only (mode 600) and is appended to. It holds
cloak's log and, with `-p`, every event as it happened, so it can hold
file contents and prompts, in plain text: it isn't encrypted like
sessions are, and cloak-code says so when it opens it. Keep it private.
With `--ephemeral` it's refused (it would keep what that promises not
to) unless you add `--debug-file-anyway`.

### Exit codes

| Code | Meaning | `result` subtype |
|---|---|---|
| 0 | It went through | `success` |
| 1 | Something else failed: settings, the provider couldn't be set up, an unapproved command | (none, or `error_during_execution`) |
| 2 | The command line was wrong | (none) |
| 3 | `--max-turns` stopped it | `error_max_turns` |
| 4 | `--max-cost` stopped it | `error_max_budget_usd` |
| 5 | `--max-egress-bytes` stopped it | `error_max_egress` |
| 6 | A tool call was refused for permission (a deny rule, a hook, or a question nobody could answer); the turn went on without it | `success`, with `permission_denials` |
| 7 | The model failed (its API, or the agent loop) | `error_during_execution` |
| 8 | `--json-schema`: no answer matched after the retries | `error_max_structured_output_retries` |
| 130 | Interrupted (Ctrl+C, or an `interrupt` request) | `error_during_execution` |

With several messages (stream-json input), the code is the first
problem's; a limit or an interrupt ends the run.

```sh
cloak code -p --max-turns 20 "fix the build"
case $? in
  0) echo done ;;
  3|4|5) echo "stopped by a limit" ;;
  6) echo "it needed a permission: see permission_denials" ;;
  *) echo failed ;;
esac
```

`-p "/spec run NAME all"` runs an approved spec's tasks (see
[Specs](#specs-spec)).

## In your editor: `cloak code acp`

`cloak code acp` speaks the [Agent Client
Protocol](https://agentclientprotocol.com) on stdin and stdout, so an
editor that speaks it (Zed, and others) can use cloak-code as its agent.
Everything stays as in the terminal: the route, the sandbox, the rules
and modes, protected paths, taint, secrets by reference. The editor only
shows what happens and answers the questions.

In Zed's `settings.json`:

```json
{
  "agent_servers": {
    "cloak": {
      "type": "custom",
      "command": "cloak",
      "args": ["code", "acp"]
    }
  }
}
```

`acp` takes the session flags `cloak code` takes: `--llm`, `--model`,
`--effort`, `--mode`, `--direct`, `--no-sandbox`, `--direct-commands`,
`--add-dir`, `--allowed-tools`, `--disallowed-tools`, `--safe-mode`,
`--offline`, `--ephemeral`, and the VPN and Tor options. Each editor
session is a cloak session in the folder the editor names; `--ephemeral`
keeps them in memory only.

| ACP | cloak-code |
|---|---|
| `initialize` | Protocol version 1 (asked for another, it answers 1 and the editor decides). Offers session loading, images and embedded context in prompts; no audio, no MCP servers from the editor (cloak-code runs its own, with their approvals), no sign-in. |
| `session/new`, `session/load` | A new session, or a saved one (its conversation replayed as updates first). The answer's `_meta["com.cloak-rs/session_info"]` has the route, the privacy label, the sandbox, offline and ephemeral; `_com.cloak-rs/session_info` asks again, and a `_com.cloak-rs/session_info` notification follows a route change. These follow the protocol's reverse-DNS naming for extensions and are advertised in `agentCapabilities._meta`; the older `_meta.cloak` and `_cloak/session_info` request still work. |
| `session/prompt` | A turn: text and thinking stream; each tool call shows with its kind (read, edit, execute, search, fetch...), the file it's about and, for an edit, the whole change as a diff; the to-do list shows as a plan. A file the editor attaches goes as context; one it links, the model reads with its tools (asking where it must). |
| `session/cancel` | Stops the turn; the prompt ends `cancelled`. |
| `session/set_mode` | `ask`, `accept-edits`, `plan`, `auto`, `offline`. Going offline switches to a local model (or says how to get one); leaving offline asks first, as in the terminal. |
| `session/request_permission` | Every question the terminal would ask, with the same choices but kept to the session: yes once, yes for this session (the rule, or the host), no. What always asks (a protected path, an `ask` rule, a risky action after untrusted content) never offers "for this session". Keeping a rule for the project or for you stays in the terminal and code.toml. |
| `fs/read_text_file`, `fs/write_text_file` | When the editor offers them, a read gets what the editor shows (unsaved changes too) and an edit or write goes through the editor, so its buffer follows. Only after cloak's checks, and only at the real target they checked, with no link on the way (else cloak-code writes it itself, refusing a link swapped in). |
| `terminal/*` | When the editor offers terminals, a command runs in one: the same sandboxed command, with the environment cleared as the sandbox clears it. Never a command that uses a secret (its value never passes through the editor), and never without a sandbox that holds by itself (Linux namespaces or Landlock, macOS's profile): those run in cloak-code, as does every command on Windows. Where the network can't be held to the proxy, a command is refused the same way. |

Nothing goes to stderr (stdout is the protocol's) unless `--debug` (or
`CLOAK_CODE_ACP_DEBUG=1`) asks for a log of every message, prompts and
answers included. A malformed message gets JSON-RPC's error (`-32700`
not JSON, `-32600` not a request, `-32601` no such method, `-32602` bad
params, `-32002` no such session) and changes nothing.

## Skills

Skills are folders with a `SKILL.md` (front matter `name` and
`description`) or single `NAME.md` files, in `.cloak/skills`,
`.agents/skills` or `.claude/skills` in the project, or
`~/.config/cloak/skills`, `~/.agents/skills`, `~/.claude/skills`. The model
sees their names and descriptions, and loads one when it fits; you can
also run one yourself as `/name` (see [Your own commands](#your-own-commands)).

## Instructions and memory

Instruction files tell the model how to work. At the start of a session
it reads, in this order (where two disagree, the later one wins):

1. yours, for every project: `~/.config/cloak/AGENTS.md`;
2. the project's: `AGENTS.md`, `CLAUDE.md` (projects set up for Claude
   Code work as they are) and `.cloak/AGENTS.md`;
3. the project's rules that are always on: `.cloak/rules/*.md`,
   `.kiro/steering/*.md` (Kiro's steering files) and `.claude/rules/*.md`;
4. your own notes for the project, kept out of git: `AGENTS.local.md`
   and `CLAUDE.local.md`.

Others arrive only when they apply, with the tool result (or your
message), so the system prompt stays the same all session and nothing
unrelated goes to a cloud model:

- an `AGENTS.md` (or `CLAUDE.md`, `AGENTS.local.md`) in a subfolder, the
  first time the model reads or edits a file under it;
- a rule whose glob matches a file the model reads or edits;
- a manual rule, when you write `#name` in a message or run `/rules name`.

A rule's front matter says when it applies, as in Kiro (Claude Code's
`paths:` list works too):

```markdown
---
inclusion: fileMatch          # always (the default), fileMatch, manual
fileMatchPattern: "src/**/*.ts"
description: TypeScript conventions
---
Use strict mode. Prefer `unknown` to `any`.
```

```markdown
---
inclusion: manual             # only with #release or /rules release
---
How to cut a release: ...
```

A file can pull in others with `@path` (or Kiro's `#[[file:path]]`),
relative to itself, up to four levels deep; a cycle stops. A project's
files import only from the project (yours from your home too): anything
else is asked about when the session starts, and files that may hold
credentials (`~/.ssh`, `.env`, ...) never are.

A project's instruction files came with the repository. The first time
cloak-code sees them (and when they change) it lists them, so you can read
what the model will be told. They're text for the model, never settings:
they can't change permissions, the sandbox or `code.toml`, and front
matter that tries (`mode:`, `allow:`, `tools:`) is ignored with a
warning. Secret values from the vault are scrubbed from them before they
reach the model.

### `#`: remember a line

A message that starts with `#` isn't sent: it's a line to keep. A picker
asks where:

| Place | File | |
|---|---|---|
| project | `AGENTS.md` | shared with the repository |
| local | `AGENTS.local.md` | this project only, kept out of git (`.git/info/exclude`) |
| user | `~/.config/cloak/AGENTS.md` | every project |
| cloak (encrypted) | cloak's encrypted memory | sealed in the vault, never in the repository |

```text
❯ # tests need the docker daemon: run them with make test-docker
❯ # I prefer short answers without summaries
```

A line that looks personal (first person, an email address or a phone
number, words like "password" or "address") starts on cloak's encrypted
memory; others on the local file. A file is written like any edit, through
the permission rules and hooks (in ask mode you see the change first; your
own `AGENTS.md` is in cloak's settings folder, which always asks). The
model hears about it at once; the files are read again from your next
session. (`#name`, where `name` is a
rule, sends the rule with the message instead.)

### Auto memory

The model keeps notes worth remembering (your preferences, how the
project is built, a decision and why) in cloak's encrypted memory, with
the `memory_note` and `memory_put` tools: sealed in the vault, never in
the repository and never in plaintext on disk. What it saves is kept for
**this project** only (a memory per project folder), so a note a
repository talked it into never reaches another project's sessions; your
own `#` notes to cloak's memory are for every project. Saving doesn't
ask, except once the session has read untrusted content (a web page, an
MCP answer, a file from downloads): then every save asks, in every mode,
no "don't ask again", and with nobody to answer (`-p`) it's refused; a
save you allow is kept marked as from outside, never shown to later
sessions as trusted. After a turn where it saved something, a line says
what:

```text
✎ Saved to cloak's encrypted memory: “tests run with cargo nextest” · /memory reviews it
```

The notes (up to 200 lines and 25 KB, never ones that came from web pages
or other outside content) go in the next session's prompt. Turn it off for
a session with `/memory auto off` (the model's saves are then refused),
or for good:

```toml
[memory]
auto = false
```

### `/memory`, `/rules`, `/init`

- `/memory` lists the instruction files loaded and why (`always`,
  `nested, for src/a.rs`, `matched src/**/*.ts (src/a.ts)`, `asked for
  with #name`, what each imports), the rules not loaded yet and when they
  would be, and cloak's encrypted memory (yours and this project's: its
  size, the newest entries, auto memory on or off). Then a picker: open a
  file in `$EDITOR`, edit either part of the encrypted memory in
  `$EDITOR` (one entry a line: delete a line to
  forget it, change it, add lines; it goes through a private temporary
  file, removed after), or turn auto memory on or off. `/memory show`
  only lists; `/memory auto on|off` switches.
- `/rules` lists the rule files and when each applies; `/rules NAME`
  sends one with your next message.
- `/init` has the model look around the project in plan mode
  (read-only) and answer with an `AGENTS.md`: build and test commands,
  layout, conventions. cloak-code scrubs it of anything that looks
  secret (vault values, keys, tokens, `password = ...` lines), shows it,
  and writes it like any edit, through the permission rules; an
  `AGENTS.md` that's already there is replaced only after you said yes to
  that first.

`/context` lists each instruction file with its tokens and why it's
loaded (and those loaded since, which count in the messages), and the
memory in the prompt as its own part.

## Subagents

The model can hand a piece of work to a subagent with its `task` tool: an
agent with its own conversation, prompt, tools and model that works on one
task and reports back. Several run at once (up to four; more wait,
`queued`). They run in the background: the conversation stays yours (type,
send, and the model carries on), and when one finishes a line says so and
its report reaches the model at its next request. If nothing is running
then, a short turn hands the model the report (`[agents] wake_on_report =
false` waits for your next message instead). The model waits for one
(`background: false`) only when its next step needs the result.

```
❯ ⠹ explore(Find callers of Store::list) · running Grep "Store::list" · 11s · 7 tools · 22.9k tokens · local · background
  ⠼ general(Fix the flaky test) · waiting for the model · 42s · 12 tools · 61.0k tokens · VPN ch · background
  ◇ plan(Sketch the migration) · queued · 0.4s · 0 tools · 0 tokens · local · background
  ✓ $ job 1(cargo test) · exit 0 · 38s
  ↑↓ select · enter watch · s stop · b background · esc back
```

They're listed under the prompt, with running commands, as above:
finished ones stay for half a minute, `/agents` lists the whole session's.
↓ on an empty prompt (or `/agents`) puts the keys on the list. Enter
opens a live view of one over the whole screen, the way `attach` shows a
background session: its task, its words as they stream, each tool call
and the start of its result; ↑↓ and pgup/pgdn scroll (it follows the end
until you scroll up), `s` stops it, esc goes back to the session as it
was (what the main agent printed meanwhile follows). A question for you
comes first: the view steps aside while it's up. A row says when a
model has sent nothing for a while (`no reply for 90s`), so an agent
waiting its turn at a local server that serves one request at a time
looks different from one that's stuck.

One the model waited for shows live while it runs and is collapsed into
the scrollback when it's done (`⎿ Done (7 tool uses · 22.9k tokens ·
11s)` and the start of its report); ctrl+o shows its tool calls and the
whole report. Ctrl+b (or `b` on its row) sends it to the background: the
model's turn goes on without its report, which comes later like any
background agent's. Esc stops the turn and the agents it was waiting for,
never the background ones: stop those from the list or `/agents`. Leaving
with background agents still running asks first; they end with the
session.

`[ui] agents = "above"` shows the running agents live above the prompt
instead (the foreground ones in full, the background ones a line each),
`"off"` shows none (`/agents` still lists them).

With `-p`, background agents finish, and the model gets their reports,
before the result; `--no-wait-agents` gives the result without waiting
(they stop with the run). In your editor (`cloak code acp`) and in
background sessions, subagents run in the foreground; in the editor, the
`task` call's title says what its agent is doing as it goes.

Built in: `explore` (read-only search of the code and the web), `plan`
(read-only, returns a plan) and `general` (all of the session's tools),
all on the session's model: whatever you picked with `--llm`, `--model`
or `/model`. A subagent runs on another model only when its file says
so (`model: local`, or a provider and model). Your own go in `.cloak/agents/NAME.md` (or
`.claude/agents/`, Claude Code's format works), or
`~/.config/cloak/agents/` for every project:

```markdown
---
name: reviewer
description: Reviews a change for bugs. Use after editing code.
tools: read, glob, grep, shell     # leave out for all of the session's
model: inherit                     # or local, PROVIDER, or PROVIDER/MODEL
route: local                       # inherit, local, vpn, vpn:CC, tor
---
You review code. Run the tests and report real problems only.
```

`isolation: worktree` (or `"isolation": "worktree"` in the `task` call)
runs an agent in a git worktree of its own, on a new branch (see
[Worktrees](#worktrees---worktree)): it reads, writes and runs commands
there, the main working tree untouched. When it's done, a worktree it
didn't change is removed with its branch; one it changed is kept, and its
report says where (`.cloak/worktrees/agent-NAME-ID`, branch
`worktree-agent-NAME-ID`) for you or the model to look at or merge. Its
changes aren't in the session's checkpoints.

`route: local` keeps an agent on this machine: a local model only (it
refuses to start without one) and no tool that could reach the network.
`vpn`, `vpn:CC` and `tor` send its model and web traffic that way, if your
`code` egress profile allows the route; never `direct`.

A subagent never gets more than the session has: its tools or fewer, its
permission rules and mode (or a stricter `mode:`), its sandbox and egress
profile. Its connections are logged as `code/NAME` (`/audit` shows them
as `NAME/shell`, `cloak agent log --agent code` includes them) and spend
the session's budgets: its commands reach the session's proxy with a
credential of their own, so even their connections are decided and
logged as the subagent. If it reads untrusted content, the session
is marked when its report comes back, and the report counts as untrusted.
A background agent's questions come up in the terminal like any other
(the question says which agent asks); with `-p` nothing can be asked, so
what would ask is refused.

`/agents` lists them and those running; pick one to see its details, edit
it (`$EDITOR`), or stop a running one. `/agents new NAME` starts a file
from a template; `@agent-NAME` in a message asks for that agent. Settings:

```toml
[agents]
max_parallel = 4      # how many run at once
max_depth = 1         # 1: subagents can't start their own
wake_on_report = true # a finished background agent's report starts a short turn
# local = "ollama"    # the model an agent with `model: local` uses (PROVIDER or PROVIDER/MODEL)
```

## Specs: `/spec`

For a feature bigger than one prompt, write it down first. `/spec NAME
IDEA` starts a spec in `.cloak/specs/NAME/` and goes through three steps,
each one approved before the next is drafted:

1. `requirements.md`: user stories with acceptance criteria in EARS form
   (`WHEN … THEN THE SYSTEM SHALL …`);
2. `design.md`: architecture, components, data, error handling, testing;
3. `tasks.md`: a numbered checklist, each task linked to the requirements
   it serves.

The model drafts each file in plan mode (it can read and search the code,
nothing else), the reply is saved to the file, and a picker asks what's
next:

```
  ※ Saved .cloak/specs/login/requirements.md (22 lines): approve it, ask for changes, or edit it.
  requirements.md for login
  ❯ 1. Approve  then the design is drafted
    2. Revise   tell the model what to change
    3. Edit     open requirements.md in your editor
    4. Later    keep it as a draft: /spec login comes back here
```

**Revise** asks what to change and has the model redraft it; **Edit** opens
the file in `$VISUAL`/`$EDITOR`, then shows it again; **Later** stops
there, and `/spec login` carries on from the same place. The gate doesn't
let a step be skipped: there's no design before the requirements are
approved, no tasks before the design, and no running before all three. An
approval is of the file as it was: change an approved file (by hand, or
anything else that can write to the project) and it needs approving
again, and what comes after it waits. Ticking tasks doesn't count as a
change.

The three files are plain Markdown for the team to review and commit.
The approvals are not in them: they're sealed in cloak's vault
(`code/specs/` in the settings folder, one encrypted file per project),
so a commit, a teammate or a tool can't approve a spec for you. With
`--ephemeral` they're kept in memory only.

Specs in `.kiro/specs/NAME/` (Kiro's) are listed and worked on where they
are. The drafting instructions are built in; put your own in
`.cloak/specs/_templates/requirements.md` (and `design.md`, `tasks.md`)
to replace them for the project. They're written like skills (front
matter, then what the model should write).

### Running the tasks

```
❯ /spec run login all
  ▶ task 1. Add the passkey module
◆ general(login task 1) · local
  ⎿ Done (1 tool use · 2.7k tokens · 4.1s)
    Added `src/passkey.rs` with `begin()` and `finish()`.
  ✓ task 1. Add the passkey module
    tasks 1/4 ███░░░░░░░░░
  ▶ task 2.1 Add the attempt limiter
  ▶ task 2.2 Unit tests for the passkey module
    (at the same time: marked [P])
```

`/spec run NAME` runs the next task; `/spec run NAME task 3` that one (a
task with sub-tasks runs them; a named task runs even if it's ticked or
optional); `/spec run NAME all` the rest in order. NAME can be left out
when only one spec has tasks left. Each task goes to a subagent with the
three files and its task as its prompt: `general`, or the agent the task
names in a detail line (`- agent: reviewer`, your own agents included).
It has the session's tools, rules, mode, sandbox and egress, like any
subagent. When it reports, the task is ticked in `tasks.md` (only its box
changes; a parent is ticked when all its sub-tasks are). Tasks next to
each other whose titles end with `[P]` run at the same time. Optional
tasks (`- [ ]* 4. …`) only run when named.

Every task (or `[P]` group) gets a checkpoint, so `/rewind` can undo its
changes, the tick included. A task that fails (its agent says `FAILED:`,
or ends without a report) stops the run, shows the report and asks:
retry, skip it and go on, or stop.

`tasks.md` looks like this:

```markdown
# Tasks

- [ ] 1. Add the passkey module
  - `src/passkey.rs` with `begin()` and `finish()`
  - _Requirements: 1.1, 1.2_
- [ ] 2. Limits and tests
  - [ ] 2.1 Add the attempt limiter [P]
    - _Requirements: 2.1_
  - [ ] 2.2 Unit tests for the passkey module [P]
- [ ] 3. Review against the requirements
  - agent: reviewer
```

In scripts, once the spec is approved in a session:

```sh
cloak code -p --mode accept-edits "/spec run login all"   # each task, stops at a failure (exit 1)
cloak code -p --output-format json "/spec"                 # the specs and where each stands
```

`-p` never drafts or approves (exit 2 says so), and runs nothing unless
all three steps are approved as they are.

## Long runs: `/loop`, `/goal` and schedules

Three ways to let the agent work without a message from you each time.
None of them is a cloud service: a loop and a goal run inside your open
session, a schedule by this machine's own timer.

### `/loop`: again and again while the session is open

```text
/loop 5m check the CI run and tell me when it's green
/loop 1h /cost                       a slash command works too
/loop keep an eye on the deploy logs self-paced: the model says when
/loop                                what's looping, and when next
/loop stop                           end it
```

With an interval (`30s`, `5m`, `2h`, `1h30m`; 10 seconds to 7 days) the
first run is at once and each next one that long after the last ended.
Without one it's self-paced: each reply ends with a `wake: 10m` line
(or `wake: stop` when there's nothing left to watch), kept between 1
minute and 1 hour; a reply that doesn't say waits 10 minutes.

The footer's first row shows it, `↻ loop every 5m · next in 3m 12s`,
with how to stop it: esc during a run stops the run and the loop; esc
twice on an empty prompt stops it between runs (instead of opening
`/rewind`). What you type goes first: a run waits while the prompt has
text. A run that hits `--max-turns`, `--max-cost` or
`--max-egress-bytes` ends the loop.

### `/goal`: work until it's done

```text
/goal make every test in crates/parser pass
/goal --max-cost 2 --max-turns 40 port the CLI to clap 4
/goal                 how it's going: rounds, budget used, the to-do list, its last words
/goal stop            pause it (esc does too)
/goal resume          carry on (resume --max-turns 20 gives it more)
/goal clear           forget it
```

The agent works in rounds: the goal, then "carry on" each round, with a
note on how to report. Every reply ends with `GOAL: DONE`, `GOAL:
CONTINUE` or `GOAL: NEEDS USER: what it needs`. It stops when:

- it says the goal is done (`✓ Goal done (3 rounds, 17 requests).`);
- it needs you, or its reply doesn't say (so it never runs on by
  mistake): answer, then `/goal resume`;
- its budget is spent, or the run's own limits are reached;
- you press esc (the goal is kept, paused).

The budget is the goal's own, on top of the run's limits: model
requests, US dollars (where the model's price is known) and bytes out
(model requests and what tools send). The default, 100 requests, $10 and
200 MB, suits a long run; `--max-turns`, `--max-cost` and `--max-egress`
(each `none` for no limit) set it when starting. It's checked before
every model request, so a round stops in the middle once it's spent.

Progress shows in the to-do list (the model keeps it as it works), and
the goal is pinned above the prompt with what it has used. Both are
saved with the session: after `-c` or `/resume` a goal is there, paused.
Between rounds the conversation is summarized once it's past 60% of the
context window, or your `autocompact` (`--autocompact`, or `[context]` /
the provider's in code.toml) if that's lower; `off` leaves it.

### Schedules: a prompt on a cron time

```sh
cloak code schedule add "0 7 * * 1-5" "summarize yesterday's commits in notes/"
cloak code schedule add @hourly "check the CI and fix what's red" --project ~/src/app \
    --allowed-tools 'shell(cargo test*)' --max-cost 1
cloak code schedule add "*/30 * * * *" "tidy notes/" --offline --llm ollama
cloak code schedule list
cloak code schedule run-now 3f9a1c2e      # as its timer would, now
cloak code schedule remove 3f9a1c2e
```

The time is cron's (`MIN HOUR DAY MONTH WEEKDAY`: lists, ranges, steps,
`mon-fri`, `@hourly`, `@daily`, `@weekly`, `@monthly`). cloak writes the
system's own timer for it, and removes it with `schedule remove`:

| System | Timer |
|---|---|
| Linux | a systemd user timer, `~/.config/systemd/user/cloak-code-ID.{timer,service}` |
| macOS | a launchd agent, `~/Library/LaunchAgents/local.cloak.code.ID.plist` |
| Windows | a Task Scheduler task `\cloak-code\ID` (its XML in `%LOCALAPPDATA%\cloak\code\tasks`) |

Don't edit them: cloak rewrites them. They name only the schedule's id,
with the times the timer needs (the system has to read those), and are
readable by you alone (0600): the prompt, the project's folder and the
settings are sealed in the vault (`code/schedules`), and `run-now` goes
to the project's folder from there. With
`CLOAK_CODE_TIMER_DIR=DIR` the files are written there and nothing is
switched on, to look first.

Each run is `cloak code -p` in the project:

- **Nothing asks.** Nobody is there to answer, so a call that would ask
  is refused, and the run goes on without it. Only your own allow rules
  let a call through: code.toml's `[permissions] allow`, "don't ask
  again" answers, and the schedule's `--allowed-tools` and `--mode`. A
  project's own allow rules never count; its deny and ask rules hold as
  always; protected folders (`.git`, `.claude`, `.cloak`) are never
  written. `run-now` lists what was refused and how to allow it.
  (`cloak-sim` checks this under random rules: `unattended_runs_never_ask_through`.)
- **Its route is the one it was added with.** `--offline` stays
  offline, `--tor` goes over Tor, and it goes direct only if added with
  `--direct`. When the route isn't there, the run fails; it never falls
  back.
- **Limits**: at most 50 model requests unless `--max-turns` says;
  `--max-cost` and `--max-egress-bytes` as for `-p`.
- **Logged sealed.** The run is saved as a session (named `⏱ PROMPT`:
  `cloak code -r ID` opens it), and a sealed record of each run (when,
  how it ended, what was refused) is kept with the schedule.
  `schedule list` shows the last; the timer's own output goes nowhere,
  so nothing of it lands in the system journal.

## Worktrees: `--worktree`

```sh
cloak code --worktree fix-parser   # or -w fix-parser
cloak code -w                      # a new name (wt-1a2b3c)
cloak code -w fix-parser -c        # carry on there, in its last session
```

The session works in a git worktree of its own:
`.cloak/worktrees/NAME` in the main working tree, on a new branch
`worktree-NAME` from the current commit (started from a subfolder, it
starts in the same subfolder there). The main working tree isn't touched:
the sandbox makes only the worktree writable (and the repository's shared
git folder, so commits work), and edits outside it ask, as anywhere
outside the project. `.cloak/worktrees` ignores itself, so the main
tree's `git status` stays clean.

When the session ends, a worktree with no changes (no changed or new
files, no new commits) is removed, with its branch. One with changes is
kept: in the terminal you're asked (`Keep it? [Y/n]`; `n` removes it,
changes and all); with `-p` it's kept. Either way its path and branch are
printed. A NAME that's already a worktree is carried on in, and never
removed at the end.

Protected paths and the sandbox work as in any project, counted from the
worktree (a project inside `.cloak/worktrees/x` or `.claude/worktrees/x`
works normally): its `.git` file, and the shared git folder's hooks and
settings (`hooks/`, `config`, `info/attributes`, `core.hooksPath`), are
read-only to commands and ask before any edit. The rest of the shared git
folder is writable, so a command in the worktree could still move another
branch; the main working tree's files it can't change.

cloak code's own git calls (making, checking and removing worktrees,
telling repositories apart for saved rules, a fetched plugin's commit)
run outside the sandbox, so they run nothing a repository names: no
hooks and no fsmonitor (`-c core.hooksPath=/dev/null -c
core.fsmonitor=false`), no credential helper, every filter, diff and
merge driver the settings name switched off (`git lfs` and the like, a
diff `command` or `textconv`), no external diff, pager, signing program
or editor, no attributes file from outside the repository, not the
system's git settings (`GIT_CONFIG_NOSYSTEM`), and never the network
(`protocol.allow=never`, no lazy fetch). They get only the environment
git needs (`PATH`, `HOME`, the locale, the temp folder, Windows' own):
no `GIT_*` variables, API keys, tokens or VPN settings.

## Sessions

Each session is saved encrypted in the vault (`code/sessions`), with its
plans (`/plan`) and its subagents' runs (what each was asked, its tool
calls and its report: `/agents` lists them again after `/resume` or `-c`,
and `/agents show ID` shows one).

```sh
cloak code -c                      # the session last active in this folder
cloak code -r                      # pick one: type to filter, tab for every folder's
cloak code -r 3f2a9c1e             # by id (the start of one is enough)
cloak code -c --fork               # carry on in a copy; the original stays
cloak code -n "release prep"       # name it (else its title is its first message)
cloak code --ephemeral             # write nothing to disk
cloak code sessions                # list them: id, age, messages, folder, title
cloak code sessions purge --older-than 30d   # remove old ones, checkpoints too
cloak code sessions purge 3f2a9c1e           # or by id, or --all; --dry-run to see
```

**Saved as it goes.** A session is saved as soon as you send a message,
after each reply of the model and after each tool's result, not only
when a turn ends: if cloak-code is killed, crashes, or the computer stops
(a power cut, a hard reset), you lose at most the step that was running
(the request to the model, or the tool call). Each write goes to a new
file that's flushed to disk and then renamed over the old one, so a crash
mid-write leaves the old version or the new one, never half of each.
On a long session that stays cheap: a turn's steps go to a small file
beside the session's (`ID.turn`, encrypted like it, holding only what
changed since the session's own file was written), and the end of the
turn writes the session whole and removes it. Background sessions,
`-p`, the editor's sessions and the subagents' runs (kept with their
session) are saved the same way. `--ephemeral` sessions stay in memory.

**Asked to stop.** SIGTERM or SIGHUP (on Windows, the console window
closing, logging off or shutting down) stops a turn that's running as Esc
does, saves the session, and ends it (exit code 128 plus the signal, as
143 for SIGTERM). If that takes more than 3 seconds, or a second signal
comes, it ends anyway: the turn's steps were already saved.

**A turn cut off.** When you carry on a session whose last turn stopped
part way (`-c`, `--resume`, `/resume`), cloak-code says so: "The last turn
stopped after 7 steps (the computer or cloak-code stopped). Type
“continue” to pick it up." A tool call that never got its result is given
one (`interrupted: no result`, as it may or may not have run: check
before running it again), and a note ends the turn, so the model sees
where it stopped and any provider takes the history. Typing "continue"
picks it up.

**Which `-c` takes.** `-c` carries on the session last active in this
folder: the one written to last (a turn cut off part way counts), not the
one started last. It says which: “Continuing “fix the parser” (42
messages, last active 3 min ago).” `-r` lists them all to pick another.

**Names.** A session's title is its name (`--name`, `/rename`) or its
first message. `/rename -` drops the name.

**Forks.** `--fork` (with `-c` or `-r`) and `/branch` save the conversation
and carry on in a copy: a new id, the same messages, and its own copy of
the checkpoints, so what you do in the fork (and any `/rewind` there)
never changes the original. `/resume` goes back to either. The claude CLI
keeps its own conversation, which can't be copied: a fork of a claude-cli
session starts a new one there.

**Ephemeral.** `--ephemeral` writes nothing under the settings folder: no
session, no checkpoints (they're kept in memory, so `/rewind` still
works), no prompt history, no audit records (`/audit` shows them from
memory), no remembered command trust. It can continue a saved session
(`-c --ephemeral`) without changing it. Files you ask for, like
`/export`, are still written. The claude and codex CLIs then get no
link to their transcript folders (`~/.claude/projects`,
`~/.codex/sessions`): what they write goes into the session's private
home and is deleted with it. Without `--ephemeral` they keep their own
transcripts there, in their own plain JSON, not encrypted by cloak.

The session's private folder (its sockets, the CLI agents' homes with
copies of their sign-in files, `--ephemeral` transcripts) is in
`$XDG_RUNTIME_DIR/cloak-code`, which is in memory, not on disk, and
yours alone; without a short `XDG_RUNTIME_DIR` (macOS, Windows, some Linux
setups) it's `cloak-code-UID` in the temporary folder, 0700, which may be
on disk. It's removed when the session ends, after SIGTERM or SIGHUP too;
a session killed outright (`kill -9`, a crash) leaves it until the next
start of cloak-code, which sweeps every session folder whose process is
gone.

**Keeping and pruning.** At most 500 sessions are kept; older ones go
with their checkpoints:

```toml
[sessions]
keep_days = 90    # removed when unchanged this long (unset: kept until `max`)
max = 200         # at most this many, the oldest go first (default 500)
```

`cloak code sessions purge` with no options removes what those settings
let go now.

**Export and copy.** `/export [FILE]` writes the conversation as Markdown
(default: `cloak-code-TITLE-DATE.md` in the folder you're in): your
messages, the answers, each tool call with its output cut to 20 lines
(`--full` for all of it, `--no-tools` for none), and the subagents'
reports. Every piece goes through the session's scrubber first, so saved
secrets and keys (as they are or encoded, as in tool output) show as
`[credential NAME]`. The file is sealed with [age](https://age-encryption.org)
(`FILE.md.age`): to your own export key, made on first use and kept in
cloak's vault (age's post-quantum hybrid, ML-KEM-768 with X25519;
`[privacy] export_recipient = "age1..."` seals to another key of yours
instead), to someone else's with `--to age1...` (a post-quantum
`age1pq1...` key or a classic one), or with a
passphrase you type twice with `--passphrase`. `cloak code export-open
FILE` opens one (to stdout, or `-o OUT`); so does any age tool with the
key or passphrase. `--plain` writes plain Markdown, and asks first; so
does a place outside the project, or a file already there. Exports and
what `export-open -o` writes are readable by you alone (0600 on Linux
and macOS), a file that was there narrowed too. With
`--ephemeral`, sealing to your own key needs one made in an earlier
session (nothing new is written to the vault): use `--passphrase` or
`--to` otherwise.
`/copy` puts the last answer on the clipboard through the terminal
(OSC 52, wrapped for tmux and screen), redacted the same way; it never
runs a clipboard program. Where the terminal can't take it (`TERM=dumb`,
not a terminal, the Linux console, Terminal.app), or the answer is over
74 kB, it says so: select the text, or `/export` it.

### What it keeps on disk

In your settings folder, all encrypted in cloak's vault: `code.toml`,
`keybindings.json`, `plugins/plugins.json`, and under `code/` your API
keys and secrets, MCP sign-ins, sessions, checkpoints, prompt history,
per-project rules (`code/approvals`), spec approvals, schedules and what
you trusted; its memory is in `agents/`. With `cloak vault lock`, none of
it opens without your passphrase: cloak-code asks for it on the
terminal (or takes `CLOAK_VAULT_PASSPHRASE`), and without either it stops
and says so, rather than read or write anything in plaintext.
`--ephemeral` writes nothing there at all, not even to encrypt a
plaintext `code.toml` it reads.

Not encrypted, because they're yours to edit or run: instruction files
(`AGENTS.md`, `rules/`), `commands/`, `skills/`, `output-styles/`,
`hooks/`, agent definitions (`agents/NAME.md`) and the plugins you
installed. In a project, what cloak-code writes is part of the project:
`AGENTS.md` and `AGENTS.local.md` (`/init`, `#`), `.cloak/specs/`,
`.cloak/agents/`, `.cloak/worktrees/` and the files the model edits.
Elsewhere: a session's temporary folder (its sockets, and the claude,
codex or gemini CLI's private home), removed when it ends; the
background sessions' socket; the system timers for `cloak code
schedule` (they start before you unlock anything, so they hold only the
schedule's id and how to run it: its prompt and settings are encrypted,
and a scheduled run fails while the vault is locked). The full list, cloak-wide, is in
[security.md](security.md#everything-cloak-writes-and-whether-its-encrypted).

## Background sessions

A session can carry on without a terminal: close the window and it keeps
working; come back to it when it's done or has a question.

```sh
cloak code --bg "fix the flaky test"   # start one in the background
cloak code ps                          # list them: id, status, age, route, cost, what it's doing
cloak code agents                      # the manager (below)
cloak code attach 0d090618             # watch it here, answer it, then carry on in it
cloak code kill 0d090618               # stop it (or remove a finished one from the list)
```

In a session, `& TASK` (a line starting with `&`) starts TASK as a new
background session set up like this one (provider, model, mode, route,
offline), and you carry on where you are. `/bg [TASK]` sends the session
you're in to the background (with TASK as its next message, if given) and
leaves; `/sessions` opens the manager.

```text
❯ & check the readme

  ※ Started in the background: 05d72c17. /sessions shows it (or `cloak-code attach 05d72c17`).
```

**The manager** (`cloak code agents`, `/sessions`) is a list under the
prompt, not a full-screen view. Sessions waiting for you come first:

```text
Background sessions  ↑↓ · enter attach · a answer · t transcript · s stop · esc close
❯ fbaad7d3  ? waiting   write out.txt please          ? Write out.txt                    local · 6s
  07888b25  ✓ done      what is this project?         “It's a small demo project.”       local · 6s
```

`a` (or `y`) answers the waiting question in place, with the same picker
the session would have shown you; `enter` attaches; `t` prints the
transcript; `s` stops; `esc` closes. `cloak code ps` is the same list for
scripts.

**Attaching** shows the transcript so far and follows the session live.
Its questions come up as they would in the terminal; esc interrupts the
turn; ctrl+d (or ctrl+c twice) leaves it running. Once its turn is over
the session is yours again, in the usual terminal UI, saved as it was.
A finished session's saved id starts with its background id, so
`attach ID` (or `-r ID`) still finds it after the daemon has gone.

**What stays the same.** A background session runs the same code as one
in the terminal: the same permission rules, mode, sandbox, hooks, routes
and egress policy. A question waits until someone answers it, from
`attach` or the manager, and is never approved for you; an answer the
terminal's picker wouldn't offer (like "don't ask again" for a protected
path) is refused. Each waiting question raises a notification (generic,
as all of cloak code's are; `[notify] method = "off"` turns them off). A
session keeps the route it started with, `--offline` included, until you
change it after attaching. `--ephemeral` sessions are kept in the
daemon's memory only, never on disk, and end with it.

**The daemon.** The first background session starts `cloak code daemon`
for you: one per user, which owns the sessions (each in a process of its
own) and exits a minute after the last one ends with nobody connected.
It listens only on a Unix socket in a folder only you can open
(`$XDG_RUNTIME_DIR/cloak`, else a `cloak-UID` folder in the temporary
folder; `CLOAK_CODE_RUNTIME_DIR` sets another), with mode 0600, and turns
away connections from other users; on Windows, a named pipe with a
random name (kept in that folder, so nobody else can guess it and take
it first), which refuses remote clients and other users, and which
`cloak code` talks to only after checking it's served by your own
account. There's no network listener.
`CLOAK_CODE_DAEMON_IDLE` sets the idle time in seconds.

## For scripts and tests

`--fake-model echo` answers every message with its own text;
`--fake-model script.json` plays a script:

```json
[
  {"text": "Reading.", "tools": [{"name": "read", "input": {"path": "README.md"}}]},
  {"text": "Done."}
]
```

The model's questions are tool calls like any other:

```json
[
  {"tools": [{"name": "exit_plan", "input": {"plan": "1. Fix it\n2. Test it"}}]},
  {"tools": [{"name": "ask_user", "input": {"question": "Which?",
     "options": [{"label": "red"}, {"label": "blue", "description": "the usual"}]}}]},
  {"text": "Done."}
]
```

Subagents get scripts of their own, by description or agent name:

```json
{
  "turns": [
    {"tools": [{"name": "task", "input": {"agent": "explore", "description": "find main", "prompt": "Where is main?"}}]},
    {"text": "It's in src/main.rs."}
  ],
  "agents": {"explore": [{"text": "src/main.rs:1"}]}
}
```

## For contributors: where things live in the UI

The terminal UI is `crates/cloak-code/src/ui/`. The module map is at the
top of `ui/mod.rs`; in short:

| File | What's in it |
|---|---|
| `mod.rs` | the loop between turns; a submitted line becomes a command, `!shell` or a message |
| `state.rs` | `Ui` (what's on screen, what's running) and `Stats` (tokens, turn and tool timings) |
| `turn.rs` | a turn: events shown while keys stay live; `!command`; `Ui::while_busy` |
| `events.rs` | each `UiEvent` shown: text, reasoning, tool lines, the permission question |
| `frame.rs` | the bottom area: live text, spinner, then a picker, or panels + prompt + footer |
| `commands/` | the slash commands, one file each, listed once in `commands::ALL` |
| `picker.rs`, `dialogs.rs` | the one picker component, and `pick` to show any picker |
| `keymap.rs`, `actions.rs` | the app-wide keys as a table, the editor's keys, the `?` panel; and what the app-wide keys do |
| `status.rs` | the footer: the mode's badge row, then `Facts` with one `Segment` per part |
| `statusline.rs` | the custom status line command (`statusline` in code.toml) |
| `spinner.rs` | the spinner line: verb, time, the turn's tokens |
| `usage.rs` | the session's tokens and costs per model (`Ledger`), the line after each turn (`TurnSummary`) |
| `term.rs` | the terminal: raw mode, and `Screen`, which all output goes through (`Screen::capture` writes into a buffer for tests) |
| `panels.rs` | rows pinned above the prompt: the to-do list, queued messages |
| `todo.rs` | the pinned to-do list (ctrl+t) |
| `agents_view.rs` | subagents and background commands: the list under the prompt (its keys, the live view of one), the rows above it with `[ui] agents = "above"`, the collapsed block when one is done, background ones finishing (the `task` tool is `src/subagent.rs`, agent files `src/agents_def.rs`) |
| `question.rs` | a tool's question mid-turn (`ask_user`, a plan to approve): the `Choices` picker |
| `editor/` | the prompt editor (kill ring, undo, paste chips, ctrl+r); `editor/menu.rs` is its `/`, argument and `@` menus and their ranking; `editor/external.rs` is ctrl+g's round trip through `$EDITOR` |
| `mentions.rs` | `@` mentions attached to a message, through the rules; `mentions::Provider` is where other things to mention (MCP resources) plug in |
| `memory.rs` | `#` lines to remember (and the picker of where), `#name` rules with a message, the line after a turn when auto memory saved something, imports from outside asked about at the start; `/memory`, `/rules` and `/init` are in `commands/` (the files themselves: `src/instructions.rs`, `src/memory.rs`) |
| `commands/custom.rs` | running your own commands and skills as `/name` (the files are read by `crate::slash`) |
| `images.rs` | images in the prompt: a pasted path or ctrl+v (OSC 52) becomes a chip; the re-encoding without metadata is `src/images.rs` |
| `notify.rs` | notifications when a turn ends or a question waits (bell, OSC 9/777, the system's), generic unless `detail` |
| `sessions.rs`, `commands/bg.rs` | background sessions: `attach`'s live view and handover, the manager (`cloak code agents`, `/sessions`), `/bg` and `& task` (the daemon, its protocol and the session host are `src/bg/`) |
| `theme.rs`, `commands/theme.rs` | the palette by role in a `Theme` (from `cloak_reqwest::style`, shared with `cloak chat` and the monitor), and `/theme` |
| `privacy.rs` | offline mode from shift+tab, ctrl+p's redaction preview and the one before sending (`preview_redactions`); the redaction itself is `src/privacy.rs`, the route switch `App::reroute` |
| `commands/spec.rs` | `/spec`: the requirements → design → tasks flow with its approval pickers, `/spec run` with its retry/skip/stop question (tasks.md, the gate, sealed approvals and running tasks are `src/specs.rs`; the built-in templates `src/specs/*.md`) |
| `editor/vim.rs`, `commands/keys.rs` | vim mode (a layer in front of the editor's keys: modes, motions, operators, dot-repeat, registers in memory), `/vim`, and `/keybindings`; `keymap::Keymap` is `keybindings.json` over `keymap::BINDINGS` |
| `commands/style.rs` | `/output-style`; the styles and how they change the system prompt are `src/styles.rs` |
| `commands/plugin.rs` | `/plugin` (install through git over the proxy, enable, remove, marketplaces) and each plugin's approval at the start; reading a plugin, its hash and its parts is `src/plugins.rs` |

Adding to it:

- **A slash command:** a file in `ui/commands/` with a `Command` (name,
  aliases, one line of help, an optional argument completer, a handler),
  and one line in `commands::ALL`. The `/` menu, the argument menu,
  `/help` and "did you mean" pick it up.

  ```rust
  pub const HELLO: Command = Command {
      name: "hello",
      aliases: &["hi"],
      help: "say hello",
      args: None,
      run: |cx, args| Box::pin(run(cx, args)),
  };

  async fn run(cx: Cx<'_>, args: Vec<String>) -> Flow {
      cx.ui.say(vec![format!("Hello, {}", args.join(" "))]);
      Flow::Continue
  }
  ```

- **A key:** a variant of `keymap::Action` (and its `editor::Input`
  twin), a line in `keymap::BINDINGS` (the key, the action, and the
  words `/help` and the `?` panel show), and its arm in `actions::run`.
  A key the editor handles itself goes in `keymap::EDITING`. Tests refuse
  a key bound twice, one the editor uses for editing, or one missing
  from `/help`.
- **A footer part:** a `status::Segment` (a priority and a function from
  `Facts` to text) in `status::SEGMENTS`.
- **A report** (like `/status` or `/doctor`): gather the facts into a
  struct, and render them with `commands::view::Report` (headings,
  `key value` rows, ✓/!/✗ checklist rows with a fix under them, all
  wrapped to the width) in a pure `render(&facts, width, &palette)`. Tests
  then render made-up facts without colours and compare the text.
- **A panel above the prompt:** a function in `panels::PANELS`.
- **A picker:** implement `picker::View` and `picker::Picker`, and show
  it with `dialogs::pick`; `picker::rows` gives the shared look.
- **A price:** a `[[price]]` row in `crates/cloak-code/src/model/prices.toml`,
  from the provider's own price page (leave a price out rather than guess).
- **Testing what's drawn:** `Ui::for_test` gives a UI writing into a
  buffer with no colours, and `term::fix_size` fixes the width; feed it
  `UiEvent`s with `events::show` and read the transcript back.

- **Something else to mention with `@`:** a `mentions::Provider` in
  `mentions::providers()`: what it lists for the menu (`server:resource`
  and what it is), which words it owns, and how to read one.
- **Work outside a turn that may ask:** `turn::with_events` runs it the
  way a turn runs (events shown, permission questions answered, esc
  stops it).
- **A question from a tool, mid-turn:** call `tools::interact::ask` with
  a title, an optional Markdown body, choices and an optional "other"
  label; it sends `UiEvent::Question` and waits for the `Reply`. With no
  one at the terminal (`-p`) it returns an error that says so.
