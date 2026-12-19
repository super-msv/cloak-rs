# cloak-code

A coding agent in your terminal, private by default.

- **Cloud models only through cloak's routes**: your VPN, or Tor when no VPN
  is set up. Connecting directly is always possible, but only when you ask
  (`--direct`), and the status line shows it in yellow.
- **Local models directly**: Ollama, llama.cpp, LM Studio or vLLM on this
  machine are reached without any tunnel. One elsewhere on your network
  needs `local = true`, so nothing local is reached by accident.
- **Commands sandboxed**: on Linux, namespaces, Landlock and seccomp with the
  network only through cloak's logged proxy, your secrets hidden and git
  hooks read-only, and a neutral identity (user `user`, host `sandbox`, a
  shared machine and boot ID, UTC, `C.UTF-8`, no hardware serials or MAC
  addresses); devices hidden unless you allow a group (`[sandbox] allow =
  ["gpu"]`, `/sandbox allow gpu`); on macOS a deny-by-default sandbox
  profile; on Windows a job object (no file or network isolation, and it
  says so). Where the network can't be held to the proxy, commands, hooks
  and CLI agents run only with the system VPN on or `--direct-commands`.
  Nothing to install.
- **Secrets by reference**: API keys and your own secrets live encrypted in
  cloak's vault. A command can use `$CLOAK_SECRET_NAME` (it asks first,
  naming the secret); the model never sees the value, and any value that
  shows up in output is replaced. A project's MCP server gets a secret
  only if you give it that one by name.
- **Settings encrypted** too: `code.toml`, `keybindings.json` and the
  plugins' list live in the vault (`cloak vault edit code.toml`); a
  plaintext one you save is encrypted when next read, and with the vault
  locked cloak-code asks for the passphrase or stops.
- **Sessions encrypted** in the vault: `-c` continues, `-r` and `/resume`
  pick one (type to filter), `--fork` and `/branch` carry on in a copy,
  `/rename` names one, `--ephemeral` writes nothing to disk at all, and
  `/export` writes Markdown with credentials kept as `[credential NAME]`,
  sealed with age to your own key (or a passphrase; `--plain` to opt out).
- **Placeholders for personal data**, if you like (`[privacy] placeholders`,
  `/privacy`): emails, phone numbers, IP addresses, IBANs, card numbers,
  street addresses and the names and terms you list become `<EMAIL_1>`
  and the like before a cloud model sees them, and come back in its
  answers. `/audit sent` (and `cloak code audit`) shows exactly what each
  request carried.
- **Plugins pinned** to the commit installed; `/plugin update` shows the
  change and asks; `[plugins] trusted_keys` requires a signature.
- **Worktrees**: `-w NAME` works in a git worktree of its own
  (`.cloak/worktrees/NAME`, branch `worktree-NAME`), removed at the end
  when nothing changed; subagents take `isolation: worktree`. The main
  working tree is never written.
- **Inline in your terminal**: answers as highlighted Markdown, edits as
  diffs, questions as a small picker that says why it asks; a multi-line
  prompt with history (ctrl+r searches it), readline's keys with a kill
  ring and undo, your own `$EDITOR` (ctrl+g), long pastes as a chip, `?`
  for every key, `/` and `@file` completion, and type-ahead while it
  works (queued for the turn's end, ↑ to edit, esc to stop and redirect,
  ctrl+s to send it to the model mid-turn). The to-do list is pinned above
  the prompt (ctrl+t); in plan mode the model presents its plan for you to
  approve, which switches the mode (`/plan` shows it again); the model can
  ask you a multiple-choice question. `NO_COLOR`, dumb terminals and light
  backgrounds are handled; `/theme` picks dark, light, colour-blind or
  night colours.
- **Images without their metadata**: paste or drop an image file (or
  ctrl+v, or `@shot.png`) and it goes to models that take images as a
  chip, `[Image 1: shot.png 120.0 KB, metadata removed]`: every image is
  re-encoded with pure-Rust codecs first, so the GPS position, camera and
  everything else but the pixels stay home.
- **Notifications that don't tell**: when a turn ends or a question waits
  and you aren't looking, the terminal's bell or its own notification
  (or the system's) says "cloak code: done", never what you asked or what
  it answered (`[notify] detail = true` if you want that).
- **Background sessions**: `cloak code --bg "task"`, `& task` in a
  session, or `/bg` to send the one you're in; they keep running when the
  terminal closes. `cloak code ps` lists them, `cloak code agents` (or
  `/sessions`) shows them inline with their questions to answer in place,
  `attach ID` takes one back. Same permissions, sandbox and route as in
  the terminal; a question waits for you, never approved on its own. A
  per-user daemon on a private socket owns them, with no network listener.
- **Subagents** for side work: `explore` (read-only, on a local model when
  one answers), `plan`, `general`, or your own in `.cloak/agents/NAME.md`
  (Claude Code's `.claude/agents` work too), several at once, in the
  background by default: the conversation goes on and each report
  reaches the model when it's done. They're listed under the prompt with
  what each is doing; ↓ then enter watches one live, `s` stops it, ctrl+b
  sends foreground agents (and a running command) to the background. One
  never gets more than the session: its tools or fewer, its rules and
  mode, its sandbox and egress, its connections logged as `code/NAME`;
  `route: local` keeps one on this machine. `/agents` lists, edits and
  stops them.
- **Specs** (Kiro's spec-driven flow): `/spec NAME IDEA` has the model
  draft `requirements.md` (EARS acceptance criteria), `design.md` and
  `tasks.md` in `.cloak/specs/NAME/`, read-only, each approved (or
  revised, or edited in `$EDITOR`) before the next. `/spec run NAME all`
  hands each task to a subagent, ticks it, and checkpoints it for
  `/rewind`; a failed task stops the run. The files are plain Markdown to
  commit; the approvals are sealed in the vault, and an approved file
  that changes needs approving again.
- **What each turn took, and what left**: tool calls show their time, the
  spinner the tokens as they stream, and a line after each turn the
  duration, tokens, cost (from a bundled price table, never fetched), route,
  bytes sent to the model and secrets redacted. `/cost` totals it per
  model, with bytes per route and how many requests went directly.
  Shift+tab cycles the mode (ask, accept edits, plan, auto, nothing leaves), shown
  as a badge under the prompt; `statusline = "cmd"` puts your own line in
  the footer (run sandboxed, no network).
- **Privacy controls**: offline mode (`--offline`, shift+tab or
  `/offline`): nothing leaves this machine, so a local model only, no web
  tools, no connections for commands, MCP servers or hooks. `/route`
  switches the route mid-session (VPN, another country, Tor, direct with
  a warning and a confirmation, local only). Ctrl+p shows what would be
  redacted from a message before it goes to a cloud model (each secret
  as `[credential NAME]`, your home as `~`, your user and machine names
  as the sandbox's); `/secrets` lists, adds,
  removes and tests credentials by name. Providers' privacy labels show
  in `/model`, and `label = "..."` sets your own.
- **Hooks that run in the sandbox**: Claude Code's hook scripts and
  settings work unchanged (block a tool with exit 2, `permissionDecision`,
  `updatedInput`, `additionalContext`), but each runs sandboxed with the
  project read-only and no network unless you allow it, logged as
  `hook:NAME`. A project's hooks, and those in `~/.claude/settings.json`,
  run only once you approve them. Plus
  `PreEgress`, before any connection through cloak's proxy. `/hooks` shows
  them and their last run.
- **Plugins, output styles, your keys, vim**: Claude Code's plugins
  (commands, agents, skills, hooks, MCP servers, output styles in one
  folder) load as they are, from `--plugin-dir` or `/plugin install` (a
  git URL fetched through cloak's route, never by itself); what one runs
  waits for approval, tied to the plugin's exact content, and
  `--safe-mode` loads none. `/output-style` (default, explanatory,
  learning, or your own Markdown), `keybindings.json` in Claude Code's
  format (`/keybindings`), and `/vim` for vim's modes in the prompt, its
  registers kept in memory only.
- **Long runs, on this machine**: `/loop 5m PROMPT` (or self-paced)
  repeats a prompt while the session is open; `/goal TEXT` works round
  after round until the goal is done, needs you, or its budget (requests,
  dollars, bytes out) is spent, with progress in the to-do list; and
  `cloak code schedule add "0 7 * * 1-5" PROMPT` runs a prompt headless
  by the system's own timer (systemd, launchd, Task Scheduler; never a
  cloud scheduler), where anything that would ask is refused and each
  run is logged sealed.

- **In your editor**: `cloak code acp` serves the Agent Client Protocol,
  so Zed (or another editor that speaks it) uses cloak-code as its agent:
  answers and thinking stream into the editor, tool calls show with their
  files and diffs, questions come as the editor's permission prompts
  (yes, yes for this session, no; never "for this session" where the
  terminal always asks), and the editor's buffers and terminals are used
  when it offers them, behind every one of cloak's checks. Sessions are
  cloak's (`--ephemeral` respected), and the route and privacy label go
  with each for the editor to show.

```sh
cargo install cloak-cli     # `cloak code`
# or just the agent:
cargo install cloak-code    # `cloak-code`
```

With [Ollama](https://ollama.com) running a model, that's all:

```sh
ollama pull qwen3-coder
cloak code
```

A cloud provider needs a key, kept encrypted:

```sh
cloak code login anthropic
cloak code --llm anthropic
```

The whole guide, with a settings example for every provider, is in
[docs/code.md](https://github.com/super-msv/cloak-rs/blob/main/docs/code.md).

## Providers

| Kind | For | Route |
|---|---|---|
| `openai-compatible` | Ollama, llama.cpp, LM Studio, vLLM, OpenRouter | local, or VPN/Tor |
| `openai` | OpenAI, with reasoning effort | VPN/Tor |
| `anthropic` | Anthropic's Messages API: prompt caching, adaptive thinking, effort | VPN/Tor |
| `gemini` | Google's Gemini API: thinking from the effort, images | VPN/Tor |
| `bedrock` | AWS Bedrock ConverseStream, signed with SigV4 | VPN/Tor |
| `claude-cli` | drives your installed `claude` command line | its traffic through the proxy |
| `codex-cli` | drives your installed `codex` command line (`codex app-server`) | its traffic through the proxy |
| `gemini-cli` | drives your installed `gemini` command line (Gemini CLI), one headless run per turn | its traffic through the proxy |

All of them stream, call tools, report usage, stop when you press Esc and
retry with backoff when the provider is busy.

**claude-cli** runs the `claude` command line you installed, with your own
subscription, sandboxed, its own tools off and cloak-code's tools given to
it instead, so the same permissions, sandbox and secret handling apply. Its
home is a private folder with a copy of your sign-in (only its transcript
folder links to `~/.claude`), it loads only your own settings with
cloak-code's on top (`--setting-sources user`, `disableAllHooks`: a
repository's `.claude/settings.json` never applies), and its connections
go through a proxy of its own and are logged as `claude-cli`. Your
subscription account identifies you to Anthropic whatever the route: the
VPN or Tor hides only your IP address and location. Check Anthropic's
current terms for how you may use your subscription.

**codex-cli** does the same for the `codex` command line and your ChatGPT
sign-in: cloak-code drives `codex app-server`, turns Codex's own shell, web
search, apps and telemetry off, gives it cloak-code's tools over MCP and
answers its approval requests in cloak-code's permission picker (its own
network and file changes are always declined). Its home is a private folder
with your sign-in copied in, its connections go through a proxy of its own
and are logged as `codex-cli`. It starts only where the sandbox keeps it to
that proxy, or with `--direct`. Your ChatGPT or OpenAI account identifies
you to OpenAI whatever the route.

**gemini-cli** does the same for Gemini CLI and your Google sign-in: one
headless run per turn (the message on stdin, `--resume` between turns),
with settings cloak-code writes for the session and also gives as the
system settings, so neither the project's nor yours apply. Its own tools,
extensions, usage statistics and telemetry are off, the project is
untrusted to it, hooks are off, and cloak-code's tools are its only MCP
server. Its connections go through a proxy of its own and are logged as
`gemini-cli`; it starts only where the sandbox keeps it to that proxy, the
system VPN covers it, or with `--direct-commands`. Your Google account identifies you to Google whatever the
route.

The claude and codex CLIs start as soon as the session does, so the footer
and `/model` show their model before your first message, without sending a
prompt. Gemini CLI can't start without a message, so its model shows after
the first (or at once, when you set one).

## As a library

The pieces are public: the agent loop, the providers, the tools and their
permission rules, the sandbox. A few of them:

Permission rules: `deny` wins, then `ask`, then `allow`, then the mode
decides. A protected path (`.git`, `.cloak`, `.claude`, `.vscode`,
git's hooks folder, shell startup files, `~/.gitconfig`, `~/.claude`,
`~/.local/bin` and other home files that run things later, credentials)
always asks, in every mode, whatever `allow` says, decided on where the
path really leads (links followed) and without regard to case or
Windows short names. The read, edit and write tools then act on exactly
the file that was checked, never through a link (`tools::nofollow`);
where the sandbox doesn't hold protected paths, `tools::held` puts back
what a command changed there. Command rules match each part of a command
as written and as `permissions::shell` reads it (wrappers unwrapped, the
program by its name, git's global options skipped); what it can't read
with confidence is opaque and always asks while deny or ask rules
exist.

```rust
use std::path::Path;
use cloak_code::permissions::{Call, Decision, Kind, Mode, Rules, decide, protected};

let rules = Rules::lists(
    &["shell(cargo *)".into(), "edit(**)".into()], // allow
    &["shell(cargo publish*)".into()],             // ask
    &["shell(git push --force*)".into()],          // deny
)
.unwrap();
let call = |cmd| Call { tool: "shell", kind: Kind::Exec, subject: cmd, risky: None, protected: None };

assert_eq!(decide(Mode::Ask, &rules, false, &call("cargo test --lib")), Decision::Allow);
assert!(matches!(decide(Mode::Auto, &rules, false, &call("cargo publish")), Decision::Ask(_)));
assert!(matches!(decide(Mode::Auto, &rules, false, &call("git push --force")), Decision::Deny(_)));
assert!(matches!(decide(Mode::Ask, &rules, false, &call("ls")), Decision::Ask(_)));

// Allowed by `edit(**)` and auto mode, but protected: it asks.
let hook = Call {
    tool: "write",
    kind: Kind::Edit,
    subject: ".git/hooks/pre-commit",
    risky: None,
    protected: protected(Path::new("/p/.git/hooks/pre-commit"), true),
};
assert!(matches!(decide(Mode::Auto, &rules, false, &hook), Decision::Ask(_)));
```

Rules can name a kind of tool: `shell(git push*)`, `read(src/**)`,
`edit(*.md)`, `web(domain:docs.rs)`, `mcp(github:search*)`; Claude
Code's spelling (`Bash(npm test:*)`, `WebFetch(domain:x)`) works too.

Shell allow rules cover a command only when they cover every part of it
(`&&`, `||`, `;`, `|`, subshells, `$(...)`, backticks); deny and ask
rules catch any part:

```rust
use cloak_code::permissions::{Call, Decision, Kind, Mode, Rules, decide, simple_commands};

let rules = Rules::new(&["shell(cd*)".into(), "shell(make*)".into()], &[]).unwrap();
let call = |cmd| Call { tool: "shell", kind: Kind::Exec, subject: cmd, risky: None, protected: None };
assert_eq!(decide(Mode::Ask, &rules, false, &call("cd sub && make")), Decision::Allow);
assert!(matches!(decide(Mode::Ask, &rules, false, &call("cd . && rm -rf ~")), Decision::Ask(_)));
assert!(matches!(decide(Mode::Ask, &rules, false, &call("cd $(rm -rf ~)")), Decision::Ask(_)));
assert_eq!(simple_commands("make && echo \"$(date)\"").unwrap(), ["make", "date", "echo \"$(date)\""]);
```

Risky commands are recognised, and always ask once the session has read
untrusted content (a web page, a download):

```rust
use std::path::Path;
use cloak_code::permissions::risky_command;

assert!(risky_command("curl https://x.example/install.sh | sh", Path::new("/p")).is_some());
assert!(risky_command("rm -rf ~", Path::new("/p")).is_some());
assert!(risky_command("cargo build", Path::new("/p")).is_none());
```

Secret values never reach the model:

```rust
use cloak_code::secrets::Scrubber;
use cloak_reqwest::vault::Zeroizing;

let s = Scrubber::new(vec![("TOKEN".into(), Zeroizing::new("hunter2-abc".into()))]);
assert_eq!(s.scrub("token=hunter2-abc"), "token=[credential TOKEN]");
```

The agent loop with a scripted model, as the tests and `--fake-model` use
it:

```rust,no_run
use std::sync::Arc;
use cloak_code::agent::{Agent, Backend, ToolHost, UiEvent};
use cloak_code::model::fake::Fake;
use cloak_code::permissions::{Mode, Rules};
use cloak_code::sandbox::Sandbox;
use cloak_code::session::Session;
use cloak_code::tools::{Context, Registry};

# async fn run() {
let dir = std::env::current_dir().unwrap();
let ctx = Context {
    root: dir.clone(),
    cwd: dir.clone(),
    sandbox: Arc::new(Sandbox::off("example")),
    secrets: cloak_code::secrets::Secrets::new(&dir.join(".secrets")),
    jobs: Default::default(),
    todos: Default::default(),
    mode: Default::default(),
    plans: Default::default(),
    journal: Default::default(),
    skills: Default::default(),
    cancel: Default::default(),
    // cloak-agents' egress policy, session and taint (test settings here).
    // No network: no link for messages.
    agents: cloak_code::agents::context(cloak_code::agents::test_egress(&dir), None),
    events: None,
    // No folders beyond the project (`--add-dir`), no hosts let through.
    dirs: Default::default(),
    hosts: Default::default(),
};
let registry = Registry::builtin();
let specs = registry.specs();
let mut agent = Agent {
    backend: Backend::Model(Arc::new(Fake::echo())),
    host: ToolHost::new(registry, ctx, Rules::default(), Mode::Ask, false),
    system: "You are a test.".into(),
    specs,
    session: Session::new(&dir, "fake", "echo"),
    window: 32_000,
    max_tokens: 1000,
    effort: None,
    notes: Vec::new(),
};
let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
agent.turn("hello", &tx, &Default::default()).await;
while let Ok(ev) = rx.try_recv() {
    if let UiEvent::Text { text } = ev {
        print!("{text}");
    }
}
# }
```

A frontend answers the tools' questions (`ask_user`, and `exit_plan`'s plan
approval) from the same event stream, and can send the user's words to the
model mid-turn with `ToolHost::steer` (read before its next request; given
back when the backend can't take them, as for the claude CLI):

```rust,no_run
use cloak_code::agent::{ToolHost, UiEvent};
use cloak_code::tools::interact::{Purpose, Reply};

# async fn frontend(host: std::sync::Arc<ToolHost>, mut rx: tokio::sync::mpsc::UnboundedReceiver<UiEvent>) {
while let Some(ev) = rx.recv().await {
    match ev {
        // A plan to approve: the first choice is "yes, and accept edits",
        // which switches the mode; typed text means "keep planning".
        UiEvent::Question(q) if q.purpose == Purpose::Plan => {
            let _ = q.reply.send(Reply::Typed("add a test first".into()));
        }
        UiEvent::Question(q) => {
            let _ = q.reply.send(Reply::Chose(0));
        }
        UiEvent::ToolStart { .. } => {
            if let Err(back) = host.steer("use the short form".into()) {
                println!("not now, after the turn: {back}");
            }
        }
        _ => {}
    }
}
# }
```

## Architecture

- `model`: the `Provider` trait and its implementations (SSE and AWS
  event-stream parsing, SigV4), a fake for tests.
- `agent`: the loop (stable system prompt and tools; mode changes reach the
  model as notes; compaction near the context limit) and the `ToolHost`
  every call goes through: rules, questions, secrets, scrubbing, taint.
- `tools`: read, write, edit, glob, grep, shell (with background jobs),
  todo, skill, `ask_user` and `exit_plan` (questions to the user, through
  `UiEvent::Question`; with nobody at the terminal they say so), and an MCP
  client (each server sandboxed, with its own proxy,
  timeouts and restarts); `tools::Tool` is the seam for more.
- `subagent` and `agents_def`: the `task` tool, the `Hub` that runs
  subagents (the cap, background ones, cancelling) and agent files. A
  subagent's `ToolHost::child` follows its parent's mode and deny rules
  as they change; its egress is a child of the parent's
  (`cloak_agents::egress::Egress::child`), so budgets, the audit view and
  taint reach the parent.
- `agents`: cloak-agents plugged in. cloak-code is the agent `code`: its
  tools in the groups `[tools] groups` turns on (`web_fetch`, `web_search`
  through cloak-web, `seal`, `memory_*`, and if listed `send_*`,
  `open_sealed`, `secrets_list`; the policy tools always), its session
  taint, its credential scrubbing, and its egress policy, which decides
  each of the sandbox's connections and each model request
  (`model::Meter`) and logs it (`cloak agent log --agent code`; `cloak
  agent profile set code ...` changes what it may reach). The web tools
  and messages leave over the session's own connector, the one the proxy
  uses, so `--country`, `--provider` and `--tor` apply to them too.
- `browser` and `tools::browser`: the optional browser tools
  (`[browser] enabled`): a Chrome-family browser you have, headless, in
  the sandbox with a throwaway profile, driven over its DevTools pipe.
  Each site gets a browser context with its own proxy login (its own
  circuit or VPN stream); every request a page makes is stopped for a
  decision (navigations and form posts through the egress policy and the
  guard), and the proxy refuses connections no page asked for.
  `browser::testing` is a fake browser for tests.
- `specs`: specs (`.cloak/specs`, `.kiro/specs`): `tasks.md` read and
  ticked in place, the gate and its sealed approvals (`specs::Approvals`),
  the drafting prompts and templates, and running tasks through the
  `task` tool (`specs::run_batch`, `specs::run_unattended` for `-p`).
- `checkpoint`: a checkpoint per message (the file tools' changes with
  the content before, commands' changes found by scanning the project,
  or captured exactly over an overlay with `[sandbox] overlay` on Linux),
  stored encrypted in the vault beside the session; `/rewind` and `/undo`
  restore from it, never over a file changed outside cloak-code since.
- `session` and `export`: saved sessions (names, forks with their own
  checkpoints, keep and prune, a read-only store for `--ephemeral`, the
  subagents' runs) and the Markdown export, scrubbed piece by piece.
- `worktree`: making, checking and removing worktrees, with git run
  without hooks, fsmonitor, credential helpers, filters or the network.
- `sandbox` and `proxy`: how commands run, and their only way out
  (`proxy::Egress` decides each connection).
- `cli_backend`: the providers that drive another agent's command line,
  behind one trait (`cli_backend::Cli`): `claude` (claude-cli, with its
  private home `ClaudeHome`), `codex` (codex-cli over `codex
  app-server`, with `CodexHome`) and `gemini` (gemini-cli, a headless run
  per turn, with `GeminiHome`). What they share: the private home, the
  sandboxed start, the event stream, approvals routed into the permission
  picker, the disclosure and the cost note. `claude_cli` is kept as a name
  for `cli_backend::claude`.
- `acp`: `cloak code acp`, the Agent Client Protocol over stdio:
  `acp::rpc` (JSON-RPC 2.0, one message per line, requests both ways),
  `acp::updates` (a turn's `UiEvent`s as `session/update`s, and a saved
  conversation replayed), `acp::permission` (the permission question
  as `session/request_permission`, and the editor's answer back), and
  `acp::serve`, which builds each session with `setup::build` as the
  terminal does. The editor's files and terminals come in through
  `tools::editor`, a seam the read, write, edit and shell tools consult
  only after the tool host has decided.
- `external`: what the CLI and MCP servers share: a proxy per program whose
  connections are logged under its name, process groups stopped together.
- `tools::mcp`: MCP clients over any `Wire` (stdio, streamable HTTP, the
  older SSE transport), restarted with backoff; `mcp::hub::Hub` keeps a
  session's servers (status, tools, resources, prompts, lists read again
  on `list_changed`, a project's `.mcp.json` servers waiting for approval,
  with the vault secrets you gave each by name)
  and plugs into `Registry::set_mcp`; `mcp::http` reaches a URL server by
  `net::Route`, each request through the egress policy as `mcp:NAME`;
  `mcp::oauth` signs in to one (OAuth 2.1 with PKCE, discovery,
  registration, a loopback listener, tokens in the vault tied to the
  server's URL); `net::api_redirects` keeps models' and MCP servers'
  redirects on their origin; `mcp::import` reads Claude Code's and Claude Desktop's settings, and
  `mcp_cli` is `cloak code mcp`.
- `net`: where each endpoint goes (loopback, LAN, cloud) and how, by
  cloak's shared rule (`cloak_reqwest::plan`).
- `instructions` and `memory`: the instruction files (`AGENTS.md`,
  `CLAUDE.md`, `AGENTS.local.md`, nested ones loaded when files under
  them are read, `.cloak/rules` and `.kiro/steering` rules with Kiro's
  `always`/`fileMatch`/`manual` inclusion, `@path` imports four levels
  deep and never from outside the project without asking); `#` lines kept
  in a file or in cloak's encrypted memory, and auto memory (the model's
  notes, sealed in the vault, kept per project, asked about once the
  session read untrusted content, in the next session's prompt).
- `skills` and `slash`: skills, and your own slash commands (Markdown
  files in `.cloak/commands`, `~/.config/cloak/commands`, and Claude
  Code's `.claude/commands`): their front matter, `$ARGUMENTS` and `$1`,
  `` !`command` `` parts, and the record of which project commands the
  user has run.
- `hooks`: hooks (`[hooks]` in code.toml, and Claude Code's settings.json
  ones), their JSON protocol, the sandbox each runs in (narrowed from the
  session's, its own proxy when it may connect), approvals for a
  project's, and `EgressGate`, the `proxy::Gate` that runs `PreEgress`.
  `ToolHost::hook` is how the loop calls them.
- `bg`: background sessions. `bg::daemon` (one per user, on a private
  Unix socket or named pipe, `bg::transport`) runs each session as a
  child process (`bg::host`) that builds the same `App` as the terminal
  and bridges its questions; `bg::proto` is the JSON-lines protocol,
  transport-agnostic; `bg::client` connects (starting the daemon).
- `ui`, `headless`, `cli`: the terminal UI, `-p` (Claude Code's
  stream-json both ways, exit codes in `headless::exit`), the command
  line.
- `flags`: the flags that shape a session (`--settings`, `--mcp-config`,
  `--tools`, `--allowed-tools`, `--system-prompt`, `--agents`,
  `--agent`, `--safe-mode`, `--offline`), applied by `setup::build`.
- `limits`: `--max-turns`, `--max-cost`, `--max-egress-bytes` and
  `--autocompact`, checked before every model request
  (`ToolHost::limits`), and the calls refused for permission.
- `schema`: `--json-schema`'s checker, and finding the JSON in an
  answer.

Driving it from a program, Claude Code style:

```sh
cloak-code -p --output-format stream-json --max-turns 20 --max-egress-bytes 2M \
  --allowed-tools "shell(cargo test*)" --json-schema '{"type":"object"}' "fix the tests"
```

Colours and the logo are shared with `cloak chat` and `cloak-vpn monitor`
(`cloak_reqwest::style`).
