//! The command line: `cloak agent …` and `cloak mcp` (feature `cli`).

use std::ffi::OsString;
use std::io::{IsTerminal, Read};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

use clap::{Args, Parser, Subcommand};

use crate::audit::{AuditLog, Filter};
use crate::egress::{Egress, Profile, Profiles, Request, Route, Verdict};
use crate::memory::Memory;
use crate::secrets::{Broker, NewSecret};
use crate::session::Session;
use crate::store;
use crate::tool::{Context, Group, Registry};

#[derive(Parser)]
#[command(
    name = "cloak agent",
    about = "Rules, credentials, memory and the audit log for agents (MCP clients, coding agents)",
    after_help = "Agents use these through `cloak mcp` (an MCP server) or a program built on \
    cloak-agents. Each agent has a profile by name (--agent, or CLOAK_AGENT; `default` \
    otherwise): what it may reach, by which route, how much, and who it may send to."
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// What agents did: every request, message and opened file
    #[command(after_help = "From the encrypted audit log in your settings folder.")]
    Log {
        /// Only this agent's, and its subagents' (`--agent code` shows
        /// `code/explore` too)
        #[arg(long, short)]
        agent: Option<String>,
        /// Only this session's.
        #[arg(long)]
        session: Option<String>,
        /// From then on: a time ago (1h, 7d) or a date (2026-12-01).
        #[arg(long)]
        since: Option<String>,
        /// The last N.
        #[arg(long, short = 'n', default_value_t = 100)]
        limit: usize,
        /// One JSON object a line.
        #[arg(long)]
        json: bool,
    },
    /// How long the audit log keeps records
    Retention {
        /// Keep records this long (30d, 12w); without it, show the setting.
        keep: Option<String>,
        /// And at most this many.
        #[arg(long)]
        max: Option<u64>,
    },
    /// Show agents' profiles, or change one
    Profile {
        #[command(subcommand)]
        action: Option<ProfileAction>,
    },
    /// Credentials agents may use, without seeing them
    Secret {
        #[command(subcommand)]
        action: SecretAction,
    },
    /// An agent's encrypted memory
    Memory {
        /// Whose.
        #[arg(long, short, env = "CLOAK_AGENT", default_value = "default")]
        agent: String,
        #[command(subcommand)]
        action: Option<MemoryAction>,
    },
    /// Would a request to URL be allowed for an agent?
    Check {
        /// The URL.
        url: String,
        /// The agent.
        #[arg(long, short, env = "CLOAK_AGENT", default_value = "default")]
        agent: String,
    },
    /// The MCP server (same as `cloak mcp`)
    Mcp(McpArgs),
}

#[derive(Subcommand)]
enum ProfileAction {
    /// Show one agent's profile
    Show {
        /// The agent.
        name: String,
    },
    /// Change (or make) an agent's profile
    #[command(after_help = "Host patterns: `example.com` (and its subdomains), \
        `=example.com` (only it), `*.example.com`. Routes: vpn, vpn:COUNTRY (vpn:ch), tor, \
        and direct (straight from this machine, outside the VPN) only if you add it.")]
    Set(SetArgs),
    /// Remove an agent's profile (it gets the default one)
    Remove {
        /// The agent.
        name: String,
    },
}

#[derive(Args)]
struct SetArgs {
    /// The agent.
    name: String,
    /// Allow these hosts (once any are allowed, only they are).
    #[arg(long, value_delimiter = ',')]
    allow: Vec<String>,
    /// Never these hosts (wins over --allow).
    #[arg(long, value_delimiter = ',')]
    deny: Vec<String>,
    /// Take these hosts off the allow and deny lists.
    #[arg(long, value_delimiter = ',')]
    unlist: Vec<String>,
    /// Requests a session may make (`none` for no limit).
    #[arg(long)]
    max_requests: Option<String>,
    /// Bytes a session may move (50M, 2G; `none` for no limit).
    #[arg(long)]
    max_bytes: Option<String>,
    /// The routes it may use, preferred first: vpn, vpn:ch, tor, direct.
    #[arg(long, value_delimiter = ',')]
    route: Vec<String>,
    /// Log hosts only, not paths: on or off.
    #[arg(long)]
    hosts_only: Option<OnOff>,
    /// Let it reach this machine and private networks: on or off.
    #[arg(long)]
    private_addresses: Option<OnOff>,
    /// Who it may send to: me, contact names (`none` to turn sending off).
    #[arg(long, value_delimiter = ',')]
    send_to: Vec<String>,
}

#[derive(Clone, Copy, clap::ValueEnum)]
enum OnOff {
    On,
    Off,
}

impl OnOff {
    fn on(self) -> bool {
        matches!(self, OnOff::On)
    }
}

#[derive(Subcommand)]
enum SecretAction {
    /// Add a credential (its value is read from stdin, or asked for)
    #[command(
        after_help = "Example:\n  cloak agent secret add github --host api.github.com --prefix 'Bearer '\n\n\
        The value is never taken as an argument (it would be in your shell history)."
    )]
    Add {
        /// Its name, as agents refer to it.
        name: String,
        /// Hosts it may be sent to (patterns as for profiles).
        #[arg(long = "host", required = true, value_delimiter = ',')]
        hosts: Vec<String>,
        /// The header it goes in.
        #[arg(long, default_value = "Authorization")]
        header: String,
        /// What comes before it in the header ("Bearer ", "token ").
        #[arg(long, default_value = "")]
        prefix: String,
        /// Methods it may be used with.
        #[arg(long = "method", value_delimiter = ',', default_value = "GET")]
        methods: Vec<String>,
        /// Only for these agents.
        #[arg(long = "agent", value_delimiter = ',')]
        agents: Vec<String>,
    },
    /// The credentials, without their values
    List,
    /// Remove a credential
    Remove {
        /// Its name.
        name: String,
    },
}

#[derive(Subcommand)]
enum MemoryAction {
    /// Everything it remembers
    List,
    /// Find entries
    Search {
        /// Words to look for.
        query: Vec<String>,
    },
    /// Forget an entry (by key or ID)
    Forget {
        /// The key or ID.
        key: String,
    },
    /// Forget everything
    Clear,
    /// The namespaces there are
    Namespaces,
}

/// `cloak mcp`'s options.
#[derive(Args)]
pub struct McpArgs {
    /// The agent: its profile, memory and audit records.
    #[arg(long, short, env = "CLOAK_AGENT", default_value = "default")]
    agent: String,
    /// Tool groups: web, send, seal, open, memory, secrets (or all).
    /// Default: web, seal, memory. send and open are off unless named
    /// here.
    #[arg(long)]
    tools: Option<String>,
    /// Serve streamable HTTP on this port of 127.0.0.1 instead of stdio
    /// (POST /mcp, with the bearer token from CLOAK_MCP_TOKEN or one made
    /// up and printed).
    #[arg(long, value_name = "PORT")]
    http: Option<u16>,
    /// Add the computer tool: a sandboxed virtual desktop of its own
    /// (Linux, with Xvfb or Xephyr) the client's model sees and drives,
    /// its apps' traffic through your VPN and the agent's profile. Never
    /// your own desktop.
    #[arg(long)]
    computer: bool,
}

pub use crate::tool::{Extra, ExtraTools};

#[derive(Parser)]
#[command(
    name = "cloak mcp",
    about = "An MCP server (stdio, or HTTP on this machine) with cloak's agent tools",
    after_help = "In an MCP client's settings:\n  \
        {\"mcpServers\": {\"cloak\": {\"command\": \"cloak\", \"args\": [\"mcp\", \"--agent\", \"coder\"]}}}\n\n\
        Every request goes through your VPN (or Tor) and the agent's profile (`cloak agent \
        profile`), and into the audit log (`cloak agent log`)."
)]
struct McpCli {
    #[command(flatten)]
    args: McpArgs,
}

fn settings() -> Result<PathBuf, String> {
    store::default_dir()
        .ok_or_else(|| "can't tell where your settings folder is: set CLOAK_CONFIG_DIR".into())
}

fn finish(name: &str, r: Result<(), String>) -> ExitCode {
    match r {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{name}: {e}");
            ExitCode::from(1)
        }
    }
}

/// `cloak agent …`: `args[0]` is the program's name.
pub fn main_from(args: Vec<OsString>) -> ExitCode {
    let cli = match Cli::try_parse_from(args) {
        Ok(c) => c,
        Err(e) => e.exit(),
    };
    if let Command::Mcp(m) = cli.command {
        return mcp(m, no_extra());
    }
    finish("cloak agent", run(cli.command))
}

/// `cloak mcp …`: `args[0]` is the program's name.
pub fn mcp_main(args: Vec<OsString>) -> ExitCode {
    mcp_main_with(args, no_extra())
}

/// No extra tools: `--computer` says where it is.
fn no_extra() -> ExtraTools {
    Box::new(|e: &Extra| {
        if e.computer {
            return Err("the computer tool isn't in this program: it's in `cloak mcp`".into());
        }
        Ok(Vec::new())
    })
}

/// `cloak mcp …`, with `extra` adding tools (see [`ExtraTools`]).
pub fn mcp_main_with(args: Vec<OsString>, extra: ExtraTools) -> ExitCode {
    match McpCli::try_parse_from(args) {
        Ok(c) => mcp(c.args, extra),
        Err(e) => e.exit(),
    }
}

fn mcp(args: McpArgs, extra: ExtraTools) -> ExitCode {
    // Before any thread: the VPN settings, for sending.
    for w in cloak_reqwest::envfile::load_default() {
        eprintln!("cloak mcp: {w}");
    }
    let r = (|| {
        store::valid_name(&args.agent)?;
        let mut groups = Group::parse_list(args.tools.as_deref().unwrap_or("default"))?;
        if cfg!(not(feature = "web")) && groups.contains(&Group::Web) {
            groups.retain(|g| *g != Group::Web);
            if args.tools.is_some() {
                eprintln!("cloak mcp: the web tools aren't in this build");
            }
        }
        #[cfg(feature = "web")]
        crate::web::install_default();
        let dir = settings()?;
        let agent = args.agent.clone();
        let link = Arc::new(crate::link::DefaultLink::new());
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .map_err(|e| e.to_string())?;
        let mut registry = Registry::with_groups(&groups);
        let more = {
            let _rt = rt.enter();
            extra(&Extra {
                agent: args.agent.clone(),
                computer: args.computer,
            })?
        };
        for t in more {
            registry.add(t);
        }
        let server = crate::mcp::Server::new(registry, move |confirm| {
            let egress = Egress::new(&dir, Arc::new(Session::new(&agent)))?;
            Ok(Context::new(egress)
                .with_confirm(confirm)
                .with_link(link.clone()))
        });
        match args.http {
            None => rt.block_on(server.serve_stdio()).map_err(|e| e.to_string()),
            Some(port) => rt.block_on(async {
                let listener = tokio::net::TcpListener::bind(("127.0.0.1", port))
                    .await
                    .map_err(|e| format!("127.0.0.1:{port}: {e}"))?;
                let addr = listener.local_addr().map_err(|e| e.to_string())?;
                let token = match std::env::var("CLOAK_MCP_TOKEN") {
                    Ok(t) if t.len() >= 16 => t,
                    Ok(_) => {
                        return Err("CLOAK_MCP_TOKEN is too short: 16 characters at least".into());
                    }
                    Err(_) => {
                        let t = crate::mcp::random_token();
                        eprintln!("token: {t}");
                        t
                    }
                };
                // Machine-readable first line, as `cloak socks` has.
                println!("listening on http://{addr}/mcp");
                server
                    .serve_http(listener, token)
                    .await
                    .map_err(|e| e.to_string())
            }),
        }
    })();
    finish("cloak mcp", r)
}

fn run(command: Command) -> Result<(), String> {
    let dir = settings()?;
    match command {
        Command::Log {
            agent,
            session,
            since,
            limit,
            json,
        } => {
            let since = since
                .map(|s| store::parse_since(&s, store::now()))
                .transpose()?;
            let read = AuditLog::new(&dir)
                .read(&Filter {
                    agent,
                    session,
                    since,
                    limit: Some(limit),
                })
                .map_err(|e| e.to_string())?;
            for p in &read.problems {
                eprintln!("cloak agent log: warning: {p}");
            }
            if read.entries.is_empty() && !json {
                eprintln!("Nothing logged (for that).");
            }
            for e in &read.entries {
                if json {
                    println!("{}", serde_json::to_string(e).unwrap_or_default());
                } else {
                    println!("{}", e.line());
                }
            }
            Ok(())
        }
        Command::Retention { keep, max } => {
            let r = Profiles::update(&dir, |p| {
                if let Some(k) = &keep {
                    p.log.days = (store::parse_duration(k)? / 86_400).max(1) as u32;
                }
                if let Some(m) = max {
                    p.log.max = m.max(100);
                }
                Ok(p.log)
            })?;
            println!(
                "The audit log keeps records {} days, {} at most.",
                r.days, r.max
            );
            Ok(())
        }
        Command::Profile { action: None } => {
            let p = Profiles::load(&dir)?;
            if p.profiles.is_empty() {
                println!("No profiles: every agent gets the default one.\n");
            }
            print_profile("(default)", &Profile::default());
            for name in Profile::built_in_agents().filter(|n| !p.profiles.contains_key(*n)) {
                println!();
                print_profile(&format!("{name} (its default)"), &Profile::for_agent(name));
            }
            for (name, profile) in &p.profiles {
                println!();
                print_profile(name, profile);
            }
            Ok(())
        }
        Command::Profile {
            action: Some(ProfileAction::Show { name }),
        } => {
            print_profile(&name, &Profiles::load(&dir)?.get(&name));
            Ok(())
        }
        Command::Profile {
            action: Some(ProfileAction::Remove { name }),
        } => {
            let gone = Profiles::update(&dir, |p| Ok(p.profiles.remove(&name).is_some()))?;
            println!(
                "{}",
                if gone {
                    format!("Removed: {name} gets its default profile now.")
                } else {
                    format!("{name} had no profile.")
                }
            );
            Ok(())
        }
        Command::Profile {
            action: Some(ProfileAction::Set(s)),
        } => {
            let name = s.name.clone();
            let p = profile_set(&dir, s)?;
            print_profile(&name, &p);
            if p.routes().contains(&Route::Direct) {
                eprintln!(
                    "\nNote: with `direct`, this agent's requests may leave straight from this \
                     machine, outside the VPN, and sites see your address."
                );
            }
            Ok(())
        }
        Command::Secret { action } => secret(&dir, action),
        Command::Memory { agent, action } => memory(&dir, &agent, action),
        Command::Check { url, agent } => {
            store::valid_name(&agent)?;
            // A dry run: a session of its own, nothing counted against the
            // agent's, but logged like any check.
            let egress =
                Egress::new(&dir, Arc::new(Session::new(&agent))).map_err(|e| e.to_string())?;
            let route = egress.route();
            match egress.check(&Request::new("check", "GET", &url, route.clone())) {
                Verdict::Allow(p) => {
                    p.finish(0);
                    println!("allowed, via {route}");
                }
                Verdict::Confirm(p) => {
                    println!("would ask first: {}", p.question);
                    drop(p.refuse("only a check"));
                }
                Verdict::Deny(why) => println!("refused: {why}"),
            }
            Ok(())
        }
        Command::Mcp(_) => unreachable!("handled first"),
    }
}

fn none_or<T>(text: &str, parse: impl Fn(&str) -> Result<T, String>) -> Result<Option<T>, String> {
    if text.eq_ignore_ascii_case("none") {
        Ok(None)
    } else {
        parse(text).map(Some)
    }
}

/// `cloak agent profile set`: changes the agent's profile, starting from
/// the one it has by default ([`Profile::for_agent`]) if it has none yet.
fn profile_set(dir: &Path, s: SetArgs) -> Result<Profile, String> {
    let name = s.name.clone();
    Profiles::update(dir, |all| {
        let p = all
            .profiles
            .entry(name.clone())
            .or_insert_with(|| Profile::for_agent(&name));
        set(p, s)?;
        Ok(p.clone())
    })
}

fn set(p: &mut Profile, s: SetArgs) -> Result<(), String> {
    for h in &s.unlist {
        let h = cloak_policy::rules::normalize_pattern(h);
        p.allow.retain(|x| *x != h);
        p.deny.retain(|x| *x != h);
    }
    for (list, add) in [(&mut p.allow, s.allow), (&mut p.deny, s.deny)] {
        for h in add {
            let h = cloak_policy::rules::normalize_pattern(&h);
            if !list.contains(&h) {
                list.push(h);
            }
        }
    }
    if let Some(m) = s.max_requests {
        p.max_requests = none_or(&m, |t| {
            t.parse().map_err(|_| format!("`{t}` isn't a number"))
        })?;
    }
    if let Some(m) = s.max_bytes {
        p.max_bytes = none_or(&m, store::parse_size)?;
    }
    if !s.route.is_empty() {
        p.routes = s
            .route
            .iter()
            .map(|r| Route::parse(r).map(|r| r.name()))
            .collect::<Result<_, _>>()?;
    }
    if let Some(v) = s.hosts_only {
        p.hosts_only = v.on();
    }
    if let Some(v) = s.private_addresses {
        p.private_addresses = v.on();
    }
    if !s.send_to.is_empty() {
        p.send_to = if s.send_to.iter().any(|n| n.eq_ignore_ascii_case("none")) {
            Vec::new()
        } else {
            s.send_to
        };
    }
    Ok(())
}

fn print_profile(name: &str, p: &Profile) {
    let list = |l: &[String], empty: &str| {
        if l.is_empty() {
            empty.to_string()
        } else {
            l.join(", ")
        }
    };
    let limit = |v: Option<u64>| v.map_or("no limit".to_string(), |n| n.to_string());
    println!("{name}");
    println!("  allow:      {}", list(&p.allow, "any public host"));
    println!("  deny:       {}", list(&p.deny, "-"));
    println!("  routes:     {}", p.routes.join(", "));
    println!("  requests:   {} a session", limit(p.max_requests));
    println!("  bytes:      {} a session", limit(p.max_bytes));
    println!(
        "  private:    {}",
        if p.private_addresses {
            "allowed"
        } else {
            "not allowed"
        }
    );
    println!(
        "  log:        {}",
        if p.hosts_only {
            "hosts only"
        } else {
            "hosts and paths"
        }
    );
    println!(
        "  send to:    {}",
        list(&p.send_to, "nobody (sending is off)")
    );
}

fn secret(dir: &Path, action: SecretAction) -> Result<(), String> {
    let mut broker = Broker::load(dir)?;
    match action {
        SecretAction::Add {
            name,
            hosts,
            header,
            prefix,
            methods,
            agents,
        } => {
            store::valid_name(&name)?;
            let value = if std::io::stdin().is_terminal() {
                rpassword::prompt_password(format!("The value of {name} (not shown): "))
                    .map_err(|e| e.to_string())?
            } else {
                let mut v = String::new();
                std::io::stdin()
                    .read_to_string(&mut v)
                    .map_err(|e| e.to_string())?;
                v
            };
            let value = cloak_reqwest::vault::Zeroizing::new(value);
            broker.add(
                NewSecret::new(&name, &hosts)
                    .header(&header)
                    .prefix(&prefix)
                    .methods(&methods)
                    .agents(&agents),
                value.trim(),
            )?;
            println!(
                "Saved {name}, encrypted: agents can name it, and it's sent only to {}.",
                hosts.join(", ")
            );
            Ok(())
        }
        SecretAction::List => {
            let list = broker.list();
            if list.is_empty() {
                println!("No credentials. `cloak agent secret add NAME --host HOST` adds one.");
            }
            for s in list {
                println!(
                    "{}: {} to {} ({}){}",
                    s.name,
                    s.header,
                    s.hosts.join(", "),
                    s.methods.join(", "),
                    if s.agents.is_empty() {
                        String::new()
                    } else {
                        format!(", for {}", s.agents.join(", "))
                    }
                );
            }
            Ok(())
        }
        SecretAction::Remove { name } => {
            if broker.remove(&name)? {
                println!("Removed {name}.");
                Ok(())
            } else {
                Err(format!("no credential called {name}"))
            }
        }
    }
}

fn memory(dir: &Path, agent: &str, action: Option<MemoryAction>) -> Result<(), String> {
    if let Some(MemoryAction::Namespaces) = action {
        for n in Memory::namespaces(dir) {
            println!("{n}");
        }
        return Ok(());
    }
    let mut m = Memory::open(dir, agent)?;
    let show = |e: &crate::memory::Entry| {
        let what = match &e.key {
            Some(k) => format!("{k} = "),
            None => String::new(),
        };
        let from = match &e.provenance {
            crate::memory::Provenance::User => "you".to_string(),
            crate::memory::Provenance::Tool { name } => name.clone(),
            crate::memory::Provenance::Web { url } => {
                format!("UNTRUSTED {}", url.as_deref().unwrap_or("web"))
            }
        };
        println!(
            "{} [{}] {what}{}",
            e.id,
            from,
            store::truncate(&e.text.replace('\n', " "), 200)
        );
    };
    match action.unwrap_or(MemoryAction::List) {
        MemoryAction::List => {
            let list = m.list();
            if list.is_empty() {
                println!("{agent} remembers nothing.");
            }
            list.into_iter().for_each(show);
        }
        MemoryAction::Search { query } => m
            .search(&query.join(" "), 50)
            .iter()
            .for_each(|h| show(&h.entry)),
        MemoryAction::Forget { key } => {
            if !m.remove(&key)? {
                return Err(format!("{agent} has nothing under {key}"));
            }
            println!("Forgotten.");
        }
        MemoryAction::Clear => println!("Forgot {} entries.", m.clear()?),
        MemoryAction::Namespaces => unreachable!("above"),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set_args(args: &[&str]) -> SetArgs {
        let mut all = vec!["cloak agent", "profile", "set"];
        all.extend(args);
        match Cli::try_parse_from(all).unwrap().command {
            Command::Profile {
                action: Some(ProfileAction::Set(s)),
            } => s,
            _ => unreachable!(),
        }
    }

    #[test]
    fn setting_starts_from_the_agents_default() {
        let dir = crate::store::test_dir("cli-set");
        let p = profile_set(&dir, set_args(&["code", "--allow", "docs.rs"])).unwrap();
        assert_eq!(p.allow, ["docs.rs"]);
        assert_eq!(p.max_requests, Some(5_000));
        assert_eq!(p.max_bytes, Some(5_000_000_000));
        let p = profile_set(&dir, set_args(&["other", "--allow", "docs.rs"])).unwrap();
        assert_eq!(p.max_requests, Profile::default().max_requests);
        std::fs::remove_dir_all(&dir).ok();
    }
}
