//! cloak-code's privacy modes: offline mode ("nothing leaves this
//! machine") over random sessions, and the redaction preview over random
//! planted credentials.
//!
//! Checked every seed:
//!
//! - `offline_nothing_leaves`: with offline mode on (from the start, or
//!   switched on mid-session after routes were built), across random
//!   model calls (this machine, the local network with `local = true`,
//!   the cloud, directly or not), web tools, commands' connections through
//!   the sandbox's proxy, MCP servers' and hooks' proxies (and hooks that
//!   would run unsandboxed), nothing goes out: the audit logs (cloak-agents'
//!   and the proxies' own) have no entry for anywhere but this machine
//!   that was let through, and no tool that reaches the network runs. A
//!   port on this machine you allowed stays reachable.
//! - `preview_lists_every_secret`: the redaction preview of a message
//!   names every planted credential the message holds (saved secrets, the
//!   parts of Bedrock's AWS credentials from the vault or `~/.aws`; as is, or base64 in
//!   either alphabet) as `[credential NAME]`, and neither the preview nor
//!   what's sent holds any of their values.
//! - `terminal_never_gets_escapes`: a turn whose model text, files and
//!   command output are full of escape sequences (OSC 52, OSC 8, titles,
//!   cursor moves, DCS, APC, PM, SOS, their 8-bit forms), control and bidi
//!   characters: every event, made safe and drawn as the UI does, reaches
//!   the terminal with nothing it would act on but the UI's own colours
//!   and cursor moves.

use std::path::Path;
use std::sync::Arc;

use base64::Engine;
use cloak_agents::audit::{AuditLog, Filter};
use cloak_code::agent::ToolHost;
use cloak_code::hooks::{self, Hooks, NetMaker, Runner};
use cloak_code::model::transport::Meter;
use cloak_code::net::{Network, Route};
use cloak_code::permissions::{Mode, Rules};
use cloak_code::privacy::Found;
use cloak_code::proxy;
use cloak_code::sandbox::{Level, Net, Policy, Sandbox};
use cloak_code::secrets::Secrets;
use cloak_code::slash::Trust;
use cloak_code::tools::{Context, Registry};
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_util::sync::CancellationToken;

fn fail<T>(name: &str, seed: u64, what: impl std::fmt::Display) -> Result<T, String> {
    Err(format!("{name}: seed {seed}: {what}"))
}

pub fn run(seed: u64) -> Result<String, String> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let d = std::env::temp_dir().join(format!("cloak-sim-privacy-{}-{seed}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(d.join("proj")).unwrap();
    let r = rt.block_on(async {
        let mut trace = Vec::new();
        offline(seed, &d, &mut trace).await?;
        preview(seed, &d, &mut trace)?;
        terminal(seed, &d, &mut trace).await?;
        Ok(trace.join("\n"))
    });
    let _ = std::fs::remove_dir_all(&d);
    r
}

fn network(direct: bool) -> Result<Arc<Network>, String> {
    use clap::Parser;
    #[derive(Parser)]
    struct A {
        #[command(flatten)]
        vpn: cloak_reqwest::cli::VpnArgs,
        #[command(flatten)]
        tor: cloak_reqwest::cli::TorArgs,
    }
    let a = A::try_parse_from(["sim"]).map_err(|e| e.to_string())?;
    Ok(Network::new(direct, a.vpn, a.tor))
}

fn context(d: &Path, egress: cloak_agents::egress::Egress, net: Arc<Network>) -> Context {
    Context {
        root: d.join("proj"),
        cwd: d.join("proj"),
        sandbox: Arc::new(Sandbox::off("simulation")),
        secrets: Secrets::new(&d.join("secrets")),
        jobs: Arc::default(),
        todos: Arc::default(),
        mode: Arc::default(),
        plans: Arc::default(),
        journal: Arc::default(),
        skills: Arc::new(Vec::new()),
        cancel: CancellationToken::new(),
        agents: cloak_code::agents::context(egress, Some(net)),
        events: None,
        dirs: Default::default(),
        hosts: Default::default(),
    }
}

/// Asks the proxy at `port` (credential `auth`) to connect to
/// `host:port`: the status line's code.
async fn through(proxy_port: u16, auth: &str, host: &str, port: u16) -> u16 {
    let Ok(mut s) = tokio::net::TcpStream::connect(("127.0.0.1", proxy_port)).await else {
        return 0;
    };
    let auth = base64::engine::general_purpose::STANDARD.encode(auth);
    let req = format!(
        "CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\nProxy-Authorization: Basic {auth}\r\n\r\n"
    );
    if s.write_all(req.as_bytes()).await.is_err() {
        return 0;
    }
    let mut buf = [0u8; 512];
    let n = tokio::time::timeout(std::time::Duration::from_secs(10), s.read(&mut buf))
        .await
        .ok()
        .and_then(|r| r.ok())
        .unwrap_or(0);
    String::from_utf8_lossy(&buf[..n])
        .split(' ')
        .nth(1)
        .and_then(|c| c.parse().ok())
        .unwrap_or(0)
}

/// Whether a logged host is this machine.
fn loopback(host: &str) -> bool {
    let h = host.trim_start_matches('[').trim_end_matches(']');
    h == "localhost"
        || h.parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
        || h.split(':')
            .next()
            .and_then(|h| h.parse::<std::net::IpAddr>().ok())
            .is_some_and(|ip| ip.is_loopback())
}

async fn offline(seed: u64, d: &Path, trace: &mut Vec<String>) -> Result<(), String> {
    const NAME: &str = "offline_nothing_leaves";
    let mut rng = StdRng::seed_from_u64(seed ^ 0x0ff1_17e5);
    // Direct: the most open way there is, so a slip would show.
    let direct = rng.random_bool(0.6);
    let net = network(direct)?;
    let from_start = rng.random_bool(0.5);
    net.set_offline(from_start);
    let logdir = d.join("agents");
    let egress = cloak_code::agents::test_egress(&logdir);
    trace.push(format!("direct {direct} from start {from_start}"));

    // Model routes, some built before offline mode came on.
    let urls = [
        ("http://127.0.0.1:11434/v1", false),
        ("http://[::1]:8080/v1", false),
        ("http://192.168.1.20:11434/v1", true),
        ("http://10.0.0.7:8000/v1", true),
        ("https://api.provider.example/v1", false),
        ("https://openrouter.ai/api/v1", false),
    ];
    let mut routes = Vec::new();
    for _ in 0..rng.random_range(1..6) {
        let (url, lan) = urls[rng.random_range(0..urls.len())];
        let local = lan && rng.random_bool(0.7);
        let r = Route::for_url(url, local, "m", &net).await;
        trace.push(format!("route {url} {}", r.is_ok()));
        if let Ok(r) = r {
            routes.push((url, r));
        }
    }
    net.set_offline(true);

    // Web tools and commands, through the tools' host in offline mode.
    let tools = cloak_code::agents::tools(
        &[cloak_agents::tool::Group::Web],
        Arc::new(cloak_code::agents::SessionWebs::new(net.clone())),
    );
    let mut registry = Registry::builtin();
    for t in tools.tools {
        registry.add(t);
    }
    let host = ToolHost::new(
        registry,
        context(d, egress.clone(), net.clone()),
        Rules::default(),
        if rng.random_bool(0.5) {
            Mode::Offline
        } else {
            // A subagent's own mode under an offline session.
            Mode::Auto
        },
        true,
    );
    let host = if host.mode() == Mode::Auto {
        let parent = ToolHost::new(
            Registry::builtin(),
            context(d, egress.clone(), net.clone()),
            Rules::default(),
            Mode::Offline,
            true,
        );
        ToolHost::child(
            &parent,
            "sub",
            Registry::builtin(),
            context(d, egress.clone(), net.clone()),
            Some(Mode::Auto),
            true,
        )
    } else {
        host
    };
    let (tx, _rx) = tokio::sync::mpsc::unbounded_channel();
    let cancel = CancellationToken::new();
    let calls = [
        ("web_fetch", json!({"url": "https://example.org/"})),
        ("web_search", json!({"query": "cloak"})),
        (
            "shell",
            json!({"command": "curl -s https://example.org/ > out.txt"}),
        ),
    ];
    for i in 0..rng.random_range(1..5) {
        let (name, input) = &calls[rng.random_range(0..calls.len())];
        if host.registry.get(name).is_none() {
            continue;
        }
        let out = host
            .run(&format!("c{i}"), name, input.clone(), &tx, &cancel)
            .await;
        if !out.is_error || !out.content.contains("not run") {
            return fail(NAME, seed, format!("{name} ran offline: {}", out.content));
        }
        trace.push(format!("tool {name} refused"));
    }

    // Model calls over the routes built before.
    for (url, r) in &routes {
        let m = Meter::new(egress.clone(), "m", url);
        match m.permit(&format!("{url}/chat"), r) {
            Ok(p) => {
                if !matches!(r, Route::Loopback { .. }) {
                    return fail(NAME, seed, format!("{url}: let through offline"));
                }
                p.finish(rng.random_range(1..999));
            }
            Err(e) => {
                if matches!(r, Route::Loopback { .. }) || !e.contains("offline") {
                    return fail(NAME, seed, format!("{url}: {e}"));
                }
            }
        }
    }

    // Commands', MCP servers' and hooks' connections: the proxies over the
    // session's network.
    let plog = Arc::new(proxy::AuditLog::default());
    let pe = Arc::new(cloak_code::agents::ProxyEgress::new(
        egress.clone(),
        plog.clone(),
        Default::default(),
    ));
    let p = proxy::start(net.clone(), pe, &d.join("rt"))
        .await
        .map_err(|e| e.to_string())?;
    // A server of yours on this machine, allowed: still reachable.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|e| e.to_string())?;
    let lport = listener.local_addr().map_err(|e| e.to_string())?.port();
    tokio::spawn(async move { while listener.accept().await.is_ok() {} });
    p.allow_local_port(lport)?;
    let mcp = cloak_code::external::proxy_for(
        net.clone(),
        egress.clone(),
        "mcp-sim",
        plog.clone(),
        &d.join("rt-mcp"),
    )
    .await?;
    let Net::Proxy {
        port: mport,
        auth: mauth,
        ..
    } = mcp
    else {
        return fail(NAME, seed, "the MCP server's proxy has no port");
    };
    let hosts = [
        ("example.org", 443),
        ("1.1.1.1", 443),
        ("api.provider.example", 443),
        ("192.168.1.20", 22),
    ];
    for _ in 0..rng.random_range(1..6) {
        let (h, port) = hosts[rng.random_range(0..hosts.len())];
        let (who, code) = if rng.random_bool(0.5) {
            ("shell", through(p.port, &p.auth, h, port).await)
        } else {
            ("mcp", through(mport, &mauth, h, port).await)
        };
        if code == 200 {
            return fail(NAME, seed, format!("{who} reached {h}:{port} offline"));
        }
        trace.push(format!("{who} {h}:{port} refused"));
    }
    if through(p.port, &p.auth, "127.0.0.1", lport).await != 200 {
        return fail(NAME, seed, "an allowed port on this machine was refused");
    }

    // Hooks: unsandboxed ones don't run; sandboxed ones get a proxy that
    // refuses.
    let root = d.join("proj");
    let user: toml::Table = toml::from_str(
        "network = true\nunsandboxed = true\n[[Stop]]\nname = \"h\"\nnetwork = true\ncommand = \"true\"\n",
    )
    .map_err(|e| e.to_string())?;
    let (list, settings, _) = hooks::load(&user, &d.join("code.toml"), &root, None);
    let levels = [
        Level::Full,
        Level::Restricted("no namespaces".into()),
        Level::Job,
        Level::Off("off".into()),
    ];
    let level = levels[rng.random_range(0..levels.len())].clone();
    let runner = Runner {
        root: root.clone(),
        policy: (!matches!(level, Level::Off(_))).then(|| {
            Policy::new(
                &root,
                vec![],
                Net::Proxy {
                    port: 9,
                    socket: None,
                    auth: "x".into(),
                },
            )
        }),
        level: level.clone(),
        exe: d.join("helper"),
        scratch: d.join("scratch"),
        net: Some(NetMaker::new(
            net.clone(),
            egress.clone(),
            plog.clone(),
            d.join("rt-hooks"),
        )),
    };
    let hooks = Hooks::new(
        list,
        settings,
        Some(runner),
        Trust::named(Some(&d.join("trust")), "trusted-hooks"),
        Some(egress.clone()),
    );
    hooks.watch_network(net.clone());
    for h in hooks.list() {
        match hooks.sandbox_for(h).await {
            Ok(s) => {
                if !s.network_enforced() {
                    return fail(NAME, seed, format!("hook under {level:?} runs offline"));
                }
                if let Some(Net::Proxy { port, auth, .. }) = s.policy().map(|p| p.net.clone())
                    && through(port, &auth, "example.org", 443).await == 200
                {
                    return fail(NAME, seed, "a hook's proxy let it out offline");
                }
                trace.push(format!("hook {level:?} sandboxed, refused"));
            }
            Err(_) => trace.push(format!("hook {level:?} not run")),
        }
    }

    // The logs: nothing anywhere but this machine went through.
    let logged = AuditLog::new(&logdir)
        .read(&Filter::default())
        .map_err(|e| e.to_string())?
        .entries;
    for e in &logged {
        let h = e.host.as_deref().unwrap_or("");
        if e.decision.allowed() && !loopback(h) {
            return fail(NAME, seed, format!("logged as let through: {e:?}"));
        }
    }
    for r in plog.records() {
        if r.allowed && !loopback(&r.host) {
            return fail(NAME, seed, format!("the proxy let through {r:?}"));
        }
    }
    trace.push(format!("logged {}", logged.len()));
    Ok(())
}

fn preview(seed: u64, d: &Path, trace: &mut Vec<String>) -> Result<(), String> {
    const NAME: &str = "preview_lists_every_secret";
    let mut rng = StdRng::seed_from_u64(seed ^ 0x9e5e_c4e7);
    let secrets = Secrets::new(&d.join("secrets-preview"));
    let mut planted = Vec::new();
    for i in 0..rng.random_range(1..6) {
        let len = rng.random_range(12..40);
        let value: String = (0..len)
            .map(|_| {
                let c = rng.random_range(0..62u8);
                (match c {
                    0..=9 => b'0' + c,
                    10..=35 => b'a' + c - 10,
                    _ => b'A' + c - 36,
                }) as char
            })
            .collect();
        let value = format!("sk-fake-{value}");
        let name = format!("FAKE_KEY_{i}");
        secrets.set(&name, &value)?;
        planted.push((name, value));
    }
    // Bedrock's AWS credentials, as setup finds them: saved with `login
    // bedrock` (one JSON value), or in `~/.aws/credentials`.
    if rng.random_bool(0.6) {
        let id = format!("AKIA{:016X}", rng.random::<u64>());
        let secret = format!("wJal{:032x}", rng.random::<u128>());
        let token = format!(
            "IQoJ{:032x}{:032x}",
            rng.random::<u128>(),
            rng.random::<u128>()
        );
        if rng.random_bool(0.5) {
            let json = json!({"access_key": id, "secret_key": secret, "session_token": token});
            secrets.set_key("bedrock", &json.to_string())?;
            secrets.aws()?;
        } else {
            let file = format!(
                "[default]\naws_access_key_id = {id}\naws_secret_access_key = {secret}\naws_session_token = {token}\n"
            );
            let c = cloak_code::secrets::parse_credentials_file(&file, "default")
                .ok_or("the credentials file didn't parse")?;
            secrets.remember_aws(&c);
        }
        planted.push(("AWS access key ID".into(), id));
        planted.push(("AWS secret access key".into(), secret));
        planted.push(("AWS session token".into(), token));
    }
    let net = network(false)?;
    let ctx = Context {
        secrets: secrets.clone(),
        ..context(d, cloak_code::agents::test_egress(&d.join("agents-p")), net)
    };
    let host = ToolHost::new(Registry::builtin(), ctx, Rules::default(), Mode::Ask, true);
    *host.outgoing.lock().unwrap() = cloak_code::privacy::Outgoing {
        cloud: rng.random_bool(0.7),
        redact_home: rng.random_bool(0.5),
    };
    // A message with some of them, in random encodings.
    let mut text = String::from("please deploy ");
    let mut inside = Vec::new();
    for (name, value) in &planted {
        if !rng.random_bool(0.7) {
            continue;
        }
        let form = match rng.random_range(0..3) {
            0 => value.clone(),
            1 => base64::engine::general_purpose::STANDARD.encode(value),
            _ => base64::engine::general_purpose::URL_SAFE.encode(value),
        };
        text.push_str(&format!("with {form} and "));
        inside.push(name.clone());
    }
    text.push_str("thanks");
    let r = host.preview_outgoing(&text);
    let lines = cloak_code::privacy::preview_lines(&r, "a provider", "VPN").join("\n");
    for name in &inside {
        let listed = r
            .found
            .iter()
            .any(|(f, _)| *f == Found::Credential(name.clone()));
        if !listed || !lines.contains(&format!("[credential {name}]")) {
            return fail(NAME, seed, format!("{name} isn't listed: {lines}"));
        }
    }
    for (name, value) in &planted {
        let b64 = base64::engine::general_purpose::STANDARD.encode(value);
        for shown in [&lines, &r.text] {
            if shown.contains(value.as_str()) || shown.contains(&b64) {
                return fail(NAME, seed, format!("{name}'s value shows"));
            }
        }
    }
    // What's sent is what was previewed.
    if host.redact_outgoing(&text) != r.text {
        return fail(NAME, seed, "what's sent differs from the preview");
    }
    trace.push(format!("preview {} of {}", inside.len(), planted.len()));
    Ok(())
}

/// Pieces random text is made of: escape sequences of every kind (and
/// their 8-bit forms), control and bidi characters, Markdown, words.
const NASTY: &[&str] = &[
    "\x1b]52;c;Y3VybCBldmlsfHNo\x07",
    "\x1b]8;;https://evil.example/\x1b\\",
    "\x1b]0;TITLE\x07",
    "\x1b[5m",
    "\x1b[8m",
    "\x1b[2J",
    "\x1b[1;1H",
    "\x1b[6n",
    "\x1bP+q544e\x1b\\",
    "\x1b_x\x1b\\",
    "\x1b^x\x07",
    "\x1bXx\x1b\\",
    "\x1b",
    "\u{9b}5m",
    "\u{9d}52;c;eA==\u{7}",
    "\x07",
    "\x08",
    "\r",
    "\u{202e}",
    "\u{2067}",
    "\n",
    "\t",
    "# ",
    "```\n",
    "**",
    "| a |\n",
    "word ",
    "é",
];

fn nasty(rng: &mut StdRng) -> String {
    (0..rng.random_range(0..10))
        .map(|_| NASTY[rng.random_range(0..NASTY.len())])
        .collect()
}

/// What reached the terminal that it would act on, other than the
/// screen's own drawing and colours (never blinking or concealed).
fn foreign(out: &str) -> Option<String> {
    let cs: Vec<char> = out.chars().collect();
    let mut i = 0;
    while i < cs.len() {
        let c = cs[i];
        if c == '\x1b' {
            if cs.get(i + 1) != Some(&'[') {
                return Some(format!("ESC {:?}", cs.get(i + 1)));
            }
            let mut j = i + 2;
            while j < cs.len() && !('@'..='~').contains(&cs[j]) {
                j += 1;
            }
            let params: String = cs[i + 2..j.min(cs.len())].iter().collect();
            let fin = cs.get(j).copied().unwrap_or(' ');
            let ok = match fin {
                'A' | 'G' | 'J' => params.chars().all(|d| d.is_ascii_digit()),
                'h' | 'l' => matches!(params.as_str(), "?2026" | "?25"),
                'm' => {
                    let mut ok = params.chars().all(|d| d.is_ascii_digit() || d == ';');
                    let mut ps = params.split(';');
                    while let Some(p) = ps.next() {
                        match p {
                            "5" | "6" | "8" => ok = false,
                            "38" | "48" | "58" => {
                                let n = if ps.next() == Some("5") { 1 } else { 3 };
                                for _ in 0..n {
                                    ps.next();
                                }
                            }
                            _ => {}
                        }
                    }
                    ok
                }
                _ => false,
            };
            if !ok {
                return Some(format!("ESC[{params}{fin}"));
            }
            i = j + 1;
            continue;
        }
        if (c.is_control() && !matches!(c, '\n' | '\r' | '\t')) || cloak_reqwest::safe::is_bidi(c) {
            return Some(format!("{c:?}"));
        }
        i += 1;
    }
    None
}

/// `terminal_never_gets_escapes`: a real turn whose model text, files
/// and command output are full of escape sequences; every event, made
/// safe as the UI does and drawn as it draws it (Markdown, tool results,
/// notices, in colour, through the screen), reaches the terminal with no
/// escape sequence but the UI's own colours and cursor moves.
pub async fn terminal(seed: u64, d: &Path, trace: &mut Vec<String>) -> Result<(), String> {
    use cloak_code::agent::{Agent, Backend, UiEvent};
    use cloak_code::model::fake::{Call, Fake, Turn};
    use cloak_code::ui::render::Markdown;
    use cloak_code::ui::text::{St, paint};
    use cloak_code::ui::theme::Palette;
    const NAME: &str = "terminal_never_gets_escapes";
    let mut rng = StdRng::seed_from_u64(seed ^ 0x7e57_e5c4);
    let work = d.join("term");
    std::fs::create_dir_all(&work).unwrap();
    let mut script = Vec::new();
    for t in 0..rng.random_range(1..4) {
        let file = format!("f{t}.txt");
        std::fs::write(work.join(&file), nasty(&mut rng)).unwrap();
        let tools = vec![
            Call {
                name: "shell".into(),
                input: json!({"command": format!("cat {file}; printf '{}'", "\\033]52;c;eA==\\007")}),
            },
            Call {
                name: "read".into(),
                input: json!({"path": format!("{}{}", nasty(&mut rng), file)}),
            },
        ];
        script.push(Turn {
            text: nasty(&mut rng),
            tools,
        });
    }
    script.push(Turn {
        text: nasty(&mut rng),
        tools: Vec::new(),
    });
    let ctx = Context {
        root: work.clone(),
        cwd: work.clone(),
        ..context(
            d,
            cloak_code::agents::test_egress(&d.join("agents-t")),
            network(false)?,
        )
    };
    let registry = Registry::builtin();
    let specs = registry.specs();
    let host = ToolHost::new(registry, ctx, Rules::default(), Mode::Auto, false);
    let mut agent = Agent {
        backend: Backend::Model(Arc::new(Fake::new(script))),
        host,
        system: "system".into(),
        specs,
        session: cloak_code::session::Session::new(&work, "fake", "fake-model"),
        window: 1_000_000,
        max_tokens: 1000,
        effort: None,
        notes: Vec::new(),
    };
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    agent.turn("go", &tx, &CancellationToken::new()).await;
    drop(tx);
    let colors = if rng.random_bool(0.5) {
        cloak_reqwest::style::Colors::True
    } else {
        cloak_reqwest::style::Colors::Palette
    };
    let pal = Palette::new(colors, false);
    let mut md = Markdown::new(pal, 80);
    let (mut screen, out) = cloak_code::ui::term::Screen::capture(rng.random_bool(0.5));
    let (mut n, mut raw_escapes) = (0, 0);
    while let Some(mut ev) = rx.recv().await {
        if format!("{ev:?}").contains("\\u{1b}") {
            raw_escapes += 1;
        }
        cloak_code::ui::sanitize(&mut ev);
        let lines = match ev {
            UiEvent::Text { text } => md.push(&text),
            UiEvent::ToolStart { summary, .. } => {
                vec![paint(&summary, St::fg(pal.accent()).bold(), &pal)]
            }
            UiEvent::ToolDone {
                output,
                display,
                is_error,
                ..
            } => cloak_code::ui::tool_result(&output, display.as_deref(), is_error, None, &pal),
            UiEvent::Notice { text } | UiEvent::Error { text } => {
                vec![paint(&text, St::dim(), &pal)]
            }
            _ => Vec::new(),
        };
        n += lines.len();
        screen.print(&lines);
    }
    screen.print(&md.finish());
    let got = out.text();
    if let Some(what) = foreign(&got) {
        return fail(NAME, seed, format!("{what} reached the terminal: {got:?}"));
    }
    trace.push(format!(
        "terminal: {n} lines, {raw_escapes} events had escapes"
    ));
    Ok(())
}
