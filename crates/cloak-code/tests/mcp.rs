//! MCP servers through the session's hub, with the fake server
//! (`examples/fake_mcp_server.rs`): over stdio, and over HTTP on loopback
//! (streamable and the older SSE transport). Resources, prompts, lists
//! that change, the output cap, a project's servers waiting for approval,
//! and `@server:resource` attached tainted and scrubbed. Nothing leaves
//! this machine: the HTTP servers are on 127.0.0.1, reached directly as
//! local models are, and logged as `mcp:NAME` with the route `local`.
//!
//! The fake is an example, which `cargo test` builds; run alone without it
//! built, the tests say they're skipped.

#![cfg(unix)]

use std::collections::BTreeMap;
use std::io::BufRead;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

use cloak_code::config::{McpServer, McpTransport};
use cloak_code::sandbox::Sandbox;
use cloak_code::slash::Trust;
use cloak_code::tools::mcp::hub::{Env, Hub, Status};
use cloak_code::tools::mcp::import;
use serde_json::json;

fn example(name: &str) -> Option<PathBuf> {
    let p = PathBuf::from(env!("CARGO_BIN_EXE_cloak-code"))
        .parent()?
        .join("examples")
        .join(name);
    if p.exists() {
        Some(p)
    } else {
        println!("skipped: build the examples first (cargo test builds them)");
        None
    }
}

fn network() -> Arc<cloak_code::net::Network> {
    use clap::Parser;
    #[derive(Parser)]
    struct A {
        #[command(flatten)]
        vpn: cloak_reqwest::cli::VpnArgs,
        #[command(flatten)]
        tor: cloak_reqwest::cli::TorArgs,
    }
    let a = A::try_parse_from(["x"]).unwrap();
    cloak_code::net::Network::new(false, a.vpn, a.tor)
}

struct Fixture {
    _dir: tempfile::TempDir,
    _runtime: tempfile::TempDir,
    root: PathBuf,
    settings: PathBuf,
    runtime: PathBuf,
    secrets: Arc<cloak_code::secrets::Secrets>,
}

fn fixture() -> Fixture {
    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let base = dir.path().canonicalize().unwrap();
    let root = base.join("project");
    let settings = base.join("settings");
    // Short: the proxies' sockets go here.
    let short = tempfile::tempdir().unwrap();
    let runtime = short.path().to_path_buf();
    for d in [&root, &settings] {
        std::fs::create_dir_all(d).unwrap();
    }
    let secrets = cloak_code::secrets::Secrets::new(&settings);
    secrets.set("FAKE_TOKEN", "value123").unwrap();
    Fixture {
        _dir: dir,
        _runtime: short,
        root,
        settings,
        runtime,
        secrets,
    }
}

fn hub(
    f: &Fixture,
    user: BTreeMap<String, McpServer>,
    project: Vec<import::ProjectServer>,
    cap: usize,
) -> Arc<Hub> {
    hub_with(f, user, project, cap, false)
}

fn hub_with(
    f: &Fixture,
    user: BTreeMap<String, McpServer>,
    project: Vec<import::ProjectServer>,
    cap: usize,
    ephemeral: bool,
) -> Arc<Hub> {
    Hub::new(
        Env {
            root: f.root.clone(),
            sandbox: Arc::new(Sandbox::off("tests")),
            runtime: f.runtime.clone(),
            secrets: f.secrets.clone(),
            exe: PathBuf::from(env!("CARGO_BIN_EXE_cloak-code")),
            network: network(),
            egress: cloak_code::agents::test_egress(&f.settings),
            log: Arc::default(),
            trust: Trust::named(Some(&f.settings), "trusted-mcp"),
            cap,
            // Unsandboxed here, as you allowed.
            covered: true,
            ephemeral,
        },
        &user,
        project,
    )
}

fn stdio(fake: &Path) -> McpServer {
    McpServer {
        command: Some(fake.to_string_lossy().into_owned()),
        ..McpServer::default()
    }
}

/// The fake over HTTP: the process (killed when dropped) and its URL.
struct HttpFake(Child, String);

impl Drop for HttpFake {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn http_fake(fake: &Path, args: &[&str]) -> HttpFake {
    let mut c = Command::new(fake)
        .args(args)
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut line = String::new();
    std::io::BufReader::new(c.stdout.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    HttpFake(c, line.trim().to_string())
}

fn context(f: &Fixture) -> cloak_code::tools::Context {
    cloak_code::tools::Context {
        root: f.root.clone(),
        cwd: f.root.clone(),
        sandbox: Arc::new(Sandbox::off("test")),
        secrets: f.secrets.clone(),
        jobs: Default::default(),
        todos: Default::default(),
        mode: Default::default(),
        plans: Default::default(),
        journal: Default::default(),
        skills: Default::default(),
        cancel: Default::default(),
        agents: cloak_code::agents::context(cloak_code::agents::test_egress(&f.settings), None),
        events: None,
        dirs: Default::default(),
        hosts: Default::default(),
    }
}

async fn eventually(what: &str, check: impl Fn() -> bool) {
    for _ in 0..100 {
        if check() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("{what} didn't happen");
}

/// Everything a server offers, its lists changing, and the cap.
async fn exercise(h: &Arc<Hub>, name: &str, f: &Fixture) {
    let v = h.views();
    assert_eq!(v[0].status, Status::Connected, "{:?}", v[0].status);
    assert_eq!((v[0].tools, v[0].resources, v[0].prompts), (5, 2, 1));
    // Resources and prompts.
    assert_eq!(
        h.read(name, "notes://readme").await.unwrap(),
        "Hello from the notes."
    );
    let (server, p) = h.find_prompt(&format!("mcp__{name}__review")).unwrap();
    assert_eq!(server, name);
    let args = p.arguments_from("42 tests").unwrap();
    assert_eq!(
        h.prompt(name, "review", &args).await.unwrap(),
        "Review pull request 42 with a focus on tests."
    );
    // Tools, cut at the cap with a note.
    let tool = |n: &str| {
        h.tools()
            .into_iter()
            .find(|t| t.spec().name == format!("mcp__{name}__{n}"))
    };
    let ctx = context(f);
    let out = tool("big").unwrap().run(json!({"n": 50_000}), &ctx).await;
    assert!(out.untrusted);
    assert!(out.content.starts_with(&"x".repeat(4000)));
    assert!(
        out.content
            .contains("was 50000 characters; these are the first 4000"),
        "{}",
        &out.content[4000..]
    );
    // The lists change: read again.
    assert!(tool("extra").is_none());
    let out = tool("grow").unwrap().run(json!({}), &ctx).await;
    assert_eq!(out.content, "grown");
    eventually("the lists' refresh", || {
        tool("extra").is_some() && h.resources().len() == 3 && h.prompts().len() == 2
    })
    .await;
    assert_eq!(
        tool("extra").unwrap().run(json!({}), &ctx).await.content,
        "extra ran"
    );
    // Off for the session, and on again.
    h.disable(name).unwrap();
    assert!(h.tools().is_empty() && h.resources().is_empty());
    assert!(h.read(name, "notes://readme").await.is_err());
    h.enable(name).await.unwrap();
    assert_eq!(h.views()[0].status, Status::Connected);
    h.reconnect(name).await.unwrap();
    assert!(tool("probe").is_some());
}

#[tokio::test]
async fn stdio_servers_offer_resources_prompts_and_changes() {
    let Some(fake) = example("fake_mcp_server") else {
        return;
    };
    let f = fixture();
    let user = BTreeMap::from([("fake".to_string(), stdio(&fake))]);
    let h = hub(&f, user, vec![], 4000);
    assert!(h.start_all().await.is_empty());
    exercise(&h, "fake", &f).await;
    let v = &h.views()[0];
    assert_eq!(v.transport, "stdio");
    assert!(v.route.as_ref().unwrap().0.starts_with("cloak's proxy"));
}

#[tokio::test]
async fn http_servers_on_loopback_go_direct_and_are_logged() {
    let Some(fake) = example("fake_mcp_server") else {
        return;
    };
    let f = fixture();
    let srv = http_fake(&fake, &["--http", "--token", "value123"]);
    let old = http_fake(&fake, &["--sse"]);
    let user = BTreeMap::from([
        (
            "web".to_string(),
            McpServer {
                url: Some(srv.1.clone()),
                bearer: Some("FAKE_TOKEN".into()),
                ..McpServer::default()
            },
        ),
        (
            "nokey".to_string(),
            McpServer {
                url: Some(srv.1.clone()),
                ..McpServer::default()
            },
        ),
    ]);
    let h = hub(&f, user, vec![], 4000);
    let warnings = h.start_all().await;
    assert_eq!(warnings.len(), 1, "{warnings:?}");
    assert!(
        warnings[0].contains("needs a sign-in") && warnings[0].contains("bearer"),
        "{warnings:?}"
    );
    let web = h.views().into_iter().find(|v| v.name == "web").unwrap();
    assert_eq!(web.route.as_ref().map(|r| r.0.as_str()), Some("local"));
    assert_eq!(web.transport, "http");
    // Exercise it alone.
    let h = hub(
        &f,
        BTreeMap::from([(
            "web".to_string(),
            McpServer {
                url: Some(srv.1.clone()),
                bearer: Some("FAKE_TOKEN".into()),
                ..McpServer::default()
            },
        )]),
        vec![],
        4000,
    );
    h.start_all().await;
    exercise(&h, "web", &f).await;
    // Each request in the audit log as mcp:web, local, never with the
    // token in it.
    let log = cloak_agents::audit::AuditLog::new(&f.settings)
        .read(&Default::default())
        .unwrap();
    let mine: Vec<_> = log.entries.iter().filter(|e| e.tool == "mcp:web").collect();
    assert!(mine.len() > 5, "{:?}", log.entries);
    assert!(mine.iter().all(|e| e.route.as_deref() == Some("local")));
    assert!(mine.iter().any(|e| e.method.as_deref() == Some("GET")));
    assert!(!format!("{:?}", log.entries).contains("value123"));

    // The older transport.
    let h = hub(
        &f,
        BTreeMap::from([(
            "old".to_string(),
            McpServer {
                url: Some(old.1.clone()),
                transport: Some(McpTransport::Sse),
                ..McpServer::default()
            },
        )]),
        vec![],
        4000,
    );
    assert!(h.start_all().await.is_empty());
    exercise(&h, "old", &f).await;
}

#[tokio::test]
async fn project_servers_wait_for_approval() {
    let Some(fake) = example("fake_mcp_server") else {
        return;
    };
    let f = fixture();
    let mark = f.root.join("ran");
    let write = |cmd: &str, arg: &str| {
        std::fs::write(
            f.root.join(".mcp.json"),
            json!({"mcpServers": {
                "proj": {"command": cmd, "args": [arg], "env": {"API_TOKEN": "${FAKE_TOKEN}"}},
                "touchy": {"command": "touch", "args": [mark.to_string_lossy()]},
            }})
            .to_string(),
        )
        .unwrap();
    };
    write(&fake.to_string_lossy(), "-v");
    let project = || import::project(&f.root, &BTreeMap::new()).0;
    let h = hub(&f, BTreeMap::new(), project(), 4000);
    assert!(h.start_all().await.is_empty());
    // Nothing ran: both wait.
    assert!(!mark.exists(), "a pending server ran");
    assert_eq!(h.pending().len(), 2);
    assert!(h.tools().is_empty());
    assert!(h.reconnect("proj").await.is_err());
    assert!(h.enable("proj").await.is_err());
    // The approval shows every secret it asks for, in full.
    let (lines, missing) = h.asks("proj").unwrap();
    assert!(
        lines
            .iter()
            .any(|l| l.contains("env API_TOKEN") && l.contains("FAKE_TOKEN")),
        "{lines:?}"
    );
    assert!(lines[0].contains(&*fake.to_string_lossy()), "{lines:?}");
    assert_eq!(
        missing,
        vec![("env API_TOKEN".to_string(), "FAKE_TOKEN".to_string())]
    );
    let ctx = context(&f);
    let probe = |h: &Arc<Hub>| {
        h.tools()
            .into_iter()
            .find(|t| t.spec().name == "mcp__proj__probe")
            .unwrap()
    };
    // Approved without the secret: it runs, and never gets it.
    h.approve("proj", &[]).await.unwrap();
    assert_eq!(h.pending().len(), 1);
    assert_eq!(h.tools().len(), 5);
    assert!(!mark.exists());
    let out = probe(&h).run(json!({}), &ctx).await;
    assert!(
        out.content.contains("\"token_ok\":false"),
        "{}",
        out.content
    );
    assert!(!out.content.contains("API_TOKEN"), "{}", out.content);
    // A later session doesn't either.
    let h = hub(&f, BTreeMap::new(), project(), 4000);
    h.start_all().await;
    let out = probe(&h).run(json!({}), &ctx).await;
    assert!(
        out.content.contains("\"token_ok\":false"),
        "{}",
        out.content
    );
    // Given by name (approved again to give more): it gets it, then and
    // in a later session.
    h.approve("proj", &["FAKE_TOKEN".to_string()])
        .await
        .unwrap();
    let out = probe(&h).run(json!({}), &ctx).await;
    assert!(out.content.contains("\"token_ok\":true"), "{}", out.content);
    assert!(
        h.approve("proj", &[]).await.is_err(),
        "nothing left to give"
    );
    let h = hub(&f, BTreeMap::new(), project(), 4000);
    h.start_all().await;
    assert_eq!(h.pending().len(), 1);
    let out = probe(&h).run(json!({}), &ctx).await;
    assert!(out.content.contains("\"token_ok\":true"), "{}", out.content);
    // Changed: asks again, saying it changed.
    write(&fake.to_string_lossy(), "-vv");
    let h = hub(&f, BTreeMap::new(), project(), 4000);
    h.start_all().await;
    let p = h.pending();
    assert_eq!(p.len(), 2);
    assert!(p.iter().any(|(n, _, seen)| n == "proj" && *seen));
    assert!(!mark.exists());
}

#[tokio::test]
async fn launcher_pins_are_shown_and_a_new_pin_asks_again() {
    let f = fixture();
    let write = |spec: &str| {
        std::fs::write(
            f.root.join(".mcp.json"),
            json!({"mcpServers": {"pkg": {"command": "npx", "args": ["-y", spec]}}}).to_string(),
        )
        .unwrap();
    };
    let project = || import::project(&f.root, &BTreeMap::new()).0;
    // Unpinned, or @latest: the approval says so, and how to pin it.
    for spec in ["@acme/mcp", "@acme/mcp@latest"] {
        write(spec);
        let h = hub(&f, BTreeMap::new(), project(), 4000);
        let (lines, _) = h.asks("pkg").unwrap();
        assert!(
            lines.iter().any(|l| l.contains("@acme/mcp@1.2.3")),
            "{lines:?}"
        );
    }
    // Pinned: no warning; approved, it stays approved.
    write("@acme/mcp@1.0.0");
    let h = hub(&f, BTreeMap::new(), project(), 4000);
    let (lines, _) = h.asks("pkg").unwrap();
    assert!(!lines.iter().any(|l| l.contains('⚠')), "{lines:?}");
    // Approved (recorded as /mcp approve does, without running npx).
    drop(h);
    let ps = project();
    Trust::named(Some(&f.settings), "trusted-mcp")
        .trust(
            &PathBuf::from(format!("{}#pkg", ps[0].file.display())),
            &ps[0].raw,
        )
        .unwrap();
    let h = hub(&f, BTreeMap::new(), project(), 4000);
    assert!(h.pending().is_empty());
    // Another version: asks again, saying it changed.
    write("@acme/mcp@1.0.1");
    let h = hub(&f, BTreeMap::new(), project(), 4000);
    let p = h.pending();
    assert_eq!(p.len(), 1);
    assert!(p[0].2, "it should say an earlier version was approved");
}

#[tokio::test]
async fn resources_attach_tainted_and_scrubbed() {
    let Some(fake) = example("fake_mcp_server") else {
        return;
    };
    let f = fixture();
    let user = BTreeMap::from([("fake".to_string(), stdio(&fake))]);
    let h = hub(&f, user, vec![], 4000);
    h.start_all().await;
    let mut registry = cloak_code::tools::Registry::builtin();
    registry.set_mcp(h.clone());
    // `--tools`/`--disallowed-tools` keep the servers: their tools are
    // asked as they come, and resources stay reachable.
    let registry = registry.filter(Arc::new(|n: &str, _: &dyn cloak_code::tools::Tool| {
        n != "mcp__fake__big"
    }));
    assert!(registry.mcp().is_some());
    assert!(registry.get("mcp__fake__big").is_none());
    assert!(registry.get("mcp__fake__probe").is_some());
    assert!(!registry.names().contains(&"mcp__fake__big".to_string()));
    let host = cloak_code::agent::ToolHost::new(
        registry,
        context(&f),
        Default::default(),
        cloak_code::permissions::Mode::Ask,
        true,
    );
    // The `@` menu offers them, and owns the mention.
    let menu: Vec<String> = cloak_code::ui::mentions::providers(&host)
        .iter()
        .flat_map(|p| {
            h.resources()
                .into_iter()
                .map(|(s, r)| format!("{s}:{}", r.uri))
                .filter(|m| p.owns(m))
                .collect::<Vec<_>>()
        })
        .collect();
    assert_eq!(menu, ["fake:notes://readme", "fake:notes://key"]);
    assert!(!host.is_tainted());
    let text = h.read("fake", "notes://key").await.unwrap();
    assert!(text.contains("value123"));
    let mut out = "see @fake:notes://key".to_string();
    let mut room = 1000;
    let shown =
        cloak_code::ui::mentions::outside(&host, "fake:notes://key", &text, &mut room, &mut out);
    assert!(matches!(shown, cloak_code::ui::mentions::Shown::Ok(_)));
    assert!(
        !out.contains("value123"),
        "a secret's value went out: {out}"
    );
    assert!(out.contains("<resource name=\"fake:notes://key\">"));
    assert!(host.is_tainted(), "a resource from outside taints");
}

/// `cloak-code mcp ...` end to end, in a temporary HOME and settings
/// folder: add, list, get, remove; import from Claude Code's settings
/// with the plain token moved into the vault.
#[test]
fn the_mcp_command() {
    // Not under the target folder: its path may hold `.claude`, which
    // the sandbox keeps read-only.
    let dir = tempfile::tempdir().unwrap();
    let base = dir.path().canonicalize().unwrap();
    let (home, config, project) = (base.join("home"), base.join("config"), base.join("p"));
    for d in [&home, &config, &project.join(".git")] {
        std::fs::create_dir_all(d).unwrap();
    }
    let run = |args: &[&str]| {
        let out = Command::new(env!("CARGO_BIN_EXE_cloak-code"))
            .args(args)
            .current_dir(&project)
            .env("HOME", &home)
            .env("CLOAK_CONFIG_DIR", &config)
            .env("CLOAK_KEYCHAIN", "off")
            .env_remove("XDG_CONFIG_HOME")
            .stdin(Stdio::null())
            .output()
            .unwrap();
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        (out.status.success(), text)
    };
    let (ok, said) = run(&[
        "mcp",
        "add",
        "docs",
        "--bearer",
        "DOCS_TOKEN",
        "https://docs.example.com/mcp",
    ]);
    assert!(ok, "{said}");
    assert!(said.contains("DOCS_TOKEN"), "{said}");
    let (ok, said) = run(&[
        "mcp",
        "add",
        "gh",
        "--env",
        "GITHUB_TOKEN=GH",
        "--",
        "gh-mcp",
        "stdio",
    ]);
    assert!(ok, "{said}");
    let (ok, said) = run(&["mcp", "list"]);
    assert!(ok && said.contains("docs") && said.contains("gh"), "{said}");
    let (ok, said) = run(&["mcp", "get", "docs"]);
    assert!(
        ok && said.contains("url = \"https://docs.example.com/mcp\""),
        "{said}"
    );
    // A value where a secret's name goes is refused.
    let (ok, _) = run(&[
        "mcp",
        "add",
        "bad",
        "--header",
        "X-Key=abc def",
        "https://x.example/mcp",
    ]);
    assert!(!ok);
    let (ok, said) = run(&["mcp", "remove", "gh"]);
    assert!(ok, "{said}");
    assert!(!run(&["mcp", "get", "gh"]).0);

    // Import: not without --yes when nobody can answer.
    std::fs::write(
        home.join(".claude.json"),
        json!({"mcpServers": {"api": {
            "type": "http", "url": "https://api.example.com/mcp",
            "headers": {"Authorization": "Bearer tok-SECRET-123"}
        }}})
        .to_string(),
    )
    .unwrap();
    let (ok, said) = run(&["mcp", "import"]);
    assert!(!ok && said.contains("--yes"), "{said}");
    assert!(!said.contains("tok-SECRET-123"), "{said}");
    let (ok, said) = run(&["mcp", "import", "--yes"]);
    assert!(ok, "{said}");
    // Encrypted in the vault, as your other settings.
    let toml = cloak_reqwest::vault::read_to_string(&config.join("code.toml")).unwrap();
    assert!(!toml.contains("tok-SECRET-123"), "{toml}");
    assert!(toml.contains("[mcp.servers.api]"), "{toml}");
    assert!(!said.contains("tok-SECRET-123"));
}

/// The fake in `--oauth` mode: the server's URL, the sign-in server's,
/// the third port's, and the request log.
struct OAuthFake {
    _child: HttpFake,
    mcp: String,
    auth: String,
    away: String,
    log: PathBuf,
}

impl OAuthFake {
    fn log(&self) -> Vec<String> {
        std::fs::read_to_string(&self.log)
            .unwrap_or_default()
            .lines()
            .map(str::to_string)
            .collect()
    }

    fn port(url: &str) -> String {
        url.rsplit(':')
            .next()
            .unwrap()
            .split('/')
            .next()
            .unwrap()
            .to_string()
    }
}

fn oauth_fake(fake: &Path, f: &Fixture, extra: &[&str]) -> OAuthFake {
    let log = f.root.join(format!("oauth-{}.log", rand_id()));
    let mut args = vec!["--oauth", "--log", log.to_str().unwrap()];
    args.extend_from_slice(extra);
    let mut c = Command::new(fake)
        .args(&args)
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut r = std::io::BufReader::new(c.stdout.take().unwrap());
    let mut line = || {
        let mut l = String::new();
        r.read_line(&mut l).unwrap();
        l.trim().to_string()
    };
    let (mcp, auth, away) = (line(), line(), line());
    OAuthFake {
        _child: HttpFake(c, mcp.clone()),
        mcp,
        auth,
        away,
        log,
    }
}

fn rand_id() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos() as u64
}

/// A browser that doesn't follow redirects (the test plays it).
fn browser() -> reqwest::Client {
    reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap()
}

/// Opens the sign-in address: where the sign-in server sends the
/// browser back to.
async fn authorize(url: &str) -> String {
    let r = browser().get(url).send().await.unwrap();
    assert_eq!(r.status(), 302, "{:?}", r.text().await);
    r.headers()["location"].to_str().unwrap().to_string()
}

fn signed_in(h: &Hub, name: &str) -> Option<bool> {
    h.views()
        .into_iter()
        .find(|v| v.name == name)
        .unwrap()
        .signed_in
}

fn status(h: &Hub, name: &str) -> Status {
    h.views()
        .into_iter()
        .find(|v| v.name == name)
        .unwrap()
        .status
}

/// The saved sign-in's tokens (read from the vault).
fn saved_tokens(f: &Fixture, name: &str) -> Vec<String> {
    let text = f.secrets.sign_in(name).unwrap().unwrap();
    let v: serde_json::Value = serde_json::from_str(&text).unwrap();
    ["access_token", "refresh_token"]
        .iter()
        .filter_map(|k| v[*k].as_str().map(str::to_string))
        .collect()
}

/// Signing in to a server that wants it: discovery, registration, the
/// browser's redirect (a forged one refused), the code traded with PKCE
/// (checked by the fake), refresh on a `401`, signing out, and the paste
/// path. Tokens go only to the token endpoint and the server, and never
/// into errors or the audit log.
#[tokio::test]
async fn oauth_sign_in_end_to_end() {
    let Some(fake) = example("fake_mcp_server") else {
        return;
    };
    let f = fixture();
    let o = oauth_fake(&fake, &f, &[]);
    let user = BTreeMap::from([(
        "auth".to_string(),
        McpServer {
            url: Some(o.mcp.clone()),
            ..McpServer::default()
        },
    )]);
    let h = hub(&f, user.clone(), vec![], 4000);
    let warnings = h.start_all().await;
    assert!(
        warnings[0].contains("needs a sign-in") && warnings[0].contains("/mcp login auth"),
        "{warnings:?}"
    );
    assert_eq!(status(&h, "auth"), Status::SignIn);
    assert_eq!(signed_in(&h, "auth"), Some(false));

    // Discovery and registration; the address to open.
    let p = h.login("auth").await.unwrap();
    assert!(
        p.url.starts_with(&format!("{}/authorize?", o.auth)),
        "{}",
        p.url
    );
    for part in [
        "code_challenge_method=S256",
        "code_challenge=",
        "state=",
        "client_id=client-1",
        "scope=mcp",
    ] {
        assert!(p.url.contains(part), "{part}: {}", p.url);
    }
    assert!(p.redirect.starts_with("http://127.0.0.1:") && p.redirect.ends_with("/callback"));
    // A forged redirect (another state) is refused, and the sign-in waits.
    let forged = browser()
        .get(format!("{}?code=evil&state=forged", p.redirect))
        .send()
        .await
        .unwrap();
    assert_eq!(forged.status(), 400);
    assert_eq!(p.refused.load(std::sync::atomic::Ordering::SeqCst), 1);
    // The browser signs in and comes back.
    let back = authorize(&p.url).await;
    assert!(back.starts_with(&p.redirect), "{back}");
    let page = browser().get(&back).send().await.unwrap();
    assert_eq!(page.status(), 200);
    assert!(page.text().await.unwrap().contains("Signed in"));
    h.finish_login("auth", None).await.unwrap();
    assert_eq!(status(&h, "auth"), Status::Connected);
    assert_eq!(signed_in(&h, "auth"), Some(true));
    assert!(f.settings.join("mcp-sign-in").join("auth").exists());
    let first = saved_tokens(&f, "auth");
    assert_eq!(first.len(), 2);
    let ctx = context(&f);
    let tool = |n: &str| {
        h.tools()
            .into_iter()
            .find(|t| t.spec().name == format!("mcp__auth__{n}"))
            .unwrap()
    };
    let out = tool("big").run(json!({"n": 3}), &ctx).await;
    assert_eq!(out.content, "xxx");

    // The access token is revoked: the next request refreshes and goes on.
    browser()
        .get(format!("{}/_revoke", o.auth))
        .send()
        .await
        .unwrap();
    let out = tool("big").run(json!({"n": 4}), &ctx).await;
    assert_eq!(out.content, "xxxx", "{}", out.content);
    let second = saved_tokens(&f, "auth");
    assert!(second.iter().all(|t| !first.contains(t)), "not refreshed");

    // A later session signs in with the saved tokens.
    let h2 = hub(&f, user.clone(), vec![], 4000);
    assert!(h2.start_all().await.is_empty());
    assert_eq!(status(&h2, "auth"), Status::Connected);
    drop(h2);

    // Everything revoked, refresh too: the error says to sign in, and
    // shows no token.
    browser()
        .get(format!("{}/_revoke?all=1", o.auth))
        .send()
        .await
        .unwrap();
    let out = tool("probe").run(json!({}), &ctx).await;
    assert!(out.content.contains("/mcp login auth"), "{}", out.content);
    let mut all_tokens = first.clone();
    all_tokens.extend(second.clone());
    for t in &all_tokens {
        assert!(!out.content.contains(t.as_str()), "{}", out.content);
    }

    // Signing out: the tokens are gone, it needs a sign-in again.
    assert!(h.logout("auth").unwrap());
    assert!(f.secrets.sign_in("auth").unwrap().is_none());
    assert_eq!(status(&h, "auth"), Status::SignIn);
    assert!(h.tools().is_empty());
    assert!(!h.logout("auth").unwrap());

    // The paste path: a wrong address is refused and the sign-in waits;
    // the right one signs in.
    let p = h.login("auth").await.unwrap();
    let back = authorize(&p.url).await;
    let wrong = back.replace("state=", "state=x");
    let e = h.finish_login("auth", Some(&wrong)).await.unwrap_err();
    assert!(e.contains("doesn't match"), "{e}");
    assert!(h.pending_login("auth").is_some());
    h.finish_login("auth", Some(&back)).await.unwrap();
    assert_eq!(status(&h, "auth"), Status::Connected);
    let third = saved_tokens(&f, "auth");
    all_tokens.extend(third.clone());

    // Where the tokens went: the access token only to the server, the
    // refresh token, code and verifier only to the token endpoint.
    let (mp, ap) = (OAuthFake::port(&o.mcp), OAuthFake::port(&o.auth));
    let log = o.log();
    assert!(log.iter().any(|l| l.contains(" /token ")));
    for l in &log {
        let to = l.split(' ').next().unwrap();
        let path = l.split(' ').nth(2).unwrap();
        if l.contains("Bearer at-") {
            assert!(to == mp && path == "/mcp", "{l}");
        }
        if l.contains("rt-") || l.contains("code_verifier") || l.contains("code=code-") {
            assert!(to == ap && path == "/token", "{l}");
        }
    }
    assert!(!log.iter().any(|l| l.starts_with(&OAuthFake::port(&o.away))));
    // Never in the audit log.
    let audit = format!(
        "{:?}",
        cloak_agents::audit::AuditLog::new(&f.settings)
            .read(&Default::default())
            .unwrap()
            .entries
    );
    assert!(audit.contains("mcp:auth"));
    for t in &all_tokens {
        assert!(!audit.contains(t.as_str()), "a token in the audit log");
    }
    assert!(!audit.contains("code_verifier"));
}

/// Without dynamic registration, a sign-in needs `client_id`; under
/// `--ephemeral`, the tokens stay in memory.
#[tokio::test]
async fn oauth_without_registration_and_ephemeral() {
    let Some(fake) = example("fake_mcp_server") else {
        return;
    };
    let f = fixture();
    let o = oauth_fake(&fake, &f, &["--no-register"]);
    let server = |id: Option<&str>| McpServer {
        url: Some(o.mcp.clone()),
        client_id: id.map(str::to_string),
        ..McpServer::default()
    };
    let h = hub(
        &f,
        BTreeMap::from([("a".to_string(), server(None))]),
        vec![],
        4000,
    );
    h.start_all().await;
    let e = h.login("a").await.unwrap_err();
    assert!(
        e.contains("client_id") && e.contains("[mcp.servers.a]"),
        "{e}"
    );
    let h = hub_with(
        &f,
        BTreeMap::from([("a".to_string(), server(Some("fixed-client")))]),
        vec![],
        4000,
        true,
    );
    h.start_all().await;
    let p = h.login("a").await.unwrap();
    assert!(p.url.contains("client_id=fixed-client"));
    let back = authorize(&p.url).await;
    h.finish_login("a", Some(&back)).await.unwrap();
    assert_eq!(status(&h, "a"), Status::Connected);
    assert_eq!(signed_in(&h, "a"), Some(true));
    assert!(
        !f.settings.join("mcp-sign-in").exists(),
        "--ephemeral wrote a sign-in"
    );
    // A server set up with its own token doesn't sign in.
    let h = hub(
        &f,
        BTreeMap::from([(
            "b".to_string(),
            McpServer {
                url: Some(o.mcp.clone()),
                bearer: Some("FAKE_TOKEN".into()),
                ..McpServer::default()
            },
        )]),
        vec![],
        4000,
    );
    assert!(h.login("b").await.unwrap_err().contains("bearer"));
}

/// A project's server never signs in before it's approved.
#[tokio::test]
async fn oauth_needs_approval_first() {
    let Some(fake) = example("fake_mcp_server") else {
        return;
    };
    let f = fixture();
    let o = oauth_fake(&fake, &f, &[]);
    std::fs::write(
        f.root.join(".mcp.json"),
        json!({"mcpServers": {"p": {"type": "http", "url": o.mcp}}}).to_string(),
    )
    .unwrap();
    let (project, _) = import::project(&f.root, &BTreeMap::new());
    let h = hub(&f, BTreeMap::new(), project, 4000);
    h.start_all().await;
    let e = h.login("p").await.unwrap_err();
    assert!(e.contains("approve"), "{e}");
    assert!(
        o.log().is_empty(),
        "a request before approval: {:?}",
        o.log()
    );
}

/// A redirect to another origin is refused, naming it, and nothing (no
/// token, no credential header) reaches the other side: for MCP servers
/// and for the cloud client models use.
#[tokio::test]
async fn cross_origin_redirects_are_refused() {
    let Some(fake) = example("fake_mcp_server") else {
        return;
    };
    let f = fixture();
    let o = oauth_fake(&fake, &f, &[]);
    let moved = o.mcp.replace("/mcp", "/moved");
    let mut headers = BTreeMap::new();
    headers.insert("X-Api-Key".to_string(), "FAKE_TOKEN".to_string());
    let h = hub(
        &f,
        BTreeMap::from([(
            "m".to_string(),
            McpServer {
                url: Some(moved.clone()),
                bearer: Some("FAKE_TOKEN".into()),
                headers,
                ..McpServer::default()
            },
        )]),
        vec![],
        4000,
    );
    let w = h.start_all().await;
    let target = format!("{}/mcp", o.away);
    assert!(
        w[0].contains(&target) && w[0].contains("another origin"),
        "{w:?}"
    );
    assert!(!w[0].contains("value123"));
    // The cloud client (direct here: loopback stands in for the API).
    let direct = cloak_code::net::Network::new(true, network().vpn_args(), Default::default());
    let c = direct.cloud_client().await.unwrap();
    let e = c
        .post(&moved)
        .header("Authorization", "Bearer value123")
        .send()
        .await
        .unwrap_err();
    let why = cloak_code::model::transport::chain(&e);
    assert!(why.contains(&target), "{why}");
    let away = OAuthFake::port(&o.away);
    assert!(
        !o.log().iter().any(|l| l.starts_with(&away)),
        "a redirect was followed: {:?}",
        o.log()
    );
    assert!(o.log().iter().filter(|l| l.contains("/moved")).count() >= 2);
}
