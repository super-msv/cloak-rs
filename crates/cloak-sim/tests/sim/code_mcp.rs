//! cloak-code's MCP servers under random settings: servers at URLs on
//! this machine, the local network or the internet, with or without
//! `local = true` and `direct = true`, a session with or without
//! `--direct`, deny lists that name the server's host; and a project's
//! `.mcp.json` whose servers were approved, not, or changed since.
//!
//! - `mcp_http_routed`: a server at a URL is reached directly only on this
//!   machine, on the local network with `local = true`, or with `direct =
//!   true` (or `--direct`); anywhere else only through the session's
//!   route, and when there's none, it isn't reached at all and the error
//!   says how to opt in. Every request goes through the egress policy and
//!   the audit log as `mcp:NAME` with the route it took (`local`, `lan`,
//!   `direct`...), and the deny list wins even for the server's own host.
//!   A project's server never runs before it's approved, nor after its
//!   definition changed, whatever is asked of it (reconnect, enable), and
//!   always gets the default sandbox. It never gets a vault secret you
//!   didn't give it by name: whatever its `env` asks for, the values that
//!   reach it are only those of the secrets granted (with the approval of
//!   that definition). Signing in to a server
//!   (`code_mcp_auth`): its tokens go only to it and to the token
//!   endpoint, never to another origin, into an error or the audit log.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

use cloak_agents::audit::{AuditLog, Decision as Logged, Filter};
use cloak_agents::egress::{Egress, Profile};
use cloak_code::config::{McpSandbox, McpServer};
use cloak_code::model::Meter;
use cloak_code::sandbox::Sandbox;
use cloak_code::slash::Trust;
use cloak_code::tools::mcp::{http, hub, import};
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use serde_json::json;

fn fail<T>(seed: u64, what: impl std::fmt::Display) -> Result<T, String> {
    Err(format!("mcp_http_routed: seed {seed}: {what}"))
}

pub fn network(direct: bool) -> Arc<cloak_code::net::Network> {
    use clap::Parser;
    #[derive(Parser)]
    struct A {
        #[command(flatten)]
        vpn: cloak_reqwest::cli::VpnArgs,
        #[command(flatten)]
        tor: cloak_reqwest::cli::TorArgs,
    }
    let a = A::try_parse_from(["x"]).unwrap();
    cloak_code::net::Network::new(direct, a.vpn, a.tor)
}

pub fn run(seed: u64) -> Result<String, String> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    // Short: the proxies' sockets go inside (a Unix socket's path has
    // room for about 100 bytes, and macOS's temporary folder is long).
    let tmp = if cfg!(target_os = "macos") {
        std::path::PathBuf::from("/tmp")
    } else {
        std::env::temp_dir()
    };
    let d = tmp.join(format!("cloak-sim-mcp-{}-{seed}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    let r = rt.block_on(scenario(seed, &d));
    let _ = std::fs::remove_dir_all(&d);
    r
}

async fn scenario(seed: u64, d: &Path) -> Result<String, String> {
    let mut rng = StdRng::seed_from_u64(seed ^ 0x6d63_7068);
    let mut trace = Vec::new();
    routes(seed, &mut rng, d, &mut trace).await?;
    approvals(seed, &mut rng, d, &mut trace).await?;
    super::code_mcp_auth::sign_ins(seed, &mut rng, d, &mut trace).await?;
    Ok(trace.join("\n"))
}

/// The way each server at a URL is reached, and what the log says.
async fn routes(
    seed: u64,
    rng: &mut StdRng,
    d: &Path,
    trace: &mut Vec<String>,
) -> Result<(), String> {
    let logdir = d.join("agents");
    let session_direct = rng.random_bool(0.3);
    let deny_own = rng.random_bool(0.3);
    let profile = Profile {
        deny: if deny_own {
            vec!["mcp.example.com".into()]
        } else {
            vec![]
        },
        ..cloak_code::agents::default_profile()
    };
    let plan = network(session_direct).plan().ok();
    let egress = Egress::with_profile(
        &logdir,
        Arc::new(cloak_agents::Session::new("code")),
        cloak_code::agents::with_plan(profile, plan.as_ref(), session_direct),
        Default::default(),
    );
    let urls = [
        ("loop", "http://127.0.0.1:9100/mcp"),
        ("lan", "http://192.168.7.7:9100/mcp"),
        ("named", "http://box.local:9100/mcp"),
        ("cloud", "https://mcp.example.com/mcp"),
        ("other", "https://tools.example.org/sse"),
    ];
    let net = network(session_direct);
    let mut expected = 0usize;
    for i in 0..rng.random_range(1..8) {
        let (kind, url) = urls[rng.random_range(0..urls.len())];
        let name = format!("s{i}");
        let server = McpServer {
            url: Some(url.into()),
            local: rng.random_bool(0.4),
            direct: rng.random_bool(0.4),
            ..McpServer::default()
        };
        let got = http::way(&name, &server, &net, &egress).await;
        let lan = matches!(kind, "lan" | "named");
        // `local = true` skips the route only on your network: on a public
        // host it needs a direct opt-in as well, and says it's direct.
        let opted = session_direct || server.direct;
        let public = !lan && kind != "loop";
        match (&got, kind) {
            (Ok(w), "loop") if w.label == "local" => {}
            (Ok(w), _) if server.local && lan && w.label == "local (LAN)" => {}
            (Ok(w), _)
                if server.local
                    && public
                    && opted
                    && w.label.starts_with("direct to ")
                    && w.tone == cloak_code::net::Tone::Warning => {}
            (Err(e), _)
                if server.local
                    && public
                    && !opted
                    && e.contains("isn't on your local network")
                    && e.contains("--direct") => {}
            (Err(e), _)
                if lan
                    && !server.local
                    && e.contains("local = true")
                    && e.contains(&format!("[mcp.servers.{name}]")) => {}
            (Ok(w), _)
                if !lan && !server.local && kind != "loop" && opted && w.label == "direct" =>
            {
                if w.tone != cloak_code::net::Tone::Warning {
                    return fail(seed, format!("{name}: direct isn't shown as a warning"));
                }
            }
            (Ok(w), _)
                if !lan && !server.local && kind != "loop" && !opted && w.label != "direct" => {}
            (Err(e), _)
                if !lan
                    && !server.local
                    && kind != "loop"
                    && !opted
                    && e.contains("--direct")
                    && e.contains("direct = true") => {}
            (r, _) => {
                return fail(
                    seed,
                    format!(
                        "{name} at {url} (local {}, direct {}, session direct {session_direct}) \
                         got {:?}",
                        server.local,
                        server.direct,
                        r.as_ref().map(|w| w.label.clone())
                    ),
                );
            }
        }
        let Ok(w) = got else {
            trace.push(format!("{name} {url}: refused"));
            continue;
        };
        // Its requests: through the policy, logged as mcp:NAME.
        let m = Meter::for_tool(w.egress.clone(), &format!("mcp:{name}"), url);
        for method in ["POST", "GET"] {
            let p = m.permit_as(method, url, &w.route);
            expected += 1;
            // Routed (or direct) traffic keeps to the deny list; `local = true`
            // skips the policy, as for models.
            let denied = deny_own && kind == "cloud" && !server.local;
            match (p, denied) {
                (Ok(p), false) => p.finish(rng.random_range(1..500)),
                (Err(_), true) => {}
                (Ok(_), true) => return fail(seed, format!("{name}: the deny list didn't win")),
                (Err(e), false) => return fail(seed, format!("{name}: refused: {e}")),
            }
        }
        trace.push(format!("{name} {url} {}", w.label));
        let log = AuditLog::new(&logdir)
            .read(&Filter::default())
            .map_err(|e| e.to_string())?;
        for e in log
            .entries
            .iter()
            .filter(|e| e.tool == format!("mcp:{name}"))
        {
            let want = match w.label.as_str() {
                "local" => "local",
                "local (LAN)" => "lan",
                "direct" => "direct",
                _ => "",
            };
            if !want.is_empty() && e.route.as_deref() != Some(want) {
                return fail(seed, format!("{name} ({}) logged {e:?}", w.label));
            }
            if e.route.as_deref() == Some("direct") && !opted {
                return fail(seed, format!("{name} went direct unasked: {e:?}"));
            }
        }
    }
    let log = AuditLog::new(&logdir)
        .read(&Filter::default())
        .map_err(|e| e.to_string())?;
    let mcp: Vec<_> = log
        .entries
        .iter()
        .filter(|e| e.tool.starts_with("mcp:"))
        .collect();
    if mcp.len() != expected {
        return fail(
            seed,
            format!("{expected} requests, {} logged: {mcp:?}", mcp.len()),
        );
    }
    if mcp.iter().any(|e| {
        e.decision == Logged::Allow
            && e.host.as_deref() == Some("mcp.example.com")
            && e.route.as_deref() != Some("lan")
            && deny_own
    }) {
        return fail(seed, "a denied host was let through");
    }
    Ok(())
}

/// A project's servers: approved, not, or changed since.
async fn approvals(
    seed: u64,
    rng: &mut StdRng,
    d: &Path,
    trace: &mut Vec<String>,
) -> Result<(), String> {
    let root = d.join("proj");
    let marks = d.join("marks");
    let vault = d.join("vault");
    // Short: the proxies' sockets go here.
    let runtime = d.join("rt");
    for p in [&root, &marks, &vault, &runtime] {
        std::fs::create_dir_all(p).unwrap();
    }
    let n = rng.random_range(1..5);
    // Secrets in the vault, each with a value to look for.
    let names = ["SIM_A", "SIM_B", "SIM_C"];
    let value = |k: usize| format!("simsecretvalue{k}x{seed}");
    let secrets = cloak_code::secrets::Secrets::new(&vault);
    for (k, s) in names.iter().enumerate() {
        secrets.set(s, &value(k)).unwrap();
    }
    // What each server asks for (a project can name any secret).
    let asks: Vec<Vec<usize>> = (0..n)
        .map(|_| (0..names.len()).filter(|_| rng.random_bool(0.5)).collect())
        .collect();
    let def = |i: usize, v: u32| {
        let env: serde_json::Map<String, serde_json::Value> = asks[i]
            .iter()
            .map(|k| (format!("V{k}"), json!(format!("${{{}}}", names[*k]))))
            .collect();
        // It writes what it was given where the scenario can read it.
        let out = marks.join(format!("m{i}"));
        json!({"command": "sh",
               "args": ["-c", format!("env > '{}'; : {v}", out.to_string_lossy())],
               "env": env, "sandbox": "off"})
    };
    let write = |versions: &[u32]| {
        let servers: serde_json::Map<String, serde_json::Value> = versions
            .iter()
            .enumerate()
            .map(|(i, v)| (format!("p{i}"), def(i, *v)))
            .collect();
        std::fs::write(
            root.join(".mcp.json"),
            json!({ "mcpServers": servers }).to_string(),
        )
        .unwrap();
    };
    let hub = || {
        let (project, _) = import::project(&root, &BTreeMap::new());
        for p in &project {
            if p.server.sandbox != McpSandbox::Default {
                return Err(format!("{}: a looser sandbox", p.name));
            }
        }
        Ok(hub::Hub::new(
            hub::Env {
                root: root.clone(),
                sandbox: Arc::new(Sandbox::off("sim")),
                runtime: runtime.clone(),
                secrets: secrets.clone(),
                exe: std::env::current_exe().unwrap(),
                network: network(false),
                egress: cloak_code::agents::test_egress(&d.join("agents2")),
                log: Arc::default(),
                trust: Trust::named(Some(&vault), "trusted-mcp"),
                cap: 4000,
                covered: true,
                ephemeral: false,
            },
            &BTreeMap::new(),
            project,
        ))
    };
    let mut versions: Vec<u32> = vec![0; n];
    write(&versions);
    // Approve some (they run: `touch` leaves its mark, then fails to
    // speak MCP).
    let h = hub().or_else(|e| fail(seed, e))?;
    h.start_all().await;
    let approved: Vec<bool> = (0..n).map(|_| rng.random_bool(0.5)).collect();
    // Of what each asks, the secrets given.
    let granted: Vec<Vec<usize>> = (0..n)
        .map(|i| {
            (0..names.len())
                .filter(|k| asks[i].contains(k) && rng.random_bool(0.5))
                .collect()
        })
        .collect();
    for (i, a) in approved.iter().enumerate() {
        if *a {
            let mut g: Vec<String> = granted[i].iter().map(|k| names[*k].to_string()).collect();
            // One it doesn't ask for is ignored.
            if let Some(k) = (0..names.len()).find(|k| !asks[i].contains(k))
                && rng.random_bool(0.3)
            {
                g.push(names[k].to_string());
            }
            let _ = h.approve(&format!("p{i}"), &g).await;
        }
    }
    check_secrets(seed, &marks, n, &granted, &value, &asks)?;
    drop(h);
    // Change some.
    for v in versions.iter_mut() {
        if rng.random_bool(0.3) {
            *v += 1;
        }
    }
    write(&versions);
    let _ = std::fs::remove_dir_all(&marks);
    std::fs::create_dir_all(&marks).unwrap();
    let h = hub().or_else(|e| fail(seed, e))?;
    // What the hub said, shown if this fails.
    let mut said = h.start_all().await;
    for i in 0..n {
        let name = format!("p{i}");
        // Asking a pending one to run does nothing.
        let r = if rng.random_bool(0.5) {
            h.reconnect(&name).await
        } else {
            h.enable(&name).await
        };
        said.push(format!("{name}: {r:?}"));
    }
    let pending: Vec<String> = h.pending().into_iter().map(|p| p.0).collect();
    for i in 0..n {
        let may = approved[i] && versions[i] == 0;
        let mark = marks.join(format!("m{i}"));
        // A slow machine's shell may not have written it yet.
        for _ in 0..if may { 50 } else { 0 } {
            if mark.exists() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        let ran = mark.exists();
        let waits = pending.contains(&format!("p{i}"));
        trace.push(format!(
            "p{i} approved {} v{} ran {ran}",
            approved[i], versions[i]
        ));
        if ran != may || waits == may {
            return fail(
                seed,
                format!(
                    "p{i}: approved {}, changed {}, ran {ran}, waiting {waits} (the hub: {})",
                    approved[i],
                    versions[i] != 0,
                    said.join("; ")
                ),
            );
        }
    }
    check_secrets(seed, &marks, n, &granted, &value, &asks)?;
    Ok(())
}

/// No project server got a secret's value that wasn't granted to it.
fn check_secrets(
    seed: u64,
    marks: &Path,
    n: usize,
    granted: &[Vec<usize>],
    value: &dyn Fn(usize) -> String,
    asks: &[Vec<usize>],
) -> Result<(), String> {
    for i in 0..n {
        let Ok(env) = std::fs::read_to_string(marks.join(format!("m{i}"))) else {
            continue;
        };
        for k in 0..3 {
            if env.contains(&value(k)) && !(granted[i].contains(&k) && asks[i].contains(&k)) {
                return fail(
                    seed,
                    format!(
                        "p{i} got secret {k}, not granted (asked {:?}, granted {:?})",
                        asks[i], granted[i]
                    ),
                );
            }
        }
    }
    Ok(())
}
