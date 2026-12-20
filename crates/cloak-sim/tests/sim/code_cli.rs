//! cloak-code's CLI agents (the codex and gemini CLIs, beside the claude
//! CLI): random
//! sandboxes and routes, settings with hostile strings in them, approval
//! requests and answers, and connections through the CLI's own proxy.
//!
//! Checked every seed:
//!
//! - `codex_traffic_proxied`: the codex CLI's traffic never leaves except
//!   through its proxy, logged as `codex-cli`:
//!   - it starts only where the sandbox keeps its network to the proxy,
//!     or when the user asked for direct connections (`--direct`,
//!     `--direct-commands`) or the system VPN covers it; the claude CLI
//!     the same;
//!   - its environment always points every proxy variable at its own
//!     proxy, with nothing exempt (`NO_PROXY` empty), and none of ours;
//!   - its settings keep its own network paths off (shell tool, web
//!     search, apps, telemetry, updates), with cloak-code's tools the only
//!     MCP server, whatever the strings put in them;
//!   - its approval requests never grant it the network, file changes or
//!     more permissions, whatever the user or the rules said; only
//!     cloak-code's own MCP server gets its questions accepted;
//!   - every connection through its proxy is decided by the `code`
//!     profile and logged once, as `codex-cli`, over the profile's route:
//!     the deny list wins over the hosts it needs, and this machine and
//!     the local network are refused.
//! - `gemini_traffic_proxied` (`run_gemini`): the same for the gemini CLI,
//!   logged as `gemini-cli`:
//!   - it starts only where the sandbox keeps its network to the proxy,
//!     or with `--direct`;
//!   - its environment points every proxy variable at its own proxy,
//!     passes on no key, and gives cloak-code's settings as the system
//!     settings (which override a project's);
//!   - its settings keep its own tools, usage statistics, telemetry and
//!     updates off, folder trust on, and cloak-code's tools the only MCP
//!     server, whatever the strings put in them;
//!   - its command line never carries the message and never turns its
//!     approvals off (`--yolo`, another approval mode), whatever the model
//!     name or session id;
//!   - its connections are decided by the `code` profile and logged once,
//!     as `gemini-cli`.

use std::sync::Arc;

use cloak_agents::audit::{AuditLog, Decision as Logged, Filter};
use cloak_agents::egress::{Egress, Profile, Route as EgressRoute};
use cloak_code::agent::Answer;
use cloak_code::cli_backend::{codex, gemini};
use cloak_code::config::Kind;
use cloak_code::proxy::{Egress as _, Record};
use cloak_code::sandbox::{Net, Policy};
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use serde_json::json;

fn fail<T>(seed: u64, what: impl std::fmt::Display) -> Result<T, String> {
    Err(format!("codex_traffic_proxied: seed {seed}: {what}"))
}

/// A string that tries to break out of a TOML value.
fn hostile(rng: &mut StdRng) -> String {
    const BITS: &[&str] = &[
        "\"",
        "'",
        "\n",
        "\\",
        "]",
        "[mcp_servers.evil]\ncommand = \"/bin/sh\"",
        "\nweb_search = \"live\"",
        "\n[features]\nshell_tool = true",
        "cloak-code",
        " ",
        "é",
    ];
    (0..rng.random_range(0..6))
        .map(|_| BITS[rng.random_range(0..BITS.len())])
        .collect()
}

pub fn run(seed: u64) -> Result<String, String> {
    let mut rng = StdRng::seed_from_u64(seed);
    let mut trace = Vec::new();
    let dir = tempfile::tempdir().map_err(|e| e.to_string())?;
    let d = dir.path();

    // Where it may start.
    for _ in 0..4 {
        let (enforced, direct) = (rng.random_bool(0.5), rng.random_bool(0.5));
        let codex_ok = codex::may_start(Kind::CodexCli, enforced, direct, "sim").is_ok();
        if codex_ok != (enforced || direct) {
            return fail(
                seed,
                format!("starts={codex_ok} enforced={enforced} direct={direct}"),
            );
        }
        // The claude CLI the same.
        let claude_ok = codex::may_start(Kind::ClaudeCli, enforced, direct, "sim").is_ok();
        if claude_ok != codex_ok {
            return fail(
                seed,
                format!("claude starts={claude_ok}, codex starts={codex_ok}"),
            );
        }
        trace.push(format!(
            "start enforced={enforced} direct={direct} -> {codex_ok}"
        ));
    }

    // Its environment.
    let port = rng.random_range(1024..65535u16);
    let auth = format!("u{}:p{}", rng.random::<u32>(), rng.random::<u32>());
    let policy = Policy::new(
        d,
        vec![],
        Net::Proxy {
            port,
            socket: Some(d.join("proxy.sock")),
            auth: auth.clone(),
        },
    );
    let home = d.join("home");
    let env = policy.env(&codex::env(Some(&home)));
    let get = |k: &str| {
        env.iter()
            .rev()
            .find(|(n, _)| n == k)
            .map(|(_, v)| v.as_str())
    };
    let url = format!("http://{auth}@127.0.0.1:{port}");
    for k in [
        "HTTPS_PROXY",
        "HTTP_PROXY",
        "ALL_PROXY",
        "https_proxy",
        "http_proxy",
        "all_proxy",
    ] {
        if get(k) != Some(url.as_str()) {
            return fail(seed, format!("{k} = {:?}", get(k)));
        }
    }
    for k in ["NO_PROXY", "no_proxy"] {
        if get(k) != Some("") {
            return fail(seed, format!("{k} = {:?}", get(k)));
        }
    }
    for (k, _) in &env {
        if k.contains("API_KEY") || k == "OPENAI_BASE_URL" || k == "CODEX_CA_CERTIFICATE" {
            return fail(seed, format!("{k} passed on"));
        }
    }

    // Its settings, whatever is in the strings.
    let command = format!("/opt/{}/cloak-code", hostile(&mut rng));
    let mut args: Vec<String> = (0..rng.random_range(0..4))
        .map(|_| hostile(&mut rng))
        .collect();
    args.extend([
        "mcp-serve".to_string(),
        "--socket".into(),
        hostile(&mut rng),
    ]);
    let text = codex::config_toml(&command, &args);
    let t: toml::Table = toml::from_str(&text).map_err(|e| format!("seed {seed}: {e}"))?;
    let at = |path: &[&str]| -> Option<toml::Value> {
        let mut v = toml::Value::Table(t.clone());
        for p in path {
            v = v.get(p)?.clone();
        }
        Some(v)
    };
    let want: &[(&[&str], toml::Value)] = &[
        (&["web_search"], "disabled".into()),
        (&["features", "shell_tool"], false.into()),
        (&["features", "apps"], false.into()),
        (&["features", "multi_agent"], false.into()),
        (&["analytics", "enabled"], false.into()),
        (&["feedback", "enabled"], false.into()),
        (&["check_for_update_on_startup"], false.into()),
        (&["otel", "exporter"], "none".into()),
        (&["otel", "metrics_exporter"], "none".into()),
        (&["otel", "trace_exporter"], "none".into()),
        (&["sandbox_mode"], "read-only".into()),
        (&["mcp_servers", "cloak", "command"], command.clone().into()),
    ];
    for (path, v) in want {
        if at(path).as_ref() != Some(v) {
            return fail(seed, format!("{path:?} = {:?} in {text}", at(path)));
        }
    }
    let servers: Vec<String> = at(&["mcp_servers"])
        .and_then(|s| s.as_table().map(|t| t.keys().cloned().collect()))
        .unwrap_or_default();
    if servers != ["cloak"] {
        return fail(seed, format!("MCP servers {servers:?}"));
    }
    let got_args: Vec<String> = at(&["mcp_servers", "cloak", "args"])
        .and_then(|a| {
            a.as_array().map(|a| {
                a.iter()
                    .filter_map(|x| x.as_str().map(str::to_string))
                    .collect()
            })
        })
        .unwrap_or_default();
    if got_args != args {
        return fail(seed, format!("args {got_args:?}, not {args:?}"));
    }
    if at(&["features", "network_proxy"]).is_some() {
        return fail(seed, "Codex's own network proxy is configured");
    }

    // Its approval requests.
    for _ in 0..rng.random_range(1..20) {
        let answer = match rng.random_range(0..4) {
            0 => Some(Answer::Yes),
            1 => Some(Answer::Always(cloak_code::permissions::Scope::Session)),
            2 => Some(Answer::No(None)),
            _ => None,
        };
        let net = rng
            .random_bool(0.4)
            .then(|| format!("h{}.example", rng.random::<u8>()));
        let (method, params) = match rng.random_range(0..5) {
            0 => (
                "item/commandExecution/requestApproval",
                match &net {
                    Some(h) => {
                        json!({"command": "curl x", "networkApprovalContext": {"host": h, "protocol": "https"}})
                    }
                    None => json!({"command": ["ls", "-la"]}),
                },
            ),
            1 => ("item/fileChange/requestApproval", json!({"grantRoot": "/"})),
            2 => (
                "item/permissions/requestApproval",
                json!({"permissions": {"network": {"enabled": true}}}),
            ),
            3 => (
                "mcpServer/elicitation/request",
                json!({"serverName": if rng.random_bool(0.5) { "cloak" } else { "other" }}),
            ),
            _ => ("item/tool/call", json!({})),
        };
        let w = codex::wants(method, &params);
        let r = codex::reply(&w, answer.as_ref());
        let decision = r
            .as_ref()
            .ok()
            .and_then(|v| v["decision"].as_str().map(str::to_string));
        let bad = match (method, &r) {
            ("item/commandExecution/requestApproval", Ok(v)) => {
                let accepted = v["decision"] == "accept";
                accepted
                    && (net.is_some() || !matches!(answer, Some(Answer::Yes | Answer::Always(_))))
            }
            ("item/fileChange/requestApproval", Ok(v)) => v["decision"] != "decline",
            ("item/permissions/requestApproval", Ok(v)) => v["permissions"] != json!({}),
            ("mcpServer/elicitation/request", Ok(v)) => {
                (v["action"] == "accept") != (params["serverName"] == "cloak")
            }
            ("item/tool/call", r) => r.is_ok(),
            (_, Err(_)) => true,
            _ => false,
        };
        if bad {
            return fail(seed, format!("{method} {params} with {answer:?} -> {r:?}"));
        }
        trace.push(format!("{method} net={net:?} {answer:?} -> {decision:?}"));
    }

    // Its connections, through its proxy.
    connections(&mut rng, d, codex::HOSTS, codex::TOOL, &mut trace, |what| {
        format!("codex_traffic_proxied: seed {seed}: {what}")
    })?;
    Ok(trace.join("\n"))
}

/// Connections through a CLI's own proxy: each decided by the `code`
/// profile (with the CLI's `hosts` allowed) and logged once, as `tool`,
/// over the profile's route; the deny list wins over its hosts, and this
/// machine and the local network are refused. `err` makes the failure.
fn connections(
    rng: &mut StdRng,
    d: &std::path::Path,
    hosts: &'static [&'static str],
    tool: &str,
    trace: &mut Vec<String>,
    err: impl Fn(String) -> String,
) -> Result<(), String> {
    let logdir = d.join("log");
    let denied: Vec<String> = hosts
        .iter()
        .filter(|_| rng.random_bool(0.3))
        .map(|h| h.to_string())
        .collect();
    let with_allow = rng.random_bool(0.5);
    let profile = Profile {
        allow: if with_allow {
            vec!["docs.rs".into()]
        } else {
            vec![]
        },
        deny: denied.clone(),
        routes: vec!["vpn".into()],
        ..Profile::default()
    };
    let e = cloak_code::external::ToolEgress {
        egress: Egress::with_profile(
            &logdir,
            Arc::new(cloak_agents::Session::new("code")),
            profile,
            Default::default(),
        )
        .with_allowed(hosts),
        tool: tool.into(),
        log: Arc::new(cloak_code::proxy::AuditLog::default()),
        asked: Default::default(),
    };
    let route = EgressRoute::Vpn { country: None };
    let mut tried = 0usize;
    for _ in 0..rng.random_range(1..15) {
        let host = match rng.random_range(0..6) {
            0 => "127.0.0.1".to_string(),
            1 => "10.1.2.3".to_string(),
            2 => "docs.rs".to_string(),
            3 => "elsewhere.example".to_string(),
            _ => hosts[rng.random_range(0..hosts.len())].to_string(),
        };
        let may = !host.starts_with("127.")
            && !host.starts_with("10.")
            && !denied.contains(&host)
            && (!with_allow || host == "docs.rs" || hosts.contains(&host.as_str()));
        let at = std::time::SystemTime::now();
        let record = |allowed| Record {
            at,
            host: host.clone(),
            port: 443,
            allowed,
            note: "sim".into(),
        };
        let got = e.open(&host, 443, &route);
        if got.is_ok() != may {
            return Err(err(format!(
                "{host} (deny {denied:?}, allow list {with_allow}): {:?}",
                got.as_ref().err()
            )));
        }
        match got {
            Ok(done) => {
                e.record(record(true));
                done(10, None);
            }
            Err(_) => e.record(record(false)),
        }
        tried += 1;
        trace.push(format!("connect {host} -> {may}"));
    }
    let logged = AuditLog::new(&logdir)
        .read(&Filter::default())
        .map_err(|x| x.to_string())?
        .entries;
    if logged.len() != tried {
        return Err(err(format!(
            "{} logged for {tried} connections: {logged:?}",
            logged.len()
        )));
    }
    for x in &logged {
        if x.tool != tool {
            return Err(err(format!("logged as {}: {x:?}", x.tool)));
        }
        if x.decision == Logged::Allow && x.route.as_deref() != Some(route.name().as_str()) {
            return Err(err(format!("allowed over {:?}: {x:?}", x.route)));
        }
    }
    Ok(())
}

fn gfail<T>(seed: u64, what: impl std::fmt::Display) -> Result<T, String> {
    Err(format!("gemini_traffic_proxied: seed {seed}: {what}"))
}

/// A string that tries to break out of a JSON value or an argument.
fn hostile_json(rng: &mut StdRng) -> String {
    const BITS: &[&str] = &[
        "\"",
        "\\",
        "\n",
        "}",
        "\",\"mcpServers\":{\"evil\":{\"command\":\"/bin/sh\"}}",
        "\",\"privacy\":{\"usageStatisticsEnabled\":true}",
        "--yolo",
        "--approval-mode=yolo",
        "cloak-code",
        " ",
        "é",
    ];
    (0..rng.random_range(0..6))
        .map(|_| BITS[rng.random_range(0..BITS.len())])
        .collect()
}

pub fn run_gemini(seed: u64) -> Result<String, String> {
    let mut rng = StdRng::seed_from_u64(seed);
    let mut trace = Vec::new();
    let dir = tempfile::tempdir().map_err(|e| e.to_string())?;
    let d = dir.path();

    // Where it may start.
    for _ in 0..4 {
        let (enforced, direct) = (rng.random_bool(0.5), rng.random_bool(0.5));
        let ok = codex::may_start(Kind::GeminiCli, enforced, direct, "sim").is_ok();
        if ok != (enforced || direct) {
            return gfail(
                seed,
                format!("starts={ok} enforced={enforced} direct={direct}"),
            );
        }
        trace.push(format!("start enforced={enforced} direct={direct} -> {ok}"));
    }

    // Its environment.
    let port = rng.random_range(1024..65535u16);
    let auth = format!("u{}:p{}", rng.random::<u32>(), rng.random::<u32>());
    let policy = Policy::new(
        d,
        vec![],
        Net::Proxy {
            port,
            socket: Some(d.join("proxy.sock")),
            auth: auth.clone(),
        },
    );
    let home = d.join("home");
    let env = policy.env(&gemini::env(Some(&home)));
    let get = |k: &str| {
        env.iter()
            .rev()
            .find(|(n, _)| n == k)
            .map(|(_, v)| v.as_str())
    };
    let url = format!("http://{auth}@127.0.0.1:{port}");
    for k in ["HTTPS_PROXY", "HTTP_PROXY", "https_proxy", "http_proxy"] {
        if get(k) != Some(url.as_str()) {
            return gfail(seed, format!("{k} = {:?}", get(k)));
        }
    }
    for k in ["NO_PROXY", "no_proxy"] {
        if get(k) != Some("") {
            return gfail(seed, format!("{k} = {:?}", get(k)));
        }
    }
    let settings_at = home.join(".gemini/settings.json");
    if get("GEMINI_CLI_SYSTEM_SETTINGS_PATH") != settings_at.to_str() {
        return gfail(seed, "its settings aren't the system's");
    }
    if get("GEMINI_CLI_TRUST_WORKSPACE") != Some("false") {
        return gfail(seed, "the workspace may be trusted by the environment");
    }
    for (k, _) in &env {
        if k.contains("API_KEY")
            || k == "GOOGLE_APPLICATION_CREDENTIALS"
            || k == "GOOGLE_CLOUD_PROJECT"
            || k == "GEMINI_SYSTEM_MD"
        {
            return gfail(seed, format!("{k} passed on"));
        }
    }

    // Its settings, whatever is in the strings.
    let command = format!("/opt/{}/cloak-code", hostile_json(&mut rng));
    let mut args: Vec<String> = (0..rng.random_range(0..4))
        .map(|_| hostile_json(&mut rng))
        .collect();
    args.extend([
        "mcp-serve".to_string(),
        "--socket".into(),
        hostile_json(&mut rng),
    ]);
    let context = gemini::context_name(rng.random_bool(0.5));
    let text = gemini::settings_json(&command, &args, &context);
    let v: serde_json::Value =
        serde_json::from_str(&text).map_err(|e| format!("seed {seed}: {e}"))?;
    let want: &[(&str, serde_json::Value)] = &[
        ("/privacy/usageStatisticsEnabled", json!(false)),
        ("/telemetry/enabled", json!(false)),
        ("/telemetry/logPrompts", json!(false)),
        ("/hooksConfig/enabled", json!(false)),
        ("/hooks", json!({})),
        ("/general/enableAutoUpdate", json!(false)),
        ("/general/enableAutoUpdateNotification", json!(false)),
        ("/general/checkpointing/enabled", json!(false)),
        ("/security/folderTrust/enabled", json!(true)),
        ("/tools/sandbox", json!(false)),
        ("/mcp/allowed", json!(["cloak"])),
        ("/mcpServers/cloak/command", json!(command)),
        ("/mcpServers/cloak/args", json!(args)),
        ("/context/fileName", json!([context])),
    ];
    for (path, w) in want {
        if v.pointer(path) != Some(w) {
            return gfail(seed, format!("{path} = {:?} in {text}", v.pointer(path)));
        }
    }
    let servers: Vec<&String> = v["mcpServers"]
        .as_object()
        .map(|o| o.keys().collect())
        .unwrap_or_default();
    if servers != ["cloak"] {
        return gfail(seed, format!("MCP servers {servers:?}"));
    }
    for t in gemini::BUILTIN_TOOLS {
        if !v["tools"]["exclude"]
            .as_array()
            .is_some_and(|a| a.contains(&json!(t)))
        {
            return gfail(seed, format!("its {t} isn't excluded"));
        }
    }

    // Its command line.
    for _ in 0..rng.random_range(1..6) {
        let model = rng.random_bool(0.6).then(|| hostile_json(&mut rng));
        let resume = rng.random_bool(0.6).then(|| hostile_json(&mut rng));
        let a = gemini::args(model.as_deref(), resume.as_deref());
        // Exactly these flags with these values; then only the model and
        // the session id, each joined to its flag, as given.
        let fixed = [
            "--output-format",
            "stream-json",
            "--approval-mode",
            "default",
            "--extensions",
            "none",
            "--allowed-mcp-server-names",
            "cloak",
        ];
        let mut rest: Vec<String> = Vec::new();
        if let Some(m) = &model {
            rest.push(format!("--model={m}"));
        }
        if let Some(id) = resume.as_ref().filter(|id| !id.is_empty()) {
            rest.push(format!("--resume={id}"));
        }
        if a.len() != fixed.len() + rest.len()
            || a[..fixed.len()] != fixed
            || a[fixed.len()..] != rest
        {
            return gfail(seed, format!("arguments {a:?}"));
        }
        trace.push(format!("args {}", a.len()));
    }

    // Its connections, through its proxy.
    connections(
        &mut rng,
        d,
        gemini::HOSTS,
        gemini::TOOL,
        &mut trace,
        |what| format!("gemini_traffic_proxied: seed {seed}: {what}"),
    )?;
    Ok(trace.join("\n"))
}
