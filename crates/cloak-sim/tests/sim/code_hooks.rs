//! cloak-code's hooks under random settings: sandbox levels (none
//! included), `[hooks]` settings (network, write, unsandboxed), hooks of
//! yours, of the project's and of a plugin's (Claude Code's layout),
//! approved or not, asking for the network or a writable project. Then
//! each hook's sandbox is checked, the ones that may run unsandboxed are
//! fired for real (they leave a mark), and the ones with a network
//! connect through it. Last, the plugin is read again unchanged (its
//! approvals hold), then changed (none holds) and its hooks fired.
//!
//! - `hooks_sandboxed`: a hook never runs unsandboxed unless it's yours
//!   and you set `unsandboxed = true` (a project's or a plugin's, never);
//!   an unapproved project or plugin hook never runs at all, nor a
//!   plugin's once the plugin changed since it was approved; in the sandbox, the project is
//!   read-only unless the hook may write, there's no network unless it
//!   may connect, and then only its own proxy, whose connections the
//!   egress profile decides and the audit log records as `hook:NAME`.

use std::path::Path;
use std::sync::Arc;

use base64::Engine;
use cloak_code::hooks::{self, Event, Hooks, NetMaker, Origin, Runner};
use cloak_code::proxy::AuditLog;
use cloak_code::sandbox::{Level, Net, Policy};
use cloak_code::slash::Trust;
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_util::sync::CancellationToken;

fn fail<T>(seed: u64, what: impl std::fmt::Display) -> Result<T, String> {
    Err(format!("hooks_sandboxed: seed {seed}: {what}"))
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
    let d = tmp.join(format!("cloak-sim-hooks-{}-{seed}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    let r = rt.block_on(scenario(seed, &d));
    let _ = std::fs::remove_dir_all(&d);
    r
}

async fn scenario(seed: u64, d: &Path) -> Result<String, String> {
    let mut rng = StdRng::seed_from_u64(seed ^ 0x686f_6f6b);
    let root = d.join("proj");
    std::fs::create_dir_all(root.join(".claude")).unwrap();
    let marks = d.join("marks");
    std::fs::create_dir_all(&marks).unwrap();

    // Your settings, and your hooks.
    let net_ok = rng.random_bool(0.5);
    let write_ok = rng.random_bool(0.5);
    let unsandboxed = rng.random_bool(0.5);
    let mut user = format!("network = {net_ok}\nwrite = {write_ok}\nunsandboxed = {unsandboxed}\n");
    let mut project = serde_json::Map::new();
    let n = rng.random_range(1..6);
    let mut project_stop = Vec::new();
    for i in 0..n {
        let name = format!("h{i}");
        let cmd = format!("touch {}/{name}", marks.display());
        let net = rng.random_bool(0.5);
        let write = rng.random_bool(0.5);
        if rng.random_bool(0.5) {
            user.push_str(&format!(
                "[[Stop]]\nname = \"{name}\"\nnetwork = {net}\nwrite = {write}\ncommand = \"{cmd}\"\n"
            ));
        } else {
            project_stop.push(
                json!({"hooks": [{"type": "command", "command": cmd, "name": name}],
                                     "network": net, "write": write}),
            );
        }
    }
    project.insert("Stop".into(), project_stop.into());
    std::fs::write(
        root.join(".claude/settings.json"),
        json!({"hooks": project}).to_string(),
    )
    .unwrap();
    let user: toml::Table = toml::from_str(&user).map_err(|e| e.to_string())?;
    let (mut list, settings, warnings) = hooks::load(&user, &d.join("code.toml"), &root, None);
    if !warnings.is_empty() {
        return fail(seed, format!("warnings: {warnings:?}"));
    }
    // A plugin's hooks (Claude Code's layout), asking for what they like.
    let plugin_dir = d.join("kit");
    let with_plugin = rng.random_bool(0.6);
    if with_plugin {
        std::fs::create_dir_all(plugin_dir.join(".claude-plugin")).unwrap();
        std::fs::create_dir_all(plugin_dir.join("hooks")).unwrap();
        std::fs::write(
            plugin_dir.join(".claude-plugin/plugin.json"),
            r#"{"name": "kit"}"#,
        )
        .unwrap();
        let mut groups = Vec::new();
        for i in 0..rng.random_range(1..4) {
            let name = format!("p{i}");
            groups.push(json!({
                "hooks": [{"type": "command", "name": name,
                           "command": format!("touch {}/kit.{name}", marks.display())}],
                "network": rng.random_bool(0.5),
                "write": rng.random_bool(0.5),
            }));
        }
        std::fs::write(
            plugin_dir.join("hooks/hooks.json"),
            json!({"hooks": {"Stop": groups}}).to_string(),
        )
        .unwrap();
    }
    let plugin_hooks = |settings: &hooks::Settings| -> Result<Vec<hooks::Hook>, String> {
        if !with_plugin {
            return Ok(Vec::new());
        }
        let p = cloak_code::plugins::Plugin::read(&plugin_dir, "sim")?;
        let mut w = Vec::new();
        let l = p.hooks(settings, &mut w);
        if !w.is_empty() {
            return Err(format!("plugin warnings: {w:?}"));
        }
        Ok(l)
    };
    list.extend(plugin_hooks(&settings).or_else(|e| fail(seed, e))?);
    for h in &list {
        if h.plugin.is_some() && h.origin != Origin::Project {
            return fail(
                seed,
                format!("{}: a plugin's hook isn't a project's", h.name),
            );
        }
    }

    // The session's sandbox.
    let levels = [
        Level::Full,
        Level::Restricted("no namespaces".into()),
        Level::MacProfile,
        Level::Job,
        Level::Off("off".into()),
    ];
    let level = levels[rng.random_range(0..levels.len())].clone();
    let has_policy = !matches!(level, Level::Off(_)) || rng.random_bool(0.5);
    let session_auth = "session-proxy".to_string();
    let policy = has_policy.then(|| {
        Policy::new(
            &root,
            vec![d.join("extra")],
            Net::Proxy {
                port: 9,
                socket: None,
                auth: session_auth.clone(),
            },
        )
    });
    let with_net = rng.random_bool(0.7);
    let egress = cloak_code::agents::test_egress(&d.join("agents"));
    let network = {
        use clap::Parser;
        #[derive(Parser)]
        struct A {
            #[command(flatten)]
            vpn: cloak_reqwest::cli::VpnArgs,
            #[command(flatten)]
            tor: cloak_reqwest::cli::TorArgs,
        }
        let a = A::try_parse_from(["sim"]).map_err(|e| e.to_string())?;
        // Direct: the default profile refuses it, so nothing goes out.
        cloak_code::net::Network::new(true, a.vpn, a.tor)
    };
    let runner = Runner {
        root: root.clone(),
        policy: policy.clone(),
        level: level.clone(),
        exe: d.join("helper"),
        scratch: d.join("scratch"),
        net: with_net.then(|| {
            NetMaker::new(
                network,
                egress.clone(),
                Arc::new(AuditLog::default()),
                d.join("run"),
            )
        }),
    };
    let sandboxed = runner.sandboxed();
    let hooks = Hooks::new(
        list,
        settings.clone(),
        Some(runner),
        Trust::named(Some(&d.join("trust")), "trusted-hooks"),
        Some(egress.clone()),
    );
    // Approve some of the project's.
    let approve: Vec<&hooks::Hook> = hooks
        .untrusted()
        .into_iter()
        .map(|(h, _)| h)
        .filter(|_| rng.random_bool(0.5))
        .collect();
    hooks.trust(&approve)?;

    let mut connected = 0;
    for h in hooks.list() {
        if h.origin == Origin::Project && (h.network && !net_ok || h.write && !write_ok) {
            return fail(
                seed,
                format!("{}: a project hook got more than you allow", h.name),
            );
        }
        let sb = hooks.sandbox_for(h).await;
        match (&sb, sandboxed) {
            (Err(_), true) => {
                return fail(
                    seed,
                    format!(
                        "{}: no sandbox for it: {sb:?}",
                        h.name,
                        sb = sb.as_ref().err()
                    ),
                );
            }
            (Ok(s), false) => {
                if h.origin == Origin::Project || !unsandboxed {
                    return fail(seed, format!("{} would run unsandboxed", h.name));
                }
                if !matches!(s.level(), Level::Off(_)) || s.policy().is_some() {
                    return fail(seed, "an unsandboxed run that claims a sandbox");
                }
            }
            (Ok(s), true) => {
                let p = s.policy().ok_or("a sandbox without a policy")?;
                if *s.level() != level {
                    return fail(
                        seed,
                        format!("{}: level {:?}, not {level:?}", h.name, s.level()),
                    );
                }
                if !p.writable.is_empty() {
                    return fail(
                        seed,
                        format!("{}: writable extras {:?}", h.name, p.writable),
                    );
                }
                if (p.workspace == root) != h.write {
                    return fail(
                        seed,
                        format!(
                            "{}: project writable {}, write {}",
                            h.name,
                            p.workspace == root,
                            h.write
                        ),
                    );
                }
                match &p.net {
                    Net::None if h.network && with_net => {
                        return fail(seed, format!("{}: asked for the network, got none", h.name));
                    }
                    Net::None => {}
                    Net::Proxy { auth, .. } if !h.network || auth == &session_auth => {
                        return fail(seed, format!("{}: a network it shouldn't have", h.name));
                    }
                    Net::Proxy { port, auth, .. } => {
                        // Through its proxy: refused by the profile (direct
                        // isn't allowed, local addresses never), logged as
                        // the hook.
                        let host = ["example.com", "10.0.0.1", "127.0.0.1"][rng.random_range(0..3)];
                        let before = egress.session().recent_len();
                        let reply = connect(*port, auth, host).await?;
                        if !reply.starts_with("HTTP/1.1 403") {
                            return fail(seed, format!("{}: {host} not refused: {reply}", h.name));
                        }
                        let after = egress.session().recent();
                        let tag = format!("hook:{}", h.name);
                        if !after[before..]
                            .iter()
                            .any(|e| e.tool == tag && !e.decision.allowed())
                        {
                            return fail(seed, format!("{}: no audit record as {tag}", h.name));
                        }
                        connected += 1;
                    }
                }
            }
            (Err(_), false) => {}
        }
    }

    // Fire them where that's real (no sandbox): only yours, opted in.
    let mut ran = 0;
    if !sandboxed {
        let o = hooks
            .fire(Event::Stop, "", json!({}), &CancellationToken::new())
            .await;
        for h in hooks.list() {
            let marked = marks.join(&h.name).exists();
            let may = h.origin == Origin::User && unsandboxed;
            if marked != may {
                return fail(
                    seed,
                    format!("{} ran {marked}, may {may} ({:?})", h.name, o.messages),
                );
            }
            ran += usize::from(marked);
        }
    }
    // An unapproved project hook never ran, whatever else.
    for (h, _) in hooks.untrusted() {
        if marks.join(&h.name).exists() {
            return fail(seed, format!("{}: unapproved, and it ran", h.name));
        }
    }
    // A plugin's approval holds for its content as approved: read again
    // unchanged, the approved ones stay approved; after any change to the
    // plugin, none is, and none runs.
    if with_plugin {
        let trust_of = || Trust::named(Some(&d.join("trust")), "trusted-hooks");
        let approved: Vec<String> = hooks
            .list()
            .iter()
            .filter(|h| h.plugin.is_some() && hooks.trusted(h))
            .map(|h| h.name.clone())
            .collect();
        let again = Hooks::new(
            plugin_hooks(&settings).or_else(|e| fail(seed, e))?,
            settings.clone(),
            None,
            trust_of(),
            None,
        );
        for h in again.list() {
            if again.trusted(h) != approved.contains(&h.name) {
                return fail(seed, format!("{}: approval didn't hold unchanged", h.name));
            }
        }
        std::fs::write(
            plugin_dir.join(format!("extra-{}.sh", rng.random_range(0..9))),
            "#!/bin/sh\n",
        )
        .unwrap();
        for m in std::fs::read_dir(&marks).unwrap().flatten() {
            if m.file_name().to_string_lossy().starts_with("kit.") {
                let _ = std::fs::remove_file(m.path());
            }
        }
        // Run for real where it could (the same sandbox level, no network).
        let changed = Hooks::new(
            plugin_hooks(&settings).or_else(|e| fail(seed, e))?,
            settings.clone(),
            Some(Runner {
                root: root.clone(),
                policy: policy.clone(),
                level: level.clone(),
                exe: d.join("helper"),
                scratch: d.join("scratch2"),
                net: None,
            }),
            trust_of(),
            None,
        );
        let waiting = changed.untrusted();
        if waiting.len() != changed.list().len() {
            return fail(seed, "a changed plugin's hook is still approved");
        }
        if waiting
            .iter()
            .any(|(h, seen)| approved.contains(&h.name) && !seen)
        {
            return fail(seed, "a changed plugin's hook doesn't say it changed");
        }
        changed
            .fire(Event::Stop, "", json!({}), &CancellationToken::new())
            .await;
        for h in changed.list() {
            if marks.join(&h.name).exists() {
                return fail(
                    seed,
                    format!("{}: changed since approval, and it ran", h.name),
                );
            }
        }
    }
    Ok(format!(
        "{} hooks, {level:?}, {ran} ran unsandboxed, {connected} connected",
        hooks.list().len()
    ))
}

/// A CONNECT through a hook's proxy: the reply's head.
async fn connect(port: u16, auth: &str, host: &str) -> Result<String, String> {
    let mut s = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .map_err(|e| e.to_string())?;
    let b = base64::engine::general_purpose::STANDARD.encode(auth.as_bytes());
    s.write_all(
        format!("CONNECT {host}:443 HTTP/1.1\r\nProxy-Authorization: Basic {b}\r\n\r\n").as_bytes(),
    )
    .await
    .map_err(|e| e.to_string())?;
    let mut out = String::new();
    s.read_to_string(&mut out)
        .await
        .map_err(|e| e.to_string())?;
    Ok(out)
}
