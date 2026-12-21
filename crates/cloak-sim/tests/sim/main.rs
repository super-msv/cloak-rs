//! Deterministic simulation tests for cloak-send: see the crate's docs
//! (`crates/cloak-sim/src/lib.rs`) for the design, the guarantees checked
//! and how to replay a seed.

#[cfg(target_os = "linux")]
mod apps;
mod checks;
mod code;
mod code_acp;
mod code_background;
mod code_browser;
mod code_budget;
mod code_cli;
#[cfg(unix)] // runs sh and Unix commands, and checks Unix shells' environment
mod code_cli_identity;
mod code_computer;
mod code_crash;
#[cfg(unix)] // runs sh and Unix commands, and checks Unix shells' environment
mod code_ephemeral;
#[cfg(unix)] // runs sh and Unix commands, and checks Unix shells' environment
mod code_hooks;
#[cfg(unix)] // runs sh and Unix commands, and checks Unix shells' environment
mod code_identity;
mod code_images;
#[cfg(unix)] // runs sh and Unix commands, and checks Unix shells' environment
mod code_mcp;
#[cfg(unix)] // a part of code_mcp
mod code_mcp_auth;
mod code_memory;
mod code_mentions;
#[cfg(target_os = "linux")]
mod code_no_trace;
mod code_permissions;
mod code_placeholders;
mod code_plugins;
mod code_privacy;
#[cfg(unix)]
mod code_protected;
mod code_schedule;
mod code_sessions;
mod code_subagents;
#[cfg(unix)]
mod code_worktree;
mod duress;
mod flood;
mod groups;
mod harness;
#[cfg(target_os = "linux")]
mod killswitch;
#[cfg(target_os = "linux")]
mod leaks;
mod mailboxes;
mod rotation;
mod share_target;
mod speed;
mod stripping;
mod tor;
mod traffic;
mod vault_cover;
#[cfg(target_os = "linux")]
mod vpn_covers;
mod vpn_crypto;
mod watchers;
mod web;
mod wire;

/// Seeds per scenario by default: fewer in a debug build (as in `cargo
/// test --workspace`), where a run is many times slower. CI's simulation
/// job runs many more (`CLOAK_SIM_SEEDS`).
fn seeds(release: u64, debug: u64) -> u64 {
    if cfg!(debug_assertions) {
        debug
    } else {
        release
    }
}

#[test]
fn code() {
    harness::seeds("code", seeds(200, 50), code::run);
}

#[test]
fn code_acp() {
    harness::seeds("code_acp", seeds(60, 10), code_acp::run);
}

#[test]
fn code_browser() {
    harness::seeds("code_browser", seeds(60, 12), code_browser::run);
}

#[test]
fn code_background() {
    harness::seeds("code_background", seeds(200, 40), code_background::run);
}

#[test]
fn code_budget() {
    harness::seeds("code_budget", seeds(300, 60), code_budget::run);
}

#[test]
fn code_crash() {
    harness::seeds("code_crash", seeds(100, 20), code_crash::run);
}

#[test]
#[cfg(unix)]
fn code_ephemeral() {
    harness::seeds("code_ephemeral", seeds(60, 12), code_ephemeral::run);
}

#[test]
#[cfg(unix)]
fn code_hooks() {
    harness::seeds("code_hooks", seeds(200, 50), code_hooks::run);
}

#[test]
fn code_computer() {
    harness::seeds("code_computer", seeds(150, 25), code_computer::run);
}

#[test]
fn code_images() {
    harness::seeds("code_images", seeds(100, 12), code_images::run);
}

#[test]
fn code_cli() {
    harness::seeds("code_cli", seeds(300, 80), code_cli::run);
}

#[test]
fn gemini_traffic_proxied() {
    harness::seeds("gemini_cli", seeds(300, 80), code_cli::run_gemini);
}

#[test]
#[cfg(unix)]
fn cli_never_sees_identity() {
    harness::seeds("code_cli_identity", seeds(60, 12), code_cli_identity::run);
}

#[cfg(target_os = "linux")]
#[test]
fn sandbox_leaves_no_trace() {
    harness::seeds("code_no_trace", seeds(30, 8), code_no_trace::run);
}

#[test]
#[cfg(unix)]
fn code_identity() {
    harness::seeds("code_identity", seeds(200, 40), code_identity::run);
}

#[test]
fn code_placeholders() {
    harness::seeds("code_placeholders", seeds(200, 40), code_placeholders::run);
}

#[test]
fn code_plugins() {
    harness::seeds("code_plugins", seeds(200, 40), code_plugins::run);
}

#[test]
#[cfg(unix)]
fn code_mcp() {
    harness::seeds("code_mcp", seeds(200, 40), code_mcp::run);
}

#[test]
fn code_mentions() {
    harness::seeds("code_mentions", seeds(200, 50), code_mentions::run);
}

#[test]
fn code_privacy() {
    harness::seeds("code_privacy", seeds(200, 40), code_privacy::run);
}

#[test]
fn code_memory() {
    harness::seeds("code_memory", seeds(200, 40), code_memory::run);
}

#[test]
fn code_permissions() {
    harness::seeds("code_permissions", seeds(300, 60), code_permissions::run);
}

#[cfg(unix)]
#[test]
fn code_protected() {
    harness::seeds("code_protected", seeds(300, 60), code_protected::run);
}

#[test]
fn vault_cover() {
    harness::seeds("vault_cover", seeds(200, 40), vault_cover::run);
}

#[test]
fn duress() {
    harness::seeds("duress", seeds(200, 40), duress::run);
}

#[cfg(target_os = "linux")]
#[test]
fn killswitch() {
    harness::seeds("killswitch", seeds(300, 100), killswitch::run);
}

#[cfg(target_os = "linux")]
#[test]
fn apps() {
    harness::seeds("apps", seeds(300, 60), apps::run);
}

#[cfg(target_os = "linux")]
#[test]
fn leaks() {
    harness::seeds("leaks", seeds(2000, 400), leaks::run);
}

#[test]
fn bootstrap_dns() {
    harness::seeds("bootstrap_dns", seeds(60, 12), vpn_crypto::run_bootstrap);
}

#[test]
fn onion() {
    harness::seeds("onion", seeds(200, 30), tor::run_onion);
}

#[cfg(unix)]
#[test]
fn bridges() {
    harness::seeds("bridges", seeds(40, 10), tor::run_bridges);
}

#[test]
fn quantum() {
    harness::seeds("quantum", seeds(40, 8), vpn_crypto::run_quantum);
}

#[test]
fn code_schedule() {
    harness::seeds("code_schedule", seeds(100, 16), code_schedule::run);
}

#[test]
fn code_sessions() {
    harness::seeds("code_sessions", seeds(12, 4), code_sessions::run);
}

#[test]
fn code_subagents() {
    harness::seeds("code_subagents", seeds(300, 80), code_subagents::run);
}

#[cfg(unix)]
#[test]
fn code_worktree() {
    harness::seeds("code_worktree", seeds(40, 8), code_worktree::run);
}

#[test]
fn mailboxes() {
    harness::seeds("mailboxes", seeds(8, 2), mailboxes::run);
}

#[test]
fn flood() {
    harness::seeds("flood", seeds(6, 2), flood::run);
}

#[test]
fn groups() {
    harness::seeds("groups", seeds(6, 2), groups::run);
}

#[test]
fn share_never_direct() {
    harness::seeds("share_target", seeds(100, 20), share_target::run);
}

#[cfg(target_os = "linux")]
#[test]
fn system_vpn_counts_only_when_it_covers() {
    harness::seeds("vpn_covers", seeds(100, 20), vpn_covers::run);
}

#[test]
fn stripping() {
    harness::seeds("stripping", seeds(6, 2), stripping::run);
}

#[test]
fn rotation() {
    harness::seeds("rotation", seeds(6, 2), rotation::run);
}

#[test]
fn traffic() {
    harness::seeds("traffic", seeds(40, 8), traffic::run);
}

#[test]
fn speed() {
    harness::seeds("speed", seeds(4, 2), speed::run);
}

#[test]
fn watchers() {
    harness::seeds("watchers", seeds(4, 2), watchers::run);
}

#[test]
fn web() {
    harness::seeds("web", seeds(16, 4), web::run);
}

#[test]
#[ignore]
fn idle_speed() {
    use std::time::Duration;
    let mut run = harness::Run::new(
        "idle",
        1,
        harness::Net {
            latency: (Duration::from_millis(1), Duration::from_millis(300)),
            exits: 3,
            tick: Duration::from_secs(1),
        },
        Duration::from_secs(100_000),
    );
    run.relay(1 << 30);
    for i in 0..5 {
        run.sim.host(format!("h{i}").as_str(), || async {
            std::future::pending::<()>().await;
            Ok(())
        });
    }
    run.sim.client("c", async {
        tokio::time::sleep(Duration::from_secs(10_000)).await;
        Ok(())
    });
    let t = std::time::Instant::now();
    run.run(vec![]).unwrap();
    eprintln!("idle: {:?}", t.elapsed());
}
