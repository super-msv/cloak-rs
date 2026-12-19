//! cloak-code's browser tools over a fake browser
//! ([`cloak_code::browser::testing`]) that behaves as Chrome does with the
//! command line and contexts it's given, and writes down every connection
//! it makes and every one that would go around the proxy: random sites
//! (some sharing a registrable domain), pages with links within and
//! across sites, scripts and images from other hosts, forms, popups,
//! WebRTC, the browser's own preconnects, a dev server on this machine
//! (its port named, or not), random sandbox levels and system VPN states,
//! and random navigations, clicks, typing, reads, screenshots and closes.
//! Nothing leaves this machine: a gate at the proxy refuses (and notes)
//! everything beyond it.
//!
//! Checked every seed:
//!
//! - `browser_traffic_routed`: no connection goes around cloak's proxy
//!   (no direct connection, name lookup here, QUIC or WebRTC UDP), every
//!   page request is stopped for the tools' decision first, every
//!   connection is logged in with a site's credential and is in the
//!   proxy's log exactly once, a credential only ever carries one site
//!   (each site its own), nothing the browser does on its own gets past
//!   the proxy (but to where that site's pages already went), only the
//!   named port on this machine is reached, and where the sandbox can't
//!   hold its network the browser never starts without the system-wide
//!   VPN or `--direct-commands`.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use cloak_agents::egress::{Egress, Profile};
use cloak_agents::secrets::Scrubber;
use cloak_code::browser::testing::{Fake, FakePage};
use cloak_code::browser::{Browser, Settings, launch, site_of};
use cloak_code::proxy::{self, AuditLog, Route};
use cloak_code::sandbox::{Level, Net, Policy, Sandbox};
use cloak_code::tools::Context;
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_util::sync::CancellationToken;

const NAME: &str = "browser_traffic_routed";

fn fail<T>(seed: u64, what: impl std::fmt::Display) -> Result<T, String> {
    Err(format!("{NAME}: seed {seed}: {what}"))
}

pub fn run(seed: u64) -> Result<String, String> {
    let d = std::env::temp_dir().join(format!("cloak-sim-browser-{}-{seed}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(d.join("proj")).unwrap();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let r = rt.block_on(scenario(seed, &d));
    let _ = std::fs::remove_dir_all(&d);
    r
}

/// Refuses every connection beyond this machine, noting it.
#[derive(Default)]
struct Wall(Mutex<Vec<(String, String)>>);

#[async_trait::async_trait]
impl proxy::Gate for Wall {
    async fn check(&self, host: &str, port: u16, _: &Route, who: &str) -> Result<(), String> {
        self.0
            .lock()
            .unwrap()
            .push((who.to_string(), format!("{host}:{port}")));
        Err("the simulation reaches nothing".into())
    }
}

/// A server on this machine answering 200 to everything.
async fn dev_server() -> u16 {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            tokio::spawn(async move {
                let mut b = [0u8; 4096];
                let _ = s.read(&mut b).await;
                let _ = s
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .await;
            });
        }
    });
    port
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
    let a = A::try_parse_from(["sim"]).unwrap();
    cloak_code::net::Network::new(true, a.vpn, a.tor)
}

fn host_of(url: &str) -> String {
    cloak_code::permissions::url_host(url)
}

async fn scenario(seed: u64, d: &Path) -> Result<String, String> {
    let mut rng = StdRng::seed_from_u64(seed ^ 0x6272_6f77);
    let mut trace = Vec::new();

    // The web: public sites (two share example.co.uk's registrable
    // domain), and maybe a dev server here.
    let hosts = [
        "a.example",
        "www.a.example",
        "b.example.org",
        "shop.c.example.co.uk",
        "c.example.co.uk",
        "d.example",
    ];
    let dev = dev_server().await;
    let dev_named = rng.random_bool(0.6);
    let unnamed = dev_server().await;
    let mut urls: Vec<String> = Vec::new();
    for h in hosts {
        for i in 0..rng.random_range(1..3) {
            urls.push(format!("https://{h}/p{i}"));
        }
    }
    for i in 0..2 {
        urls.push(format!("http://127.0.0.1:{dev}/d{i}"));
    }
    urls.push(format!("http://localhost:{unnamed}/x"));
    let mut pages = Vec::new();
    for u in &urls {
        let mut p = FakePage {
            title: format!("T {}", u.rsplit('/').next().unwrap_or("")),
            text: format!("words on {u}"),
            ..FakePage::default()
        };
        for _ in 0..rng.random_range(0..4) {
            let to = urls[rng.random_range(0..urls.len())].clone();
            p.links.push((format!("to {to}"), to));
        }
        for _ in 0..rng.random_range(0..3) {
            let r = if rng.random_bool(0.5) {
                format!("https://cdn.example.net/{}.js", rng.random_range(0..9))
            } else {
                format!(
                    "{}/img{}.png",
                    u.trim_end_matches(char::is_alphanumeric),
                    rng.random_range(0..9)
                )
            };
            p.resources.push(r);
        }
        if rng.random_bool(0.3) {
            p.form = Some((
                "q".into(),
                format!("{}send", u.trim_end_matches(char::is_alphanumeric)),
            ));
        }
        p.popup = rng.random_bool(0.15);
        p.webrtc = rng.random_bool(0.2);
        if rng.random_bool(0.4) {
            p.preconnect
                .push(urls[rng.random_range(0..urls.len())].clone());
        }
        pages.push((u.clone(), p));
    }
    let mut fake = Fake::new(pages.iter().map(|(u, p)| (u.as_str(), p.clone())).collect());
    fake.always_render = true;

    // The session.
    let net = network();
    let wall = Arc::new(Wall::default());
    net.set_gate(wall.clone());
    let log = Arc::new(AuditLog::default());
    let vpn = rng.random_bool(0.5);
    let allowed = rng.random_bool(0.2);
    let rtdir = tempfile::tempdir().map_err(|e| e.to_string())?;
    let browser = Browser::with_launcher(
        Settings {
            local_ports: if dev_named { vec![dev] } else { vec![] },
            timeout: Duration::from_secs(10),
            ..Settings::default()
        },
        net,
        log.clone(),
        rtdir.path().to_path_buf(),
        Arc::new(fake.clone()),
    );
    let levels = [
        Level::Full,
        Level::Restricted("no namespaces".into()),
        Level::MacProfile,
        Level::Job,
        Level::Off("off".into()),
    ];
    let level = levels[rng.random_range(0..levels.len())].clone();
    let root = d.join("proj");
    // The session's decision, as at its start (setup).
    let mut sandbox = Sandbox::with_level(
        Policy::new(&root, vec![], Net::None),
        "/bin/true".into(),
        level,
    );
    let enforced = sandbox.network_enforced();
    let label = sandbox.label();
    sandbox.set_unenforced(cloak_code::sandbox::unenforced(
        enforced, vpn, allowed, &label,
    ));
    let profile = Profile {
        routes: vec!["direct".into()],
        ..cloak_code::agents::default_profile()
    };
    let egress = Egress::with_profile(
        &d.join("settings"),
        Arc::new(cloak_agents::Session::new("code")),
        profile,
        Scrubber::default(),
    );
    if rng.random_bool(0.3) {
        egress.session().taint("a web page (sim)");
    }
    let ctx = Context {
        root: root.clone(),
        cwd: root,
        sandbox: Arc::new(sandbox),
        secrets: cloak_code::secrets::Secrets::new(&d.join("secrets")),
        jobs: Arc::default(),
        todos: Arc::default(),
        mode: Arc::default(),
        plans: Arc::default(),
        journal: Arc::default(),
        skills: Arc::new(Vec::new()),
        cancel: CancellationToken::new(),
        agents: cloak_code::agents::context(egress, None),
        events: None,
        dirs: Arc::default(),
        hosts: Arc::default(),
    };
    let tools = cloak_code::tools::browser::tools(browser.clone());
    let tool = |n: &str| tools.iter().find(|t| t.spec().name == n).unwrap().clone();

    // Random actions.
    let mut refs: Vec<String> = Vec::new();
    for _ in 0..rng.random_range(4..14) {
        let pick = rng.random_range(0..10);
        let (name, input) = match pick {
            0..=3 => {
                let u = urls[rng.random_range(0..urls.len())].clone();
                ("browser_navigate", json!({"url": u}))
            }
            4..=5 if !refs.is_empty() => (
                "browser_click",
                json!({"ref": refs[rng.random_range(0..refs.len())]}),
            ),
            6 if !refs.is_empty() => (
                "browser_type",
                json!({
                    "ref": refs[rng.random_range(0..refs.len())],
                    "text": format!("w{}", rng.random_range(0..99)),
                    "submit": rng.random_bool(0.6),
                }),
            ),
            7 => ("browser_read", json!({})),
            8 => ("browser_screenshot", json!({})),
            _ => ("browser_close", json!({})),
        };
        let out = tool(name).run(input.clone(), &ctx).await;
        if !out.is_error && name != "browser_close" && name != "browser_screenshot" {
            refs = out
                .content
                .lines()
                .filter_map(|l| l.split("[ref=").nth(1))
                .filter_map(|r| r.split(']').next())
                .map(str::to_string)
                .collect();
        }
        let title = out
            .content
            .lines()
            .find_map(|l| l.strip_prefix("Title: "))
            .unwrap_or("")
            .to_string();
        trace.push(format!(
            "{name} {} -> {} {title}",
            input["url"].as_str().map(host_of).unwrap_or_default(),
            if out.is_error { "err" } else { "ok" }
        ));
        // Where its network isn't held, nothing starts without the VPN
        // or your say-so; that's said, with how to allow it.
        if name == "browser_navigate"
            && !enforced
            && !vpn
            && !allowed
            && (!out.is_error || !out.content.contains("--direct-commands"))
        {
            return fail(seed, format!("unenforced browser ran: {}", out.content));
        }
    }
    browser.close().await;
    // Let late connections settle (a popup closing, a refused preconnect).
    tokio::time::sleep(Duration::from_millis(100)).await;

    let proxy_port = match browser.proxy().await {
        Ok(p) => p.port,
        Err(e) => return fail(seed, e),
    };
    let seen = fake.seen.lock().unwrap().clone();
    if !enforced && !vpn && !allowed && !seen.launches.is_empty() {
        return fail(seed, "the browser started where its network isn't held");
    }
    if !seen.leaks.is_empty() {
        return fail(seed, format!("around the proxy: {:?}", seen.leaks));
    }
    if !seen.unpaused.is_empty() {
        return fail(
            seed,
            format!("not stopped for a decision: {:?}", seen.unpaused),
        );
    }
    for args in &seen.launches {
        for needed in launch::REQUIRED {
            if !args.iter().any(|a| a.starts_with(needed)) {
                return fail(seed, format!("started without {needed}"));
            }
        }
    }
    let mut sites_of: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut page_targets = BTreeSet::new();
    for c in &seen.conns {
        if c.proxy_port != proxy_port {
            return fail(seed, format!("{} went to port {}", c.url, c.proxy_port));
        }
        let Some(cred) = &c.credential else {
            return fail(
                seed,
                format!("{} went out without a site's credential", c.url),
            );
        };
        let top = host_of(&c.top);
        let site = if top == "127.0.0.1" || top == "localhost" {
            format!("{top} (here)")
        } else {
            site_of(&top)
        };
        sites_of.entry(cred.clone()).or_default().insert(site);
        // The browser's own connection gets through only to where that
        // site's pages already went (nothing new leaves, nothing goes
        // under another site's name).
        let key = (cred.clone(), c.target.clone());
        if c.own {
            if c.status == 200 && !page_targets.contains(&key) {
                return fail(
                    seed,
                    format!("the browser's own connection to {} got through", c.target),
                );
            }
        } else {
            page_targets.insert(key);
        }
        let here = c.target.starts_with("127.0.0.1:") || c.target.starts_with("localhost:");
        if c.status == 200 && !(here && c.target.ends_with(&format!(":{dev}")) && dev_named) {
            return fail(seed, format!("{} reached {}", c.url, c.target));
        }
    }
    for (cred, sites) in &sites_of {
        if sites.len() != 1 {
            return fail(
                seed,
                format!("one credential, several sites: {sites:?} ({cred})"),
            );
        }
    }
    let distinct: BTreeSet<_> = sites_of.values().flatten().collect();
    trace.push(format!("sites {}", distinct.len()));
    for (who, target) in wall.0.lock().unwrap().iter() {
        if who != "browser" || !page_targets.iter().any(|(_, t)| t == target) {
            return fail(seed, format!("{who} {target} reached the gate"));
        }
    }
    // The proxy's log: every connection answered (not 407), once.
    let answered = seen
        .conns
        .iter()
        .filter(|c| c.status != 407 && c.status != 0)
        .count();
    let records = log.records();
    if records.len() != answered {
        return fail(
            seed,
            format!("{answered} connections, {} in the log", records.len()),
        );
    }
    for r in &records {
        if r.allowed && r.port != dev {
            return fail(seed, format!("let through: {r:?}"));
        }
    }
    trace.push(format!("conns {}", seen.conns.len()));
    Ok(trace.join("\n"))
}
