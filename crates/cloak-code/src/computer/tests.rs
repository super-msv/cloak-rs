use super::*;
use crate::model::Role;
use crate::tools::testing::context;
use cloak_computer::{FakeScreen, Input};
use serde_json::json;

pub(crate) fn network() -> Arc<Network> {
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

pub(crate) fn over_fake(mode: Mode) -> (Arc<Computers>, Arc<FakeScreen>) {
    let screen = Arc::new(FakeScreen::new(1280, 800).with_text("A button: OK"));
    let settings = Settings {
        mode,
        live_view: false,
        ..Settings::default()
    };
    let c = Computers::with_screen(settings, network(), screen.clone());
    (c, screen)
}

#[tokio::test]
async fn a_screenshot_is_an_image_and_untrusted() {
    let dir = tempfile::tempdir().unwrap();
    let (c, _) = over_fake(Mode::Sandbox);
    let tool = ComputerTool(c);
    let out = tool
        .run(json!({"action": "screenshot"}), &context(dir.path()))
        .await;
    assert!(!out.is_error, "{}", out.content);
    assert!(out.untrusted);
    assert_eq!(out.images.len(), 1);
    assert!(out.images[0].name.starts_with(SCREENSHOT));
    assert_eq!((out.images[0].width, out.images[0].height), (1280, 800));
}

#[tokio::test]
async fn a_click_moves_and_presses() {
    let dir = tempfile::tempdir().unwrap();
    let (c, screen) = over_fake(Mode::Sandbox);
    let tool = ComputerTool(c);
    let out = tool
        .run(
            json!({"action": "left_click", "coordinate": [100, 200]}),
            &context(dir.path()),
        )
        .await;
    assert!(!out.is_error, "{}", out.content);
    let inputs = screen.inputs();
    assert!(
        inputs
            .iter()
            .any(|i| matches!(i, Input::Move(p) if p.x == 100 && p.y == 200)),
        "{inputs:?}"
    );
    assert!(inputs.iter().any(|i| matches!(i, Input::Press(_))));
    // Bad input: an error, nothing sent.
    screen.clear();
    let out = tool
        .run(json!({"action": "fly"}), &context(dir.path()))
        .await;
    assert!(out.is_error);
    assert!(screen.inputs().is_empty());
}

#[tokio::test]
async fn describe_gives_text() {
    let dir = tempfile::tempdir().unwrap();
    let (c, _) = over_fake(Mode::Sandbox);
    let out = ComputerTool(c)
        .run(json!({"action": "describe"}), &context(dir.path()))
        .await;
    assert!(out.content.contains("A button: OK"), "{}", out.content);
    assert!(out.untrusted);
}

#[tokio::test]
async fn a_pause_holds_the_model() {
    let dir = tempfile::tempdir().unwrap();
    let (c, screen) = over_fake(Mode::Sandbox);
    let control = c.control().unwrap();
    control.pause("you");
    let tool = ComputerTool(c);
    let ctx = context(dir.path());
    let run = tool.run(json!({"action": "key", "text": "a"}), &ctx);
    let timed = tokio::time::timeout(std::time::Duration::from_millis(200), run).await;
    assert!(timed.is_err(), "it ran while paused");
    assert!(screen.inputs().is_empty());
    control.resume();
    let out = tool
        .run(json!({"action": "key", "text": "Return"}), &ctx)
        .await;
    assert!(!out.is_error, "{}", out.content);
    assert!(!screen.inputs().is_empty());
}

#[test]
fn the_real_desktop_asks_until_allowed() {
    let dir = tempfile::tempdir().unwrap();
    let ctx = context(dir.path());
    let (c, _) = over_fake(Mode::Desktop);
    let tool = ComputerTool(c.clone());
    let input = json!({"action": "screenshot"});
    let ask = tool.always_asks(&input, &ctx).unwrap();
    assert!(ask.contains("provider"), "{ask}");
    assert!(ask.contains("real_desktop"));
    // Typing there is risky (asks once the session is tainted).
    assert!(
        tool.risky(&json!({"action": "type", "text": "x"}), &ctx)
            .is_some()
    );
    assert!(tool.risky(&input, &ctx).is_none());
    // Granted: no more questions.
    c.granted.store(true, Ordering::Relaxed);
    assert!(tool.always_asks(&input, &ctx).is_none());
    // `allow`: never asks.
    let (c, _) = over_fake(Mode::Desktop);
    c.settings.lock().unwrap().real_desktop = RealDesktop::Allow;
    assert!(ComputerTool(c).always_asks(&input, &ctx).is_none());
    // The sandbox never asks.
    let (c, _) = over_fake(Mode::Sandbox);
    let tool = ComputerTool(c);
    assert!(tool.always_asks(&input, &ctx).is_none());
    assert!(
        tool.risky(&json!({"action": "type", "text": "x"}), &ctx)
            .is_none()
    );
}

#[tokio::test]
async fn never_means_never() {
    let dir = tempfile::tempdir().unwrap();
    let (c, screen) = over_fake(Mode::Desktop);
    c.settings.lock().unwrap().real_desktop = RealDesktop::Never;
    let out = ComputerTool(c)
        .run(json!({"action": "screenshot"}), &context(dir.path()))
        .await;
    assert!(
        out.is_error && out.content.contains("never"),
        "{}",
        out.content
    );
    assert!(screen.inputs().is_empty());
}

#[test]
fn the_tool_offers_itself_natively() {
    let (c, _) = over_fake(Mode::Sandbox);
    let tool = ComputerTool(c.clone());
    assert_eq!(tool.native_computer(), Some((1280, 800)));
    assert_eq!(tool.spec().name, TOOL);
    assert!(tool.spec().description.contains("1280"));
    c.settings.lock().unwrap().native = false;
    assert_eq!(tool.native_computer(), None);
}

#[test]
fn modes_by_name() {
    assert_eq!(Mode::parse("sandbox"), Some(Mode::Sandbox));
    assert_eq!(Mode::parse("Desktop"), Some(Mode::Desktop));
    assert_eq!(Mode::parse("browser"), Some(Mode::Browser));
    assert_eq!(Mode::parse("x"), None);
    assert_eq!(RealDesktop::parse("allow"), Some(RealDesktop::Allow));
}

fn shot(n: u8) -> Block {
    Block::Image {
        media_type: "image/png".into(),
        data: format!("{n}"),
        name: format!("{SCREENSHOT}.png"),
        tool: Some(format!("t{n}")),
    }
}

#[test]
fn only_the_latest_screenshots_go_again() {
    let other = Block::Image {
        media_type: "image/png".into(),
        data: "photo".into(),
        name: "photo.png".into(),
        tool: None,
    };
    let messages: Vec<Message> = (0..5)
        .map(|n| Message {
            role: Role::User,
            content: if n == 0 {
                vec![other.clone(), shot(n)]
            } else {
                vec![shot(n)]
            },
        })
        .collect();
    let trimmed = trim_screenshots(&messages, 2);
    let kept: Vec<&str> = trimmed
        .iter()
        .flat_map(|m| &m.content)
        .filter_map(|b| match b {
            Block::Image { data, .. } => Some(data.as_str()),
            _ => None,
        })
        .collect();
    assert_eq!(kept, ["photo", "3", "4"]);
    assert!(matches!(trim_screenshots(&messages, 5), Cow::Borrowed(_)));
}

#[tokio::test]
async fn typing_into_the_sandbox_goes_through_the_guard() {
    let dir = tempfile::tempdir().unwrap();
    let (c, screen) = over_fake(Mode::Sandbox);
    let out = ComputerTool(c)
        .run(
            json!({"action": "type", "text": "hello"}),
            &context(dir.path()),
        )
        .await;
    // The test egress policy refuses a direct route, so nothing is typed.
    assert!(
        out.is_error && out.content.starts_with("not typed:"),
        "{}",
        out.content
    );
    assert!(screen.inputs().is_empty());
}

#[test]
fn settings_from_code_toml() {
    use crate::config::ComputerConfig;
    let off = ComputerConfig::default();
    assert!(off.settings(None, None).unwrap().is_none());
    let s = off.settings(Some("browser"), None).unwrap().unwrap();
    assert_eq!(s.mode, Mode::Browser);
    assert_eq!(s.size, (1280, 800));
    let c: ComputerConfig = toml::from_str(
        "mode = \"desktop\"\nreal_desktop = \"allow\"\nwidth = 1024\nheight = 768\n",
    )
    .unwrap();
    let s = c.settings(None, None).unwrap().unwrap();
    assert_eq!(
        (s.mode, s.real_desktop, s.size),
        (Mode::Desktop, RealDesktop::Allow, (1024, 768))
    );
    // The flag wins, `off` too.
    assert!(c.settings(Some("off"), None).unwrap().is_none());
    let bad: ComputerConfig = toml::from_str("real_desktop = \"yes\"\nmode = \"sandbox\"").unwrap();
    assert!(bad.settings(None, None).is_err());
    let big: ComputerConfig = toml::from_str("mode = \"sandbox\"\nwidth = 5000").unwrap();
    assert!(big.settings(None, None).is_err());
    assert!(toml::from_str::<ComputerConfig>("colour = 1").is_err());
}

#[test]
fn a_providers_safety_check_asks() {
    let dir = tempfile::tempdir().unwrap();
    let (c, _) = over_fake(Mode::Sandbox);
    let input = json!({"action": "screenshot", "safety_checks": [{"id": "sc", "code": "x", "message": "odd page"}]});
    let ask = ComputerTool(c)
        .always_asks(&input, &context(dir.path()))
        .unwrap();
    assert!(ask.contains("odd page"), "{ask}");
}
