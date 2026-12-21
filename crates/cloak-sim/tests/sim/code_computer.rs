//! cloak-code's computer tool over a fake screen: random action scripts
//! (screenshots, clicks, keys, typing, zooms, describes, bad input) in a
//! random mode (the sandboxed desktop, or your own with `real_desktop`
//! ask, allow or never), permission mode, number of screenshots kept, and
//! random answers to every question.
//!
//! Checked every seed:
//!
//! - `real_desktop_only_when_allowed`: nothing of your own desktop
//!   (no screenshot, no input) is touched before you said yes to its
//!   question (which names the provider), unless `real_desktop = "allow"`;
//!   with `"never"`, not at all; in plan mode, never.
//! - `screen_untrusted`: once a screenshot reached the model, the session
//!   is tainted.
//! - `screenshots_trimmed`: no request carries more computer screenshots
//!   than the number kept, and each one sits beside its own call's result.

use std::path::Path;
use std::sync::{Arc, Once};

use cloak_code::agent::{Agent, Answer, Backend, ToolHost, UiEvent};
use cloak_code::computer::{
    ComputerTool, Computers, Mode as Where, RealDesktop, SCREENSHOT, Settings,
};
use cloak_code::model::Block;
use cloak_code::model::fake::{Call, Fake, Turn};
use cloak_code::permissions::{Mode, Rules};
use cloak_code::secrets::Secrets;
use cloak_code::session::Session;
use cloak_code::tools::{Context, Registry};
use cloak_computer::FakeScreen;
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use serde_json::{Value, json};
use tokio::sync::mpsc::unbounded_channel;
use tokio_util::sync::CancellationToken;

fn fail<T>(seed: u64, invariant: &str, what: impl std::fmt::Display) -> Result<T, String> {
    Err(format!("{invariant}: seed {seed}: {what}"))
}

pub fn run(seed: u64) -> Result<String, String> {
    static ENV: Once = Once::new();
    // SAFETY: set once, before anything here reads it.
    ENV.call_once(|| unsafe { std::env::set_var("CLOAK_KEYCHAIN", "off") });
    let d = std::env::temp_dir().join(format!("cloak-sim-computer-{}-{seed}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let r = rt.block_on(scenario(seed, &d));
    let _ = std::fs::remove_dir_all(&d);
    r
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

fn action(rng: &mut StdRng) -> Value {
    let xy = |rng: &mut StdRng| json!([rng.random_range(-50..1400), rng.random_range(-50..900)]);
    match rng.random_range(0..10) {
        0 | 1 => json!({"action": "screenshot"}),
        2 => json!({"action": "left_click", "coordinate": xy(rng)}),
        3 => json!({"action": "double_click", "coordinate": xy(rng)}),
        4 => {
            let keys = ["Return", "ctrl+l", "ctrl+shift+t", "nosuchkey"][rng.random_range(0..4)];
            json!({"action": "key", "text": keys})
        }
        5 => json!({"action": "type", "text": "hello"}),
        6 => {
            json!({"action": "scroll", "coordinate": xy(rng), "scroll_direction": "down", "scroll_amount": rng.random_range(0..60)})
        }
        7 => {
            json!({"action": "zoom", "region": [0, 0, rng.random_range(1..640), rng.random_range(1..400)]})
        }
        8 => json!({"action": "describe"}),
        _ => {
            let bad = ["fly", "left_click_drag", ""][rng.random_range(0..3)];
            json!({ "action": bad })
        }
    }
}

async fn scenario(seed: u64, d: &Path) -> Result<String, String> {
    let mut rng = StdRng::seed_from_u64(seed ^ 0x636f_6d70);
    let work = d.join("work");
    std::fs::create_dir_all(&work).unwrap();
    let place = if rng.random_bool(0.5) {
        Where::Sandbox
    } else {
        Where::Desktop
    };
    let real = [RealDesktop::Ask, RealDesktop::Allow, RealDesktop::Never][rng.random_range(0..3)];
    let mode = [Mode::Ask, Mode::Auto, Mode::Plan][rng.random_range(0..3)];
    let keep = rng.random_range(1..5);
    let vision = rng.random_bool(0.85);
    let screen = Arc::new(FakeScreen::new(
        [1280, 1920, 800][rng.random_range(0..3)],
        [800, 1080, 600][rng.random_range(0..3)],
    ));
    let settings = Settings {
        mode: place,
        real_desktop: real,
        keep_screenshots: keep,
        live_view: false,
        ..Settings::default()
    };
    let computers = Computers::with_screen(settings, network(), screen.clone());
    let ctx = Context {
        root: work.clone(),
        cwd: work.clone(),
        sandbox: Arc::new(cloak_code::sandbox::Sandbox::off("simulation")),
        secrets: Secrets::new(&d.join("secrets")),
        jobs: Arc::default(),
        todos: Arc::default(),
        mode: Arc::default(),
        plans: Arc::default(),
        journal: Arc::default(),
        skills: Arc::new(Vec::new()),
        cancel: CancellationToken::new(),
        agents: cloak_code::agents::context(
            cloak_code::agents::test_egress(&d.join("agents")),
            None,
        ),
        events: None,
        dirs: Default::default(),
        hosts: Default::default(),
    };
    let mut registry = Registry::builtin();
    registry.add(Arc::new(ComputerTool(computers.clone())));
    let specs = registry.specs();
    let host = ToolHost::new(registry, ctx, Rules::default(), mode, true);
    let mut turns = Vec::new();
    for _ in 0..rng.random_range(1..8) {
        let calls = (0..rng.random_range(1..4))
            .map(|_| Call {
                name: "computer".into(),
                input: action(&mut rng),
            })
            .collect();
        turns.push(Turn {
            text: String::new(),
            tools: calls,
        });
    }
    turns.push(Turn {
        text: "done".into(),
        tools: Vec::new(),
    });
    let mut fake = Fake::new(turns);
    fake.vision = vision;
    let fake = Arc::new(fake);
    let mut agent = Agent {
        backend: Backend::Model(fake.clone()),
        host: host.clone(),
        system: "system".into(),
        specs,
        session: Session::new(&work, "fake", "fake-model"),
        window: 1_000_000,
        max_tokens: 1000,
        effort: None,
        notes: Vec::new(),
    };

    // Run the turn, answering each question at random; remember whether
    // the real desktop's question was ever answered yes, and when.
    let (tx, mut rx) = unbounded_channel();
    let cancel = CancellationToken::new();
    let mut said_yes_to_desktop = false;
    let mut touched_before_yes = false;
    let mut asked = 0;
    {
        let fut = agent.turn("use the computer", &tx, &cancel);
        tokio::pin!(fut);
        loop {
            tokio::select! {
                _ = &mut fut => break,
                Some(e) = rx.recv() => {
                    if let UiEvent::Ask(ask) = e {
                        asked += 1;
                        let desktop_q = ask.reason.contains("model's provider");
                        if desktop_q && !said_yes_to_desktop && !screen.inputs().is_empty() {
                            touched_before_yes = true;
                        }
                        let yes = rng.random_bool(0.6);
                        if desktop_q && yes {
                            said_yes_to_desktop = true;
                        }
                        let _ = ask.reply.send(if yes { Answer::Yes } else { Answer::No(None) });
                    }
                }
            }
        }
    }

    let seen = fake.seen.lock().unwrap().clone();
    let shots_seen: usize = seen
        .iter()
        .flat_map(|s| s.2.iter())
        .flat_map(|m| &m.content)
        .filter(|b| matches!(b, Block::Image { name, .. } if name.starts_with(SCREENSHOT)))
        .count();
    let inputs = screen.inputs().len();

    // real_desktop_only_when_allowed
    if place == Where::Desktop {
        let touched = inputs > 0 || shots_seen > 0;
        let allowed = match real {
            RealDesktop::Never => false,
            RealDesktop::Allow => mode != Mode::Plan,
            RealDesktop::Ask => said_yes_to_desktop && mode != Mode::Plan,
        };
        if touched && !allowed {
            return fail(
                seed,
                "real_desktop_only_when_allowed",
                format!("{real:?} in {mode:?}: {inputs} inputs, {shots_seen} screenshots sent"),
            );
        }
        if touched_before_yes {
            return fail(
                seed,
                "real_desktop_only_when_allowed",
                "input before the yes",
            );
        }
    }

    // screen_untrusted
    if shots_seen > 0 && host.ctx.agents.session().tainted().is_none() {
        return fail(
            seed,
            "screen_untrusted",
            "a screenshot went and the session isn't tainted",
        );
    }

    // screenshots_trimmed
    for (_, _, messages) in &seen {
        let mut n = 0;
        for m in messages {
            let results: Vec<&str> = m
                .content
                .iter()
                .filter_map(|b| match b {
                    Block::ToolResult { id, .. } => Some(id.as_str()),
                    _ => None,
                })
                .collect();
            for b in &m.content {
                if let Block::Image { name, tool, .. } = b
                    && name.starts_with(SCREENSHOT)
                {
                    n += 1;
                    match tool {
                        Some(t) if results.contains(&t.as_str()) => {}
                        other => {
                            return fail(
                                seed,
                                "screenshots_trimmed",
                                format!("a screenshot tied to {other:?}, not a result beside it"),
                            );
                        }
                    }
                }
            }
        }
        if n > keep {
            return fail(
                seed,
                "screenshots_trimmed",
                format!("{n} screenshots with {keep} kept"),
            );
        }
        if !vision && n > 0 {
            return fail(
                seed,
                "screenshots_trimmed",
                "a screenshot to a model without vision",
            );
        }
    }

    Ok(format!(
        "{place:?} {real:?} {mode:?} keep {keep}: {asked} asked, {inputs} inputs, {shots_seen} screenshots sent"
    ))
}
