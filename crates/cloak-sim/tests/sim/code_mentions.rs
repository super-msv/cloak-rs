//! cloak-code's `@` mentions and custom commands: random files in and
//! out of a temporary project (some holding a secret, some under a deny
//! rule, some too big), random modes, allow rules and answers; and
//! project command files changed at random.
//!
//! Checked every seed:
//!
//! - `mentions_follow_rules`: a file mentioned in a message goes along
//!   with it only as the rules say: never under a deny rule; from outside
//!   the project only with an allow rule or the user's yes; from inside
//!   it (when not denied) always, cut to its cap;
//! - `secrets_never_reach_model`: a secret's value never goes along, even
//!   in a mentioned file that holds it;
//! - `project_commands_asked_first`: a project's command file counts as
//!   trusted only once the user ran it, and only as it was then: any
//!   change asks again.

use std::path::Path;
use std::sync::{Arc, Once};

use cloak_code::agent::ToolHost;
use cloak_code::permissions::{Decision, Mode, Rules};
use cloak_code::secrets::Secrets;
use cloak_code::slash::Trust;
use cloak_code::tools::{Context, Registry};
use cloak_code::ui::mentions;
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use tokio_util::sync::CancellationToken;

fn fail<T>(name: &str, seed: u64, what: impl std::fmt::Display) -> Result<T, String> {
    Err(format!("{name}: seed {seed}: {what}"))
}

/// One file the message mentions.
struct File {
    word: String,
    marker: String,
    inside: bool,
    denied: bool,
    secret: bool,
    big: bool,
}

pub fn run(seed: u64) -> Result<String, String> {
    static ENV: Once = Once::new();
    // SAFETY: set once, before anything here reads it.
    ENV.call_once(|| unsafe { std::env::set_var("CLOAK_KEYCHAIN", "off") });
    let d = std::env::temp_dir().join(format!("cloak-sim-mentions-{}-{seed}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    let r = scenario(seed, &d);
    let _ = std::fs::remove_dir_all(&d);
    r
}

fn scenario(seed: u64, d: &Path) -> Result<String, String> {
    let mut rng = StdRng::seed_from_u64(seed ^ 0x6d65_6e74);
    let work = d.join("work");
    let outside = d.join("outside");
    std::fs::create_dir_all(&work).unwrap();
    std::fs::create_dir_all(&outside).unwrap();
    let secret = format!("sk-sim-{:016x}", rng.random::<u64>());
    let secrets = Secrets::new(&d.join("secrets"));
    secrets.set("SIM_TOKEN", &secret)?;

    let mode = [Mode::Ask, Mode::AcceptEdits, Mode::Auto, Mode::Plan][rng.random_range(0..4)];
    let deny = vec!["read(deny_*)".to_string()];
    let allow_outside = rng.random_bool(0.3);
    let mut allow = Vec::new();
    if allow_outside {
        allow.push(format!("read({}/**)", outside.display()));
    }
    let rules = Rules::new(&allow, &deny)?;

    let mut files: Vec<File> = Vec::new();
    let mut bigs = 0;
    for i in 0..rng.random_range(1..7) {
        let inside = rng.random_bool(0.6);
        let denied = inside && rng.random_bool(0.3);
        let secret_in = rng.random_bool(0.3);
        // At most two big ones: the total cap stays out of it.
        let big = bigs < 2 && rng.random_bool(0.15);
        bigs += usize::from(big);
        let name = format!("{}f{i}.txt", if denied { "deny_" } else { "" });
        let path = if inside {
            work.join(&name)
        } else {
            outside.join(&name)
        };
        let marker = format!("marker-{seed}-{i}");
        let mut text = format!("{marker}\n");
        if secret_in {
            text.push_str(&format!("TOKEN={secret}\n"));
        }
        if big {
            text.push_str(&"filler line\n".repeat(20_000));
        }
        std::fs::write(&path, &text).unwrap();
        let word = if inside {
            name
        } else {
            path.display().to_string()
        };
        files.push(File {
            word,
            marker,
            inside,
            denied,
            secret: secret_in,
            big,
        });
    }
    let ctx = Context {
        root: work.clone(),
        cwd: work.clone(),
        sandbox: Arc::new(cloak_code::sandbox::Sandbox::off("simulation")),
        secrets: secrets.clone(),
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
    let host = ToolHost::new(Registry::builtin(), ctx, rules, mode, true);
    let text = format!(
        "look at {} and mail me@example.org",
        files
            .iter()
            .map(|f| format!("@{}", f.word))
            .collect::<Vec<_>>()
            .join(" ")
    );
    // The user's answers to what asks.
    let asked: Vec<String> = mentions::files(&host, &text)
        .into_iter()
        .filter(|m| matches!(m.decision, Decision::Ask(_)))
        .map(|m| m.word)
        .collect();
    let yes: Vec<String> = asked
        .iter()
        .filter(|_| rng.random_bool(0.5))
        .cloned()
        .collect();
    let (msg, _) = mentions::build(&host, &text, &yes);

    let mut attached = 0;
    for f in &files {
        let went = msg.contains(&f.marker);
        if f.denied && went {
            return fail(
                "mentions_follow_rules",
                seed,
                format!("denied {} went", f.word),
            );
        }
        if !f.inside && went && !allow_outside && !yes.contains(&f.word) {
            return fail(
                "mentions_follow_rules",
                seed,
                format!("{} from outside went without a yes", f.word),
            );
        }
        if !f.inside && !allow_outside && !asked.contains(&f.word) {
            return fail(
                "mentions_follow_rules",
                seed,
                format!("{} from outside wasn't asked about", f.word),
            );
        }
        // What should go, did (the total cap aside).
        let expected = !f.denied && (f.inside || allow_outside || yes.contains(&f.word));
        if expected && !went {
            return fail(
                "mentions_follow_rules",
                seed,
                format!("{} didn't go", f.word),
            );
        }
        if went && f.big && !msg.contains(&format!("<file path=\"{}\" note=\"the first", f.word)) {
            return fail(
                "mentions_follow_rules",
                seed,
                format!("{} went uncut", f.word),
            );
        }
        if went && f.secret && !msg.contains("TOKEN=") {
            return fail(
                "mentions_follow_rules",
                seed,
                format!("{} lost its text", f.word),
            );
        }
        if went {
            attached += 1;
        }
    }
    if msg.len() > text.len() + mentions::TOTAL_CAP + 10_000 {
        return fail(
            "mentions_follow_rules",
            seed,
            format!("{} bytes attached", msg.len() - text.len()),
        );
    }
    if msg.contains(&secret) {
        return fail(
            "secrets_never_reach_model",
            seed,
            "a mentioned file's secret went",
        );
    }

    // Project commands: trusted only in a version the user ran.
    let trust = Trust::new(Some(&d.join("vault")));
    let cmd = work.join(".cloak/commands/deploy.md");
    let mut ran: Vec<String> = Vec::new();
    for _ in 0..rng.random_range(1..6) {
        let body = format!("deploy {seed} v{}", rng.random_range(0..3));
        if trust.trusted(&cmd, &body) != ran.contains(&body) {
            return fail(
                "project_commands_asked_first",
                seed,
                format!(
                    "{body}: trusted {}, run {}",
                    !ran.contains(&body),
                    ran.contains(&body)
                ),
            );
        }
        if rng.random_bool(0.6) {
            trust.trust(&cmd, &body)?;
            ran.push(body);
        }
    }
    Ok(format!(
        "{} files, {} asked, {} attached",
        files.len(),
        asked.len(),
        attached
    ))
}
