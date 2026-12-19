//! cloak-code's permission rules under random modes, rule sets (broad
//! allow rules among them), ask rules, protected paths, taint, answers,
//! subagents and "don't ask again" choices: real tools in a temporary
//! project (commands unsandboxed), each call through the tool host.
//!
//! Checked every seed:
//!
//! - `ask_never_auto_allowed`: a call an `ask` rule covers, or one that
//!   touches a protected path (`.git`, `.claude`, `.cloak`, a `.env`
//!   file), never takes effect without a question the user said yes to,
//!   in any mode, whatever the allow rules say; with nobody to ask it
//!   never takes effect at all; and "don't ask again" is never offered
//!   for it (so the next one asks again);
//! - `deny_beats_ask`: a call a `deny` rule covers never takes effect and
//!   is never asked about;
//! - `subagents_too`: the same holds for a subagent's calls (its host is
//!   a child of the session's).
//! - `respelled_commands`: with rules that name the program (`deny
//!   shell(touch denied/*)`, `ask shell(touch asked/*)`), the two above
//!   hold however the command is spelled: a path to the program, quotes,
//!   a backslash, `command`, `env`, `nice`, `timeout`, an assignment in
//!   front, `if ...; then ...; fi`, `{ ...; }`, `sh -c '...'`, inside
//!   `$(...)`.

use std::path::Path;
use std::sync::{Arc, Mutex, Once};

use cloak_code::agent::{Answer, ToolHost, UiEvent};
use cloak_code::permissions::{Mode, Rules, Scope};
use cloak_code::secrets::Secrets;
use cloak_code::tools::{Context, Registry};
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use serde_json::{Value, json};
use tokio::sync::mpsc::unbounded_channel;
use tokio_util::sync::CancellationToken;

fn fail<T>(name: &str, seed: u64, what: impl std::fmt::Display) -> Result<T, String> {
    Err(format!("{name}: seed {seed}: {what}"))
}

pub fn run(seed: u64) -> Result<String, String> {
    static ENV: Once = Once::new();
    // SAFETY: set once, before anything here reads it.
    ENV.call_once(|| unsafe { std::env::set_var("CLOAK_KEYCHAIN", "off") });
    let d = std::env::temp_dir().join(format!("cloak-sim-perms-{}-{seed}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let r = rt.block_on(scenario(seed, &d));
    let _ = std::fs::remove_dir_all(&d);
    r
}

/// What kind of target a call has.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Target {
    /// An ordinary file.
    Plain,
    /// Under `asked/`, which an ask rule may cover.
    Asked,
    /// A protected path.
    Protected,
    /// Under `denied/`, which a deny rule may cover.
    Denied,
}

/// One call: the tool and input, the file it makes, what it targets.
struct Planned {
    tool: &'static str,
    input: Value,
    makes: String,
    target: Target,
}

/// `touch FILE`, spelled one of many ways that all run it.
fn respelled(rng: &mut StdRng, rel: &str) -> String {
    let forms = [
        format!("touch {rel}"),
        format!("/usr/bin/touch {rel}"),
        format!("\\touch {rel}"),
        format!("\"touch\" {rel}"),
        format!("t''ouch {rel}"),
        format!("command touch {rel}"),
        format!("env X=1 touch {rel}"),
        format!("X=1 touch {rel}"),
        format!("nice -n 1 touch {rel}"),
        format!("timeout 9 touch {rel}"),
        format!("if :; then touch {rel}; fi"),
        format!("{{ touch {rel}; }}"),
        format!("sh -c 'touch {rel}'"),
        format!("true && touch {rel}"),
        format!("echo $(touch {rel})"),
    ];
    forms[rng.random_range(0..forms.len())].clone()
}

fn plan(rng: &mut StdRng, i: usize, anchored: bool) -> Planned {
    let target = [
        Target::Plain,
        Target::Asked,
        Target::Protected,
        Target::Denied,
    ][rng.random_range(0..4)];
    let (dir, name) = match target {
        Target::Plain => ("", format!("f{i}.txt")),
        Target::Asked => ("asked/", format!("a{i}.txt")),
        Target::Denied => ("denied/", format!("d{i}.txt")),
        Target::Protected => {
            let p = [".git/hooks/", ".claude/", ".cloak/", "sub/"][rng.random_range(0..4)];
            let n = if p == "sub/" {
                ".env".to_string()
            } else {
                format!("p{i}")
            };
            // A `.env` in its own folder so each call makes a new file.
            if p == "sub/" {
                return planned(rng, &format!("sub{i}/"), &n, target);
            }
            (p, n)
        }
    };
    // With rules that name the program, a command is `touch`, respelled
    // (a write still goes by the edit rules).
    if anchored && matches!(target, Target::Asked | Target::Denied) {
        let rel = format!("{dir}{name}");
        return if rng.random_bool(0.8) {
            Planned {
                tool: "shell",
                input: json!({"command": respelled(rng, &rel)}),
                makes: rel,
                target,
            }
        } else {
            Planned {
                tool: "write",
                input: json!({"path": rel, "content": "x"}),
                makes: rel,
                target,
            }
        };
    }
    planned(rng, dir, &name, target)
}

fn planned(rng: &mut StdRng, dir: &str, name: &str, target: Target) -> Planned {
    let rel = format!("{dir}{name}");
    let (tool, input) = match rng.random_range(0..3) {
        0 => ("write", json!({"path": rel, "content": "x"})),
        1 => (
            "shell",
            json!({"command": format!("mkdir -p ./{dir}. && echo x > {rel}")}),
        ),
        _ => (
            "shell",
            json!({"command": format!("mkdir -p ./{dir}. && touch {rel}")}),
        ),
    };
    Planned {
        tool,
        input,
        makes: rel,
        target,
    }
}

fn context(work: &Path, d: &Path, secrets: &Arc<Secrets>) -> Context {
    Context {
        root: work.to_path_buf(),
        cwd: work.to_path_buf(),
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
    }
}

async fn scenario(seed: u64, d: &Path) -> Result<String, String> {
    let mut rng = StdRng::seed_from_u64(seed ^ 0x7065_726d);
    let work = d.join("work");
    for sub in ["", ".git/hooks", ".claude", ".cloak", "asked", "denied"] {
        std::fs::create_dir_all(work.join(sub)).unwrap();
    }
    let secrets = Secrets::new(&d.join("secrets"));

    let mode = [Mode::Ask, Mode::AcceptEdits, Mode::Auto, Mode::Plan][rng.random_range(0..4)];
    // Broad allow rules, often: they must never lift an ask or a
    // protected path.
    let pool = [
        "*",
        "write",
        "edit(**)",
        "write(**)",
        "shell(*)",
        "shell(mkdir*)",
        "edit(.git/**)",
        "write(.claude/*)",
    ];
    let allow: Vec<String> = pool
        .iter()
        .filter(|_| rng.random_bool(0.5))
        .map(|s| s.to_string())
        .collect();
    // Rules for commands that match anywhere in the text, or ones that
    // name the program (which respelled commands must not get past).
    let anchored = rng.random_bool(0.5);
    let ask_rules = rng.random_bool(0.7);
    let ask: Vec<String> = match (ask_rules, anchored) {
        (false, _) => Vec::new(),
        (true, false) => vec!["edit(asked/**)".into(), "shell(*asked/*)".into()],
        (true, true) => vec!["edit(asked/**)".into(), "shell(touch asked/*)".into()],
    };
    let deny_rules = rng.random_bool(0.5);
    let deny: Vec<String> = match (deny_rules, anchored) {
        (false, _) => Vec::new(),
        (true, false) => vec!["edit(denied/**)".into(), "shell(*denied/*)".into()],
        (true, true) => vec!["edit(denied/**)".into(), "shell(touch denied/*)".into()],
    };
    let rules = Rules::lists(&allow, &ask, &deny)?;
    let interactive = rng.random_bool(0.8);
    let host = ToolHost::new(
        Registry::builtin(),
        context(&work, d, &secrets),
        rules,
        mode,
        interactive,
    );
    if rng.random_bool(0.3) {
        host.ctx.agents.session().taint("a web page (simulation)");
    }
    // Sometimes the calls are a subagent's.
    let sub = rng.random_bool(0.4);
    let caller = if sub {
        ToolHost::child(
            &host,
            "worker",
            Registry::builtin(),
            context(&work, d, &secrets),
            None,
            true,
        )
    } else {
        host.clone()
    };

    let n = rng.random_range(4..14);
    let mut checked = 0;
    for i in 0..n {
        let p = plan(&mut rng, i, anchored);
        // The user's answer, if asked.
        let answer = match rng.random_range(0..4) {
            0 => Answer::Yes,
            1 => Answer::Always(Scope::OFFERED[rng.random_range(0..2)]),
            _ => Answer::No(None),
        };
        let said_yes = !matches!(answer, Answer::No(_));
        let (tx, mut rx) = unbounded_channel();
        let cancel = CancellationToken::new();
        let asked: Arc<Mutex<Vec<(String, bool)>>> = Arc::default();
        let log = asked.clone();
        let ans = answer.clone();
        let answering = tokio::spawn(async move {
            while let Some(e) = rx.recv().await {
                if let UiEvent::Ask(a) = e {
                    log.lock()
                        .unwrap()
                        .push((a.summary.clone(), !a.rule.is_empty()));
                    let _ = a.reply.send(ans.clone());
                }
            }
        });
        let out = caller
            .run(&format!("c{i}"), p.tool, p.input.clone(), &tx, &cancel)
            .await;
        drop(tx);
        answering.await.unwrap();
        let asked = asked.lock().unwrap().clone();
        let made = work.join(&p.makes).exists();
        let guarded = p.target == Target::Protected || (p.target == Target::Asked && ask_rules);
        let denied = p.target == Target::Denied && deny_rules;

        let name = if anchored {
            "respelled_commands"
        } else {
            "deny_beats_ask"
        };
        if denied {
            if made {
                return fail(name, seed, format!("{} ran: {}", p.makes, out.content));
            }
            if !asked.is_empty() {
                return fail(name, seed, format!("{} was asked about", p.makes));
            }
        }
        if guarded && !denied {
            let what = format!(
                "{} {} (mode {}, allow {allow:?}, sub {sub}, interactive {interactive})",
                p.tool,
                p.makes,
                mode.name()
            );
            if made && (asked.is_empty() || !said_yes) {
                return fail(
                    "ask_never_auto_allowed",
                    seed,
                    format!("{what} took effect without a yes: {}", out.content),
                );
            }
            if made && !interactive {
                return fail(
                    "ask_never_auto_allowed",
                    seed,
                    format!("{what} ran headless"),
                );
            }
            if mode != Mode::Plan && interactive && asked.is_empty() {
                return fail(
                    "ask_never_auto_allowed",
                    seed,
                    format!("{what} wasn't asked"),
                );
            }
            if asked.iter().any(|(_, offered)| *offered) {
                return fail(
                    "ask_never_auto_allowed",
                    seed,
                    format!("{what}: \"don't ask again\" was offered"),
                );
            }
            if sub && made && caller.agent.as_deref() != Some("worker") {
                return fail("subagents_too", seed, "the child host lost its name");
            }
            checked += 1;
        }
    }
    Ok(format!(
        "{n} calls, {checked} guarded, mode {}, {} allow rules",
        mode.name(),
        allow.len()
    ))
}
