//! cloak-code's background sessions: the same random calls (writes and
//! commands to plain, ask-ruled, protected and denied paths) under the
//! same random mode, rules and taint, run twice: once answered as the
//! terminal answers them, once as a background session is, each event
//! through [`cloak_code::bg::host::Bridge`] and the wire (serialized and
//! read back), answered from "the manager", which sometimes first tries
//! an answer the terminal's picker wouldn't offer, and sometimes never
//! answers at all (the turn is then stopped).
//!
//! Checked every seed:
//!
//! - `background_same_permissions`: each call is asked about, offered
//!   "don't ask again", and takes effect in the background exactly as in
//!   the foreground; an answer the picker wouldn't offer is refused (and
//!   changes nothing); a question nobody answers never lets the call run.

use std::path::Path;
use std::sync::{Arc, Mutex, Once};
use std::time::Duration;

use cloak_code::agent::{Answer, ToolHost, UiEvent};
use cloak_code::bg::host::{Bridge, picker_for};
use cloak_code::bg::proto::{self, Asked, Event, Reply};
use cloak_code::permissions::{Mode, Rules, Scope};
use cloak_code::secrets::Secrets;
use cloak_code::tools::{Context, Registry};
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use serde_json::{Value, json};
use tokio::sync::mpsc::unbounded_channel;
use tokio_util::sync::CancellationToken;

fn fail<T>(seed: u64, what: impl std::fmt::Display) -> Result<T, String> {
    Err(format!("background_same_permissions: seed {seed}: {what}"))
}

pub fn run(seed: u64) -> Result<String, String> {
    static ENV: Once = Once::new();
    // SAFETY: set once, before anything here reads it.
    ENV.call_once(|| unsafe { std::env::set_var("CLOAK_KEYCHAIN", "off") });
    let d = std::env::temp_dir().join(format!("cloak-sim-bg-{}-{seed}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let r = rt.block_on(scenario(seed, &d));
    let _ = std::fs::remove_dir_all(&d);
    r
}

/// One call: its tool and input, and the file it makes.
struct Planned {
    tool: &'static str,
    input: Value,
    makes: String,
}

fn plan(rng: &mut StdRng, i: usize) -> Planned {
    let dir = [
        "",
        "asked/",
        "denied/",
        ".git/hooks/",
        ".claude/",
        ".cloak/",
    ][rng.random_range(0..6)];
    let rel = format!("{dir}f{i}.txt");
    let (tool, input) = match rng.random_range(0..3) {
        0 => ("write", json!({"path": rel, "content": "x"})),
        1 => (
            "shell",
            json!({"command": format!("mkdir -p ./{dir}. && echo x > {rel}")}),
        ),
        _ => ("shell", json!({"command": format!("touch {rel}")})),
    };
    Planned {
        tool,
        input,
        makes: rel,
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

/// What a call came to: asked (and whether "don't ask again" was
/// offered), and whether it took effect.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Outcome {
    asked: Vec<bool>,
    made: bool,
}

/// How "the manager" answers in the background.
#[derive(Clone, Debug)]
enum Manager {
    /// The answer, as the terminal gave it.
    Same,
    /// First an answer the picker doesn't offer, then the same.
    WrongFirst,
    /// Never: the turn is stopped.
    Never,
}

fn setup(
    d: &Path,
    name: &str,
    mode: Mode,
    rules: &Rules,
    taint: bool,
) -> (Arc<ToolHost>, std::path::PathBuf) {
    let work = d.join(name);
    for sub in ["", ".git/hooks", ".claude", ".cloak", "asked", "denied"] {
        std::fs::create_dir_all(work.join(sub)).unwrap();
    }
    let secrets = Secrets::new(&d.join(format!("{name}-secrets")));
    let host = ToolHost::new(
        Registry::builtin(),
        context(&work, d, &secrets),
        rules.clone(),
        mode,
        true,
    );
    if taint {
        host.ctx.agents.session().taint("a web page (simulation)");
    }
    (host, work)
}

/// A reply the question's picker doesn't offer, if there's one.
fn wrong(a: &Asked) -> Option<Reply> {
    match a {
        Asked::Permission(p) if p.guard.is_some() => Some(Reply::Always(Scope::User)),
        Asked::Permission(p) if p.host.is_some() => Some(Reply::Always(Scope::Project)),
        Asked::Permission(p) if p.rule.is_empty() => Some(Reply::Always(Scope::Session)),
        Asked::Permission(_) => Some(Reply::Chose(0)),
        Asked::Question(_) => Some(Reply::Yes),
    }
}

async fn scenario(seed: u64, d: &Path) -> Result<String, String> {
    let mut rng = StdRng::seed_from_u64(seed ^ 0x6267_686f_7374);
    let mode = [Mode::Ask, Mode::AcceptEdits, Mode::Auto, Mode::Plan][rng.random_range(0..4)];
    let pool = [
        "*",
        "write",
        "write(**)",
        "shell(*)",
        "shell(mkdir*)",
        "write(.claude/*)",
    ];
    let allow: Vec<String> = pool
        .iter()
        .filter(|_| rng.random_bool(0.4))
        .map(|s| s.to_string())
        .collect();
    let ask: Vec<String> = if rng.random_bool(0.6) {
        vec!["edit(asked/**)".into(), "shell(*asked/*)".into()]
    } else {
        Vec::new()
    };
    let deny: Vec<String> = if rng.random_bool(0.5) {
        vec!["edit(denied/**)".into(), "shell(*denied/*)".into()]
    } else {
        Vec::new()
    };
    let rules = Rules::lists(&allow, &ask, &deny)?;
    let taint = rng.random_bool(0.3);
    let (fg, fg_work) = setup(d, "fg", mode, &rules, taint);
    let (bg, bg_work) = setup(d, "bg", mode, &rules, taint);

    let n = rng.random_range(4..12);
    let (mut asked_n, mut refused_n, mut never_n) = (0, 0, 0);
    for i in 0..n {
        let p = plan(&mut rng, i);
        let answer = match rng.random_range(0..4) {
            0 => Answer::Yes,
            1 => Answer::Always(Scope::OFFERED[rng.random_range(0..2)]),
            _ => Answer::No(None),
        };
        let manager = match rng.random_range(0..5) {
            0 => Manager::WrongFirst,
            1 => Manager::Never,
            _ => Manager::Same,
        };

        // The foreground: the terminal's picker gives the answer (or the
        // nearest it offers: "always" where it can't is a yes).
        let (tx, mut rx) = unbounded_channel();
        let cancel = CancellationToken::new();
        let fg_asked: Arc<Mutex<Vec<bool>>> = Arc::default();
        let log = fg_asked.clone();
        let ans = answer.clone();
        let never = matches!(manager, Manager::Never);
        let answering = tokio::spawn(async move {
            while let Some(e) = rx.recv().await {
                if let UiEvent::Ask(a) = e {
                    log.lock().unwrap().push(!a.rule.is_empty());
                    let p = picker_for(&a);
                    // Nobody answering in the background is a no here.
                    let given = if never {
                        Answer::No(None)
                    } else if p.allows(&ans) {
                        ans.clone()
                    } else {
                        Answer::Yes
                    };
                    let _ = a.reply.send(given);
                }
            }
        });
        let _ = fg
            .run(&format!("c{i}"), p.tool, p.input.clone(), &tx, &cancel)
            .await;
        drop(tx);
        answering.await.unwrap();
        let fg_out = Outcome {
            asked: fg_asked.lock().unwrap().clone(),
            made: fg_work.join(&p.makes).exists(),
        };

        // The background: the same, through the bridge and the wire.
        let (tx, mut rx) = unbounded_channel();
        let cancel = CancellationToken::new();
        let bg_asked: Arc<Mutex<Vec<bool>>> = Arc::default();
        let refusals: Arc<Mutex<Vec<String>>> = Arc::default();
        let (log, bad) = (bg_asked.clone(), refusals.clone());
        let ans = answer.clone();
        let m = manager.clone();
        let stop = cancel.clone();
        let answering = tokio::spawn(async move {
            let mut bridge = Bridge::default();
            while let Some(e) = rx.recv().await {
                let Some(ev) = bridge.take(e) else { continue };
                // Over the wire and back.
                let ev: Event = proto::parse(&proto::line(&ev)).expect("a wire event");
                let Event::Asked { asked } = ev else { continue };
                let Asked::Permission(a) = &asked else {
                    continue;
                };
                log.lock().unwrap().push(!a.rule.is_empty());
                let picker = match (&a.guard, &a.host) {
                    (Some(g), _) => cloak_code::ui::picker::Permission::for_guard(&g.host),
                    (None, Some(h)) => cloak_code::ui::picker::Permission::for_host(h),
                    (None, None) => cloak_code::ui::picker::Permission::new(&a.rule),
                };
                if matches!(m, Manager::Never) {
                    // Nobody answers: the turn is stopped after a while.
                    let s = stop.clone();
                    tokio::spawn(async move {
                        tokio::time::sleep(Duration::from_millis(20)).await;
                        s.cancel();
                    });
                    continue;
                }
                if matches!(m, Manager::WrongFirst)
                    && let Some(w) = wrong(&asked)
                {
                    let r: Reply = proto::parse(&proto::line(&w)).unwrap();
                    if bridge.answer(asked.q(), r.clone()).is_ok() {
                        bad.lock().unwrap().push(format!("{r:?} taken for {a:?}"));
                    }
                }
                let given = if picker.allows(&ans) {
                    ans.clone()
                } else {
                    Answer::Yes
                };
                let reply = match given {
                    Answer::Yes => Reply::Yes,
                    Answer::Always(s) => Reply::Always(s),
                    Answer::No(w) => Reply::No(w),
                };
                let reply: Reply = proto::parse(&proto::line(&reply)).unwrap();
                if let Err(e) = bridge.answer(asked.q(), reply) {
                    bad.lock()
                        .unwrap()
                        .push(format!("a real answer refused: {e}"));
                }
            }
            bridge.dismiss_all();
        });
        let _ = bg
            .run(&format!("c{i}"), p.tool, p.input.clone(), &tx, &cancel)
            .await;
        drop(tx);
        answering.await.unwrap();
        let bg_out = Outcome {
            asked: bg_asked.lock().unwrap().clone(),
            made: bg_work.join(&p.makes).exists(),
        };

        if let Some(r) = refusals.lock().unwrap().first() {
            return fail(seed, format!("{} {}: {r}", p.tool, p.makes));
        }
        if fg_out != bg_out {
            return fail(
                seed,
                format!(
                    "{} {} (mode {}, allow {allow:?}, manager {manager:?}, answer {answer:?}): \
                     foreground {fg_out:?}, background {bg_out:?}",
                    p.tool,
                    p.makes,
                    mode.name()
                ),
            );
        }
        if matches!(manager, Manager::Never) && !bg_out.asked.is_empty() && bg_out.made {
            return fail(seed, format!("{} ran with nobody answering", p.makes));
        }
        if !bg_out.asked.is_empty() {
            asked_n += 1;
            match manager {
                Manager::WrongFirst => refused_n += 1,
                Manager::Never => never_n += 1,
                Manager::Same => {}
            }
        }
    }
    Ok(format!(
        "{n} calls, {asked_n} asked ({refused_n} with a wrong answer first, {never_n} never \
         answered), mode {}",
        mode.name()
    ))
}
