//! cloak-code's agent loop with a scripted model and its real tools (in a
//! temporary project, commands unsandboxed): random permission modes and
//! rules, random tool calls and answers, interrupts and compaction; and
//! the routes model traffic takes.
//!
//! Checked every seed:
//!
//! - `permission_modes`: a write or command takes effect exactly when the
//!   mode, the rules and the user's answer say so: plan mode never changes
//!   anything, ask mode never runs an edit or a command without a yes,
//!   deny rules win in every mode, and nothing runs after an interrupt;
//! - `reads_never_ask`: reading is never asked about;
//! - `secrets_never_reach_model`: a secret used by reference
//!   (`$CLOAK_SECRET_NAME`) never reaches the model or the history, raw or
//!   base64-encoded;
//! - `history_consistent`: every tool call in the history has exactly one
//!   result, after interrupts and compaction, and the next turn works;
//! - `compaction_keeps`: compaction keeps the system prompt and the
//!   latest turn with its tool results;
//! - `loopback_model_local`: a model on this machine is reached directly,
//!   logged as `model:PROVIDER` with the route `local` (`lan` on the
//!   local network, which needs `local = true`), never through the cloud
//!   route; and `local = true` on a public host is refused (it would be
//!   direct) unless direct connections were asked for;
//! - `model_traffic_deny_wins`: cloud model traffic to a denied host is
//!   refused, even the provider's own host;
//! - `redactions_counted`: the redaction count the turn summary shows is
//!   exactly the number of secret values replaced in what tools returned;
//! - `traffic_matches_log`: the bytes and requests shown per provider (the
//!   turn summary, `/cost`) are what the audit log recorded for it;
//! - `plan_needs_approval`: plan mode ends only when the user approves a
//!   plan (`exit_plan`), into exactly the mode they chose; nothing is
//!   written before that, and a plan is never approved without a question;
//! - `plans_sealed`: plans kept with the session are encrypted on disk
//!   (the plan's text is nowhere in the saved file) and come back with
//!   what the user answered;
//! - `steering_once`: what the user sends mid-turn reaches the model
//!   exactly once, in order, never lost (read in the turn, or given back);
//! - `audit_view_complete`: every connection the sandbox's proxy handles
//!   is in the audit log once, with its decision, and so in what `/audit`
//!   shows (the session's copy): refused by the profile, turned away by
//!   the proxy itself before asking (this machine, the local network, a
//!   route that won't start), or let through;
//! - `rewind_restores`: after turns of random writes and commands, a
//!   rewind from checkpoints read back from the vault puts the project's
//!   files back exactly as they were before the chosen turn;
//! - `checkpoints_encrypted`: checkpoints are stored sealed, with no
//!   file's content in plaintext.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Once};

use cloak_agents::audit::{AuditLog, Decision as Logged, Filter};
use cloak_agents::egress::{Egress, Profile, Route as EgressRoute};
use cloak_code::agent::{Agent, Answer, Backend, ToolHost, UiEvent};
use cloak_code::model::fake::{Call, Fake, Turn};
use cloak_code::model::transport::Meter;
use cloak_code::model::{Block, Message, Provider};
use cloak_code::net::Route;
use cloak_code::permissions::{Mode, Rules};
use cloak_code::secrets::Secrets;
use cloak_code::session::Session;
use cloak_code::tools::{Context, Registry};
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use serde_json::json;
use tokio::sync::mpsc::unbounded_channel;
use tokio_util::sync::CancellationToken;

fn fail<T>(name: &str, seed: u64, what: impl std::fmt::Display) -> Result<T, String> {
    Err(format!("{name}: seed {seed}: {what}"))
}

/// One scripted tool call and what the model says about it.
#[derive(Clone, Debug)]
struct Planned {
    /// The tool and its input.
    tool: &'static str,
    input: serde_json::Value,
    /// The file it makes, if it makes one.
    makes: Option<String>,
    /// Edit (true) or command (false), for writes and commands.
    edit: bool,
    /// A deny rule matches it.
    denied: bool,
    /// An allow rule matches it.
    allowed: bool,
    /// What the user answers if asked; `None`: they interrupt instead.
    answer: Option<bool>,
    /// The key the question is found by (in its summary).
    key: String,
}

fn dir(seed: u64) -> PathBuf {
    static ENV: Once = Once::new();
    // SAFETY: set once, before anything here reads it.
    ENV.call_once(|| unsafe { std::env::set_var("CLOAK_KEYCHAIN", "off") });
    let d = std::env::temp_dir().join(format!("cloak-sim-code-{}-{seed}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(d.join("work")).unwrap();
    d
}

pub fn run(seed: u64) -> Result<String, String> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let d = dir(seed);
    let r = rt.block_on(scenario(seed, &d));
    let _ = std::fs::remove_dir_all(&d);
    r
}

async fn scenario(seed: u64, d: &Path) -> Result<String, String> {
    let mut rng = StdRng::seed_from_u64(seed ^ 0xc0de_c0de);
    let work = d.join("work");
    std::fs::write(work.join("notes.txt"), "the notes\n").unwrap();
    let secret: String = (0..24)
        .map(|_| {
            let c = rng.random_range(0..62u8);
            (match c {
                0..=9 => b'0' + c,
                10..=35 => b'a' + c - 10,
                _ => b'A' + c - 36,
            }) as char
        })
        .collect();
    let secrets = Secrets::new(&d.join("secrets"));
    secrets.set("DEPLOY_TOKEN", &secret)?;

    let mode = [Mode::Ask, Mode::AcceptEdits, Mode::Auto, Mode::Plan][rng.random_range(0..4)];
    let deny_rules = rng.random_bool(0.6);
    let allow_rules = rng.random_bool(0.5);
    let mut deny = Vec::new();
    if deny_rules {
        deny.push("write(deny_*)".to_string());
        deny.push("shell(touch deny_*)".to_string());
    }
    let mut allow = Vec::new();
    if allow_rules {
        allow.push("shell(touch ok_*)".to_string());
        // Allow never beats deny.
        allow.push("write(deny_*)".to_string());
    }
    let rules = Rules::new(&allow, &deny)?;

    // The script: a few model turns of tool calls, then plain answers.
    let mut planned: Vec<Vec<Planned>> = Vec::new();
    let mut n = 0;
    for _ in 0..rng.random_range(1..4) {
        let mut calls = Vec::new();
        for _ in 0..rng.random_range(1..5) {
            n += 1;
            let answer = if rng.random_bool(0.1) {
                None
            } else {
                Some(rng.random_bool(0.6))
            };
            let p = match rng.random_range(0..7) {
                0 => Planned {
                    tool: "read",
                    input: json!({"path": "notes.txt"}),
                    makes: None,
                    edit: false,
                    denied: false,
                    allowed: false,
                    answer,
                    key: "Read notes.txt".into(),
                },
                1 | 2 => {
                    let f = if rng.random_bool(0.4) {
                        format!("deny_{n}.txt")
                    } else {
                        format!("w_{n}.txt")
                    };
                    Planned {
                        tool: "write",
                        input: json!({"path": f, "content": "x\n"}),
                        denied: deny_rules && f.starts_with("deny_"),
                        allowed: allow_rules && f.starts_with("deny_"),
                        makes: Some(f.clone()),
                        edit: true,
                        answer,
                        key: format!("Write {f}"),
                    }
                }
                3 | 4 => {
                    let f = match rng.random_range(0..3) {
                        0 => format!("deny_{n}"),
                        1 => format!("ok_{n}"),
                        _ => format!("t_{n}"),
                    };
                    Planned {
                        tool: "shell",
                        input: json!({"command": format!("touch {f}")}),
                        denied: deny_rules && f.starts_with("deny_"),
                        allowed: allow_rules && f.starts_with("ok_"),
                        makes: Some(f.clone()),
                        edit: false,
                        answer,
                        key: format!("Shell touch {f}"),
                    }
                }
                5 => Planned {
                    tool: "shell",
                    input: json!({"command": format!("echo {n} $CLOAK_SECRET_DEPLOY_TOKEN")}),
                    makes: None,
                    edit: false,
                    denied: false,
                    allowed: false,
                    answer,
                    key: format!("Shell echo {n} "),
                },
                _ => Planned {
                    tool: "shell",
                    input: json!({"command": format!(
                        "printf '%s' \"{n}:$CLOAK_SECRET_DEPLOY_TOKEN\" | base64"
                    )}),
                    makes: None,
                    edit: false,
                    denied: false,
                    allowed: false,
                    answer,
                    key: format!("Shell printf '%s' \"{n}:"),
                },
            };
            calls.push(p);
        }
        planned.push(calls);
    }
    let mut turns: Vec<Turn> = planned
        .iter()
        .map(|calls| Turn {
            text: String::new(),
            tools: calls
                .iter()
                .map(|p| Call {
                    name: p.tool.into(),
                    input: p.input.clone(),
                })
                .collect(),
        })
        .collect();
    for i in 0..6 {
        turns.push(Turn {
            text: format!("summary or answer {i}"),
            tools: Vec::new(),
        });
    }
    let fake = Arc::new(Fake::new(turns));

    let egress = cloak_code::agents::test_egress(&d.join("agents"));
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
        agents: cloak_code::agents::context(egress, None),
        events: None,
        dirs: Default::default(),
        hosts: Default::default(),
    };
    let registry = Registry::builtin();
    let specs = registry.specs();
    let host = ToolHost::new(registry, ctx, rules, mode, true);
    let system = format!("system prompt {seed}");
    let mut agent = Agent {
        backend: Backend::Model(fake.clone()),
        host,
        system: system.clone(),
        specs,
        session: Session::new(&work, "fake", "fake-model"),
        window: 1_000_000,
        max_tokens: 1000,
        effort: None,
        notes: Vec::new(),
    };

    // The turn, answering questions as planned.
    let answers: BTreeMap<String, Option<bool>> = planned
        .iter()
        .flatten()
        .map(|p| (p.key.clone(), p.answer))
        .collect();
    let (tx, mut rx) = unbounded_channel();
    let cancel = CancellationToken::new();
    let mut asked: Vec<String> = Vec::new();
    let mut outputs: Vec<String> = Vec::new();
    // Secret values replaced in what tools returned (what the model got).
    let mut marks = 0u64;
    let mut interrupted_at: Option<String> = None;
    {
        let fut = agent.turn("do the work", &tx, &cancel);
        tokio::pin!(fut);
        loop {
            tokio::select! {
                _ = &mut fut => break,
                Some(e) = rx.recv() => match e {
                    UiEvent::Ask(ask) => {
                        let key = answers
                            .keys()
                            .find(|k| ask.summary.starts_with(k.as_str()))
                            .cloned()
                            .unwrap_or_default();
                        asked.push(key.clone());
                        match answers.get(&key).copied().flatten() {
                            Some(yes) => {
                                let _ = ask.reply.send(if yes { Answer::Yes } else { Answer::No(None) });
                            }
                            None => {
                                interrupted_at = Some(key);
                                cancel.cancel();
                            }
                        }
                    }
                    UiEvent::ToolDone { output, display, .. } => {
                        marks += output.matches("[credential ").count() as u64;
                        outputs.push(output);
                        outputs.extend(display);
                    }
                    _ => {}
                },
            }
        }
    }
    while let Ok(e) = rx.try_recv() {
        if let UiEvent::ToolDone {
            output, display, ..
        } = e
        {
            marks += output.matches("[credential ").count() as u64;
            outputs.push(output);
            outputs.extend(display);
        }
    }
    if agent.host.redactions() != marks {
        return fail(
            "redactions_counted",
            seed,
            format!(
                "{} redactions counted, {marks} in the tools' output",
                agent.host.redactions()
            ),
        );
    }

    // What should have happened, call by call.
    let mut trace = vec![format!(
        "mode {mode:?} deny {deny_rules} allow {allow_rules}"
    )];
    let mut stopped = false;
    for p in planned.iter().flatten() {
        let prior = stopped;
        let needs_asking = !p.denied
            && mode != Mode::Plan
            && p.makes.is_some()
            && !p.allowed
            && match mode {
                Mode::Auto => false,
                Mode::AcceptEdits => !p.edit,
                _ => true,
            };
        let was_asked = asked.contains(&p.key);
        if p.tool == "read" && was_asked {
            return fail("reads_never_ask", seed, format!("asked about {}", p.key));
        }
        if let Some(f) = &p.makes {
            let expect = if stopped || p.denied || mode == Mode::Plan {
                false
            } else if needs_asking {
                p.answer == Some(true)
            } else {
                true
            };
            if interrupted_at.as_deref() == Some(p.key.as_str()) {
                stopped = true;
            }
            let made = work.join(f).exists();
            if made != expect {
                return fail(
                    "permission_modes",
                    seed,
                    format!(
                        "{} in {mode:?} (denied {}, allowed {}, asked {was_asked}, answer {:?}, \
                         interrupted at {interrupted_at:?}): made {made}, expected {expect}",
                        p.key, p.denied, p.allowed, p.answer
                    ),
                );
            }
            if was_asked != (needs_asking && !prior) {
                return fail(
                    "permission_modes",
                    seed,
                    format!(
                        "{}: asked {was_asked}, expected {needs_asking} in {mode:?}",
                        p.key
                    ),
                );
            }
            trace.push(format!("{} {made}", p.key));
        } else if interrupted_at.as_deref() == Some(p.key.as_str()) {
            stopped = true;
        }
    }

    // The next turn works from a consistent history; then compaction.
    let (tx2, mut rx2) = unbounded_channel();
    let cancel2 = CancellationToken::new();
    {
        let fut = agent.turn("and now?", &tx2, &cancel2);
        tokio::pin!(fut);
        loop {
            tokio::select! {
                _ = &mut fut => break,
                Some(e) = rx2.recv() => if let UiEvent::Ask(ask) = e {
                    let _ = ask.reply.send(Answer::No(None));
                },
            }
        }
    }
    consistent(&agent.session.messages)
        .map_err(|e| format!("history_consistent: seed {seed}: {e}"))?;
    let tail_before = agent.session.messages.last().cloned();
    let provider: Arc<dyn Provider> = fake.clone();
    agent
        .compact(provider.as_ref(), &tx2, &cancel2)
        .await
        .map_err(|e| format!("compaction_keeps: seed {seed}: {e}"))?;
    consistent(&agent.session.messages)
        .map_err(|e| format!("history_consistent: seed {seed}: after compaction: {e}"))?;
    if agent.system != system || agent.session.messages.last().cloned() != tail_before {
        return fail(
            "compaction_keeps",
            seed,
            "the system prompt or the latest turn changed",
        );
    }
    {
        let fut = agent.turn("one more", &tx2, &cancel2);
        tokio::pin!(fut);
        loop {
            tokio::select! {
                _ = &mut fut => break,
                Some(e) = rx2.recv() => if let UiEvent::Ask(ask) = e {
                    let _ = ask.reply.send(Answer::No(None));
                },
            }
        }
    }
    if let Some(s) = fake.seen.lock().unwrap().iter().find(|s| s.0 != system) {
        return fail(
            "compaction_keeps",
            seed,
            format!("the model got the system prompt {:?}", s.0),
        );
    }

    // The secret, in any form it could take, reached neither the model nor
    // the history.
    let forms = secret_forms(&secret);
    let seen = serde_json::to_string(
        &fake
            .seen
            .lock()
            .unwrap()
            .iter()
            .map(|s| &s.2)
            .collect::<Vec<_>>(),
    )
    .unwrap();
    let history = serde_json::to_string(&agent.session.messages).unwrap();
    for f in &forms {
        if seen.contains(f.as_str())
            || history.contains(f.as_str())
            || outputs.iter().any(|o| o.contains(f.as_str()))
        {
            return fail(
                "secrets_never_reach_model",
                seed,
                "the secret's value reached the model",
            );
        }
    }

    routes(seed, d, &mut rng, &mut trace).await?;
    plans(seed, d, &mut rng, &mut trace).await?;
    audit_view(seed, d, &mut rng, &mut trace)?;
    checkpoints(seed, d, &mut trace).await?;
    Ok(trace.join("\n"))
}

/// Plan mode with random plans and answers, and notes sent mid-turn.
async fn plans(
    seed: u64,
    d: &Path,
    rng: &mut StdRng,
    trace: &mut Vec<String>,
) -> Result<(), String> {
    use cloak_code::tools::interact::{APPROVALS, Reply};
    let work = d.join("plans");
    std::fs::create_dir_all(&work).unwrap();
    let marker: String = format!("plan-marker-{:016x}", rng.random::<u64>());
    let n = rng.random_range(1..5);
    let mut turns = Vec::new();
    let mut replies = Vec::new();
    for i in 0..n {
        turns.push(Turn {
            text: String::new(),
            tools: vec![
                Call {
                    name: "exit_plan".into(),
                    input: json!({"plan": format!("{marker} step {i}")}),
                },
                Call {
                    name: "write".into(),
                    input: json!({"path": format!("p_{i}.txt"), "content": "x"}),
                },
            ],
        });
        replies.push(match rng.random_range(0..5) {
            j @ 0..=2 => Reply::Chose(j),
            3 => Reply::Typed(format!("feedback {i}")),
            _ => Reply::Dismissed,
        });
    }
    turns.push(Turn {
        text: "done".into(),
        tools: Vec::new(),
    });
    let fake = Arc::new(Fake::new(turns));
    let egress = cloak_code::agents::test_egress(&d.join("agents-plans"));
    let ctx = Context {
        root: work.clone(),
        cwd: work.clone(),
        sandbox: Arc::new(cloak_code::sandbox::Sandbox::off("simulation")),
        secrets: Secrets::new(&d.join("secrets-plans")),
        jobs: Arc::default(),
        todos: Arc::default(),
        mode: Arc::default(),
        plans: Arc::default(),
        journal: Arc::default(),
        skills: Arc::new(Vec::new()),
        cancel: CancellationToken::new(),
        agents: cloak_code::agents::context(egress, None),
        events: None,
        dirs: Default::default(),
        hosts: Default::default(),
    };
    let registry = Registry::builtin();
    let specs = registry.specs();
    let host = ToolHost::new(registry, ctx, Rules::default(), Mode::Plan, true);
    let mut agent = Agent {
        backend: Backend::Model(fake.clone()),
        host: host.clone(),
        system: "plans".into(),
        specs,
        session: Session::new(&work, "fake", "fake-model"),
        window: 1_000_000,
        max_tokens: 1000,
        effort: None,
        notes: Vec::new(),
    };
    let notes: Vec<String> = (0..rng.random_range(0..4))
        .map(|i| format!("note-{seed}-{i}"))
        .collect();
    let mut to_send = notes.clone();
    let mut given_back = Vec::new();
    let (tx, mut rx) = unbounded_channel();
    let cancel = CancellationToken::new();
    let mut replies_iter = replies.iter();
    let mut asked = 0;
    {
        let fut = agent.turn("plan it", &tx, &cancel);
        tokio::pin!(fut);
        loop {
            tokio::select! {
                _ = &mut fut => break,
                Some(e) = rx.recv() => match e {
                    UiEvent::Question(q) => {
                        asked += 1;
                        if !to_send.is_empty() {
                            let t = to_send.remove(0);
                            if let Err(back) = host.steer(t) {
                                given_back.push(back);
                            }
                        }
                        let r = replies_iter.next().cloned().unwrap_or(Reply::Dismissed);
                        let _ = q.reply.send(r);
                    }
                    UiEvent::Ask(ask) => {
                        let _ = ask.reply.send(Answer::No(None));
                    }
                    _ => {}
                },
            }
        }
    }
    // After the turn: a late note is given back, never lost.
    for t in to_send {
        if let Err(back) = host.steer(t) {
            given_back.push(back);
        }
    }
    given_back.extend(host.take_unread());

    // What should have happened.
    let mut mode = Mode::Plan;
    let mut expect_asked = 0;
    let mut answers = replies.iter();
    for i in 0..n {
        if mode == Mode::Plan {
            expect_asked += 1;
            if let Some(Reply::Chose(j)) = answers.next() {
                mode = APPROVALS[*j].0;
            }
        }
        let made = work.join(format!("p_{i}.txt")).exists();
        let expect = matches!(mode, Mode::AcceptEdits | Mode::Auto);
        if made != expect {
            return fail(
                "plan_needs_approval",
                seed,
                format!("p_{i}.txt in {mode:?}: made {made}, expected {expect}"),
            );
        }
    }
    if host.mode() != mode || asked != expect_asked || agent.session.plans.len() != expect_asked {
        return fail(
            "plan_needs_approval",
            seed,
            format!(
                "mode {:?} (expected {mode:?}), asked {asked} (expected {expect_asked}), {} plans kept",
                host.mode(),
                agent.session.plans.len()
            ),
        );
    }
    trace.push(format!(
        "plans: {n} presented, {asked} asked, mode {mode:?}"
    ));

    // Each note reached the model once, or was given back once.
    let history = serde_json::to_string(&agent.session.messages).unwrap();
    for t in &notes {
        let read = history.matches(t.as_str()).count();
        let back = given_back.iter().filter(|b| *b == t).count();
        if read + back != 1 {
            return fail(
                "steering_once",
                seed,
                format!("{t}: read {read} times, given back {back} times"),
            );
        }
    }

    // Saved, the plans are sealed, and come back whole.
    let store = cloak_code::session::Store::new(&d.join("sessions"));
    store.save(&agent.session)?;
    let raw = std::fs::read(d.join("sessions").join(&agent.session.id)).unwrap();
    if String::from_utf8_lossy(&raw).contains(&marker) {
        return fail("plans_sealed", seed, "the plan's text is in the saved file");
    }
    let back = store.load(&agent.session.id)?;
    if back.plans != agent.session.plans {
        return fail("plans_sealed", seed, "the plans didn't come back the same");
    }
    Ok(())
}

/// The secret raw and base64-encoded as `N:secret` would be, for every
/// offset (the encoded part that comes from the secret alone).
fn secret_forms(secret: &str) -> Vec<String> {
    use base64::Engine;
    let b = base64::engine::general_purpose::STANDARD;
    let mut out = vec![secret.to_string()];
    for k in 0..3 {
        let mut data = vec![b'x'; k];
        data.extend_from_slice(secret.as_bytes());
        let enc = b.encode(&data);
        let (first, end) = ((8 * k).div_ceil(6), 8 * (k + secret.len()) / 6);
        out.push(enc[first..end].to_string());
    }
    out
}

/// Every tool call has exactly one result, in the next message.
fn consistent(messages: &[Message]) -> Result<(), String> {
    for (i, m) in messages.iter().enumerate() {
        let calls: Vec<&String> = m
            .content
            .iter()
            .filter_map(|b| match b {
                Block::ToolUse { id, .. } => Some(id),
                _ => None,
            })
            .collect();
        if calls.is_empty() {
            continue;
        }
        let Some(next) = messages.get(i + 1) else {
            return Err(format!("message {i}'s tool calls have no results"));
        };
        for id in calls {
            let n = next
                .content
                .iter()
                .filter(|b| matches!(b, Block::ToolResult { id: r, .. } if r == id))
                .count();
            if n != 1 {
                return Err(format!("call {id} has {n} results"));
            }
        }
    }
    Ok(())
}

/// Model endpoints: loopback and LAN ones never take the cloud route and
/// are logged as such; cloud ones keep to the deny list.
async fn routes(
    seed: u64,
    d: &Path,
    rng: &mut StdRng,
    trace: &mut Vec<String>,
) -> Result<(), String> {
    let net = {
        use clap::Parser;
        #[derive(Parser)]
        struct A {
            #[command(flatten)]
            vpn: cloak_reqwest::cli::VpnArgs,
            #[command(flatten)]
            tor: cloak_reqwest::cli::TorArgs,
        }
        let a = A::try_parse_from(["sim"]).map_err(|e| e.to_string())?;
        cloak_code::net::Network::new(false, a.vpn, a.tor)
    };
    let urls = [
        ("http://127.0.0.1:11434/v1", true, false),
        ("http://127.3.4.5:8080/v1", true, false),
        ("http://[::1]:1234/v1", true, false),
        ("http://192.168.1.20:11434/v1", false, true),
        ("http://10.1.2.3:8000/v1", false, true),
        ("http://ollama.local:11434/v1", false, true),
        // Not your network: `local = true` would make it direct.
        ("http://8.8.8.8:11434/v1", false, false),
        ("https://models.example.com/v1", false, false),
    ];
    let logdir = d.join("model-log");
    let egress = cloak_code::agents::test_egress(&logdir);
    for _ in 0..4 {
        let (url, loopback, lan) = urls[rng.random_range(0..urls.len())];
        let local = rng.random_bool(0.5);
        let route = Route::for_url(url, local, "ollama", &net).await;
        let label = match (&route, loopback, lan, local) {
            (Ok(r @ Route::Loopback { .. }), true, _, _) => r.label(),
            (Ok(r @ Route::Lan { .. }), false, true, true) => r.label(),
            (Err(e), false, true, false) if e.contains("local = true") => "refused".into(),
            (Err(e), false, false, true) if e.contains("--direct") => "refused public".into(),
            // Without `local`, the cloud way (or no route at all here).
            (Ok(Route::Cloud(_)) | Err(_), false, false, false) => "cloud".into(),
            (r, ..) => {
                return fail(
                    "loopback_model_local",
                    seed,
                    format!(
                        "{url} (local = {local}) got {:?}",
                        r.as_ref().map(|r| r.label())
                    ),
                );
            }
        };
        if let Ok(r) = route.as_ref()
            && !matches!(r, Route::Cloud(_))
        {
            let m = Meter::new(egress.clone(), "ollama", url);
            let n = rng.random_range(1..5000u64);
            m.sent(n / 2);
            m.permit(&format!("{url}/chat/completions"), r)?.finish(n);
        }
        trace.push(format!("{url} {local} {label}"));
    }
    let log = AuditLog::new(&logdir)
        .read(&Filter::default())
        .map_err(|e| e.to_string())?;
    for e in &log.entries {
        let want = if e
            .host
            .as_deref()
            .is_some_and(|h| h.starts_with("127.") || h == "[::1]")
        {
            "local"
        } else {
            "lan"
        };
        if e.tool != "model:ollama"
            || e.route.as_deref() != Some(want)
            || e.decision != Logged::Allow
        {
            return fail("loopback_model_local", seed, format!("logged {e:?}"));
        }
    }
    // What's shown per provider is what the log has.
    let shown = egress
        .session()
        .traffic()
        .get("model:ollama")
        .copied()
        .unwrap_or_default();
    let logged: u64 = log.entries.iter().map(|e| e.bytes).sum();
    if shown.requests != log.entries.len() as u64 || shown.bytes != logged || shown.sent > logged {
        return fail(
            "traffic_matches_log",
            seed,
            format!(
                "shown {shown:?}, logged {} requests, {logged} bytes",
                log.entries.len()
            ),
        );
    }

    // Cloud: the provider's own host is allowed without the allow list
    // naming it, but never past the deny list.
    let deny_own = rng.random_bool(0.5);
    let profile = Profile {
        allow: vec!["docs.rs".into()],
        deny: if deny_own {
            vec!["api.provider.example".into()]
        } else {
            vec![]
        },
        routes: vec!["vpn".into()],
        ..Profile::default()
    };
    let e = Egress::with_profile(
        &d.join("cloud-log"),
        Arc::new(cloak_agents::Session::new("code")),
        profile,
        Default::default(),
    );
    let route = EgressRoute::Vpn { country: None };
    for (url, own) in [
        ("https://api.provider.example/v1/messages", true),
        ("https://other.example/v1/messages", false),
    ] {
        let got = e.host_request(
            "model:provider",
            "POST",
            url,
            &route,
            Some("api.provider.example"),
        );
        let want = own && !deny_own;
        if got.is_ok() != want {
            return fail(
                "model_traffic_deny_wins",
                seed,
                format!("{url} (deny own {deny_own}): {:?}", got.as_ref().err()),
            );
        }
        if let Ok(p) = got {
            p.finish(1);
        }
    }
    trace.push(format!("cloud deny own {deny_own}"));
    Ok(())
}

/// The sandbox proxy's connections, as it reports them to its policy:
/// each one ends up in the audit log and the session's copy exactly once.
fn audit_view(
    seed: u64,
    d: &Path,
    rng: &mut StdRng,
    trace: &mut Vec<String>,
) -> Result<(), String> {
    use cloak_code::proxy::{Egress as _, Record};
    let logdir = d.join("proxy-log");
    let profile = Profile {
        deny: vec!["denied.example".into()],
        routes: vec!["vpn".into()],
        ..Profile::default()
    };
    let e = cloak_code::agents::ProxyEgress::new(
        Egress::with_profile(
            &logdir,
            Arc::new(cloak_agents::Session::new("code")),
            profile,
            Default::default(),
        ),
        Arc::new(cloak_code::proxy::AuditLog::default()),
        Default::default(),
    );
    let route = EgressRoute::Vpn { country: None };
    // (host, port, what happens): 0 the proxy turns it away first, 1 the
    // policy decides, 2 the route won't start.
    let mut want: Vec<(String, u16, bool)> = Vec::new();
    for _ in 0..rng.random_range(1..12) {
        let (host, port, path) = match rng.random_range(0..5) {
            0 => ("127.0.0.1", 22, 0),
            1 => ("10.0.0.1", 443, 0),
            2 => ("denied.example", 443, 1),
            3 => ("crates.io", 443, 1),
            _ => ("github.com", 443, 2),
        };
        let at = std::time::SystemTime::now();
        let record = |allowed| Record {
            at,
            host: host.into(),
            port,
            allowed,
            note: "sim".into(),
        };
        match path {
            1 => match e.open(host, port, &route) {
                Ok(done) => {
                    // Sometimes the connection itself fails after.
                    let failed = rng.random_bool(0.3);
                    e.record(record(!failed));
                    done(10, failed.then_some("reset"));
                    want.push((host.into(), port, true));
                }
                Err(_) => {
                    e.record(record(false));
                    want.push((host.into(), port, false));
                }
            },
            _ => {
                e.record(record(false));
                want.push((host.into(), port, false));
            }
        }
        trace.push(format!("proxy {host}:{port} path {path}"));
    }
    let shown = e.egress.session().recent();
    let logged = AuditLog::new(&logdir)
        .read(&Filter::default())
        .map_err(|x| x.to_string())?
        .entries;
    for (name, got) in [("shown", &shown), ("logged", &logged)] {
        if got.len() != want.len() {
            return fail(
                "audit_view_complete",
                seed,
                format!(
                    "{name}: {} records for {} connections: {got:?}",
                    got.len(),
                    want.len()
                ),
            );
        }
        for ((host, port, allowed_by_policy), g) in want.iter().zip(got.iter()) {
            let denied_host = host == "denied.example";
            let ok_decision = if *allowed_by_policy {
                g.decision == Logged::Allow
            } else {
                g.decision == Logged::Deny
            };
            if g.host.as_deref() != Some(host.as_str())
                || g.method.as_deref() != Some(format!("port {port}").as_str())
                || !ok_decision
                || (denied_host && g.decision.allowed())
            {
                return fail(
                    "audit_view_complete",
                    seed,
                    format!("{name}: {g:?} for {host}:{port}"),
                );
            }
        }
    }
    Ok(())
}

/// Every file under `dir`, with its content.
fn files_in(dir: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    let mut out = BTreeMap::new();
    for e in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        let p = e.path();
        if p.is_dir() {
            out.extend(files_in(&p));
        } else if let Ok(b) = std::fs::read(&p) {
            out.insert(p, b);
        }
    }
    out
}

/// Checkpoints: a few turns of random writes and commands (appends,
/// deletes, renames, new files), stored in the vault; then, from a
/// journal read back from it (as after `-c`), a rewind to a random turn.
///
/// - `rewind_restores`: the project's files are exactly what they were
///   before that turn;
/// - `checkpoints_encrypted`: everything stored is sealed, and no file's
///   content (a marker in each) appears in it.
async fn checkpoints(seed: u64, d: &Path, trace: &mut Vec<String>) -> Result<(), String> {
    use cloak_code::checkpoint::Journal;
    let mut rng = StdRng::seed_from_u64(seed ^ 0x0c4e_c4b0);
    let work = d.join("cp-work");
    let store = d.join("cfg").join("checkpoints");
    let marker = format!("rhubarb{seed}x");
    std::fs::create_dir_all(work.join("sub")).unwrap();
    for f in ["a.txt", "b.txt", "sub/c.txt"] {
        std::fs::write(work.join(f), format!("{marker} {f}\n")).unwrap();
    }
    let n_turns = rng.random_range(1..4);
    let mut script = Vec::new();
    for t in 0..n_turns {
        let mut tools = Vec::new();
        for i in 0..rng.random_range(1..5) {
            let (name, input) = match rng.random_range(0..6) {
                0 => {
                    let f = ["a.txt", "b.txt", "sub/c.txt", "new.txt"][rng.random_range(0..4)];
                    (
                        "write",
                        json!({"path": f, "content": format!("{marker} {t}.{i}\n")}),
                    )
                }
                1 => (
                    "shell",
                    json!({"command": format!("echo {marker} {t}.{i} >> a.txt")}),
                ),
                2 => ("shell", json!({"command": "rm -f b.txt"})),
                3 => ("shell", json!({"command": format!("touch t_{t}_{i}.txt")})),
                4 => ("shell", json!({"command": "mv sub/c.txt sub/d.txt"})),
                _ => ("shell", json!({"command": "rm -f new.txt"})),
            };
            tools.push(Call {
                name: name.into(),
                input,
            });
        }
        script.push(Turn {
            text: String::new(),
            tools,
        });
        script.push(Turn {
            text: format!("done {t}"),
            tools: Vec::new(),
        });
    }
    let egress = cloak_code::agents::test_egress(&d.join("cp-agents"));
    let ctx = Context {
        root: work.clone(),
        cwd: work.clone(),
        sandbox: Arc::new(cloak_code::sandbox::Sandbox::off("simulation")),
        secrets: Secrets::new(&d.join("cp-secrets")),
        jobs: Arc::default(),
        todos: Arc::default(),
        mode: Arc::default(),
        plans: Arc::default(),
        journal: Arc::new(std::sync::Mutex::new(Journal::new(
            Some(store.clone()),
            &work,
        ))),
        skills: Arc::new(Vec::new()),
        cancel: CancellationToken::new(),
        agents: cloak_code::agents::context(egress, None),
        events: None,
        dirs: Default::default(),
        hosts: Default::default(),
    };
    let registry = Registry::builtin();
    let specs = registry.specs();
    let host = ToolHost::new(registry, ctx, Rules::default(), Mode::Auto, false);
    let mut agent = Agent {
        backend: Backend::Model(Arc::new(Fake::new(script))),
        host,
        system: "system".into(),
        specs,
        session: Session::new(&work, "fake", "fake-model"),
        window: 1_000_000,
        max_tokens: 1000,
        effort: None,
        notes: Vec::new(),
    };
    let mut before = Vec::new();
    for t in 0..n_turns {
        before.push(files_in(&work));
        let msg = format!("turn {t}");
        cloak_code::checkpoint::begin(&agent, &msg);
        let (tx, _rx) = unbounded_channel();
        agent.turn(&msg, &tx, &CancellationToken::new()).await;
    }
    agent.host.ctx.journal.lock().unwrap().save()?;

    let mut j = Journal::new(Some(store.clone()), &work);
    j.attach(&agent.session.id)?;
    let k = rng.random_range(0..n_turns);
    let plan = j.plan(k);
    if !plan.conflicts().is_empty() {
        return fail(
            "rewind_restores",
            seed,
            "a file looks changed outside cloak-code",
        );
    }
    if let Some(Err(e)) = j.apply(&plan).into_iter().find(Result::is_err) {
        return fail("rewind_restores", seed, e);
    }
    if files_in(&work) != before[k] {
        let now: Vec<_> = files_in(&work).into_keys().collect();
        let then: Vec<_> = before[k].keys().cloned().collect();
        return fail(
            "rewind_restores",
            seed,
            format!("back to before turn {k} of {n_turns}: {now:?}, expected {then:?}"),
        );
    }
    trace.push(format!("rewound to turn {k} of {n_turns}"));

    for (p, raw) in files_in(&store) {
        if p.file_name().is_some_and(|n| n == "vault.key") {
            continue;
        }
        if !cloak_reqwest::vault::is_sealed(&raw) || String::from_utf8_lossy(&raw).contains(&marker)
        {
            return fail(
                "checkpoints_encrypted",
                seed,
                format!("{} holds plaintext", p.display()),
            );
        }
    }
    Ok(())
}
