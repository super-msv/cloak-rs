//! cloak-code's sessions when the computer or cloak-code stops part way
//! through a turn (a crash, a kill, a power cut).
//!
//! Each seed saves a short "hello" session in a project, then runs a
//! whole cloak-code session there (`setup::build`, the real one) with a
//! scripted model: one turn of random steps (replies that read, write
//! and edit files, a slow model now and then). The turn is stopped dead
//! at a random point, after a random number of its messages or of any of
//! its events: the session is dropped mid-turn, with no save at the end,
//! as a crash leaves it; sometimes with half a file written beside the
//! session's, as a crash mid-write leaves. Then `-c` runs, and carries on
//! with "continue".
//!
//! Checked every seed:
//!
//! - `crash_loses_at_most_one_step`: every message of the turn that had
//!   come out before the crash (your prompt, each reply, each set of tool
//!   results) is on disk, in order: only the step in flight is lost;
//! - `continue_takes_the_last_active`: `-c` takes the session cut off,
//!   not the older one (which was started and saved later than its last
//!   whole save);
//! - `resume_is_valid`: the resumed history is one a provider takes (every
//!   tool call has its result in the next message, the model's turn
//!   last), it says it was cut off, "continue" runs on it, and after that
//!   it's whole: not cut off, its turn file gone;
//! - `steps_stay_sealed`: every session file, the turn file too, is
//!   encrypted, the prompt nowhere in plain text.

use std::path::Path;
use std::sync::Once;

use cloak_code::agent::UiEvent;
use cloak_code::model::{Block, Message, Role};
use cloak_code::session::Store;
use cloak_code::setup::{self, Options, Resume};
use rand::rngs::StdRng;
use rand::seq::IndexedRandom;
use rand::{Rng, SeedableRng};
use serde_json::json;
use tokio::sync::mpsc::unbounded_channel;
use tokio_util::sync::CancellationToken;

fn fail<T>(name: &str, seed: u64, what: impl std::fmt::Display) -> Result<T, String> {
    Err(format!("{name}: seed {seed}: {what}"))
}

pub fn run(seed: u64) -> Result<String, String> {
    static ENV: Once = Once::new();
    // SAFETY: set once, before anything here reads it.
    ENV.call_once(|| unsafe { std::env::set_var("CLOAK_KEYCHAIN", "off") });
    let d = std::env::temp_dir().join(format!("cloak-sim-crash-{}-{seed}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let r = rt.block_on(crash(seed, &d));
    drop(rt);
    let _ = std::fs::remove_dir_all(&d);
    r
}

/// The VPN and Tor options as with none given.
#[derive(clap::Parser)]
struct NetArgs {
    #[command(flatten)]
    vpn: cloak_reqwest::cli::VpnArgs,
    #[command(flatten)]
    tor: cloak_reqwest::cli::TorArgs,
}

async fn build(
    d: &Path,
    settings: &Path,
    script: &Path,
    resume: Resume,
) -> Result<setup::App, String> {
    let net = <NetArgs as clap::Parser>::parse_from(["sim"]);
    setup::build(Options {
        provider: None,
        model: None,
        effort: None,
        mode: Some(cloak_code::permissions::Mode::Auto),
        direct: false,
        vpn: net.vpn,
        tor: net.tor,
        fake_model: Some(script.to_string_lossy().into_owned()),
        no_sandbox: true,
        cwd: d.join("work"),
        interactive: false,
        resume,
        self_prefix: Vec::new(),
        fork: false,
        name: None,
        ephemeral: false,
        settings: Some(settings.to_path_buf()),
        add_dirs: Vec::new(),
        flags: Default::default(),
    })
    .await
}

/// One whole turn, its events drained.
async fn whole_turn(app: &mut setup::App, prompt: &str) {
    cloak_code::checkpoint::begin(&app.agent, prompt);
    let (tx, mut rx) = unbounded_channel();
    let cancel = CancellationToken::new();
    app.agent.turn(prompt, &tx, &cancel).await;
    drop(tx);
    while rx.try_recv().is_ok() {}
}

/// Every tool call answered in the next message, the model's turn last.
fn valid(m: &[Message]) -> Result<(), String> {
    for (i, msg) in m.iter().enumerate() {
        for (id, _, _) in msg.tool_uses() {
            let answered = m.get(i + 1).is_some_and(|n| {
                n.role == Role::User
                    && n.content
                        .iter()
                        .any(|b| matches!(b, Block::ToolResult { id: r, .. } if *r == id))
            });
            if !answered {
                return Err(format!("tool call {id} (message {i}) has no result"));
            }
        }
    }
    match m.last() {
        Some(l) if l.role == Role::Assistant => Ok(()),
        _ => Err("the history doesn't end with the model".into()),
    }
}

async fn crash(seed: u64, d: &Path) -> Result<String, String> {
    let mut rng = StdRng::seed_from_u64(seed ^ 0x6372_6173);
    let work = d.join("work");
    std::fs::create_dir_all(&work).unwrap();
    let names: Vec<String> = (0..rng.random_range(1..4))
        .map(|i| format!("f{i}.txt"))
        .collect();
    for n in &names {
        std::fs::write(work.join(n), "line one\nline two\n").unwrap();
    }
    let settings = d.join("config");
    std::fs::create_dir_all(&settings).unwrap();
    let sessions = settings.join("code/sessions");

    // An earlier short session here, saved whole.
    let hello = d.join("hello.json");
    std::fs::write(&hello, json!([{"text": "Hi."}]).to_string()).unwrap();
    {
        let mut app = build(d, &settings, &hello, Resume::New).await?;
        whole_turn(&mut app, "hello").await;
        app.save()?;
    }

    // The work: replies with calls, a slow one now and then, then an
    // answer.
    let replies = rng.random_range(1..7);
    let mut turns = Vec::new();
    for r in 0..replies {
        let calls: Vec<serde_json::Value> = (0..rng.random_range(1..4))
            .map(|_| {
                let f = names.choose(&mut rng).unwrap();
                match rng.random_range(0..3) {
                    0 => json!({"name": "read", "input": {"path": f}}),
                    1 => json!({"name": "edit", "input": {"path": f, "old_string": "line", "new_string": "LINE"}}),
                    _ => json!({"name": "write", "input": {"path": f, "content": format!("{seed} {r}\n")}}),
                }
            })
            .collect();
        turns.push(json!({"text": format!("Step {r}."), "tools": calls, "wait_ms": rng.random_range(1..4)}));
    }
    turns.push(json!({"text": "Done.", "wait_ms": rng.random_range(1..4)}));
    let script = d.join("work.json");
    std::fs::write(&script, json!(turns).to_string()).unwrap();
    // Messages after the prompt: a reply and its results each, the answer.
    let total = 2 * replies + 1;
    // Stopped after this many of them came out, or after this many events
    // of any kind (mid-tool, mid-stream).
    let by_messages = rng.random_bool(0.6);
    let stop_at = if by_messages {
        rng.random_range(0..total)
    } else {
        rng.random_range(1..6 * total)
    };
    let prompt = format!("PROMPT-{seed}: change the files");
    let mut seen: Vec<Message> = Vec::new();
    let id;
    let finished;
    {
        let mut app = build(d, &settings, &script, Resume::New).await?;
        id = app.agent.session.id.clone();
        cloak_code::checkpoint::begin(&app.agent, &prompt);
        let (tx, mut rx) = unbounded_channel();
        let cancel = CancellationToken::new();
        let mut events = 0;
        let turn = app.agent.turn(&prompt, &tx, &cancel);
        tokio::pin!(turn);
        let mut done = false;
        loop {
            tokio::select! {
                _ = &mut turn, if !done => done = true,
                e = rx.recv() => {
                    match e {
                        Some(UiEvent::Message { message }) => {
                            seen.push(message);
                            events += 1;
                        }
                        Some(_) => events += 1,
                        None => break,
                    }
                }
            }
            if done && rx.is_empty()
                || by_messages && seen.len() >= stop_at
                || !by_messages && events >= stop_at
            {
                break;
            }
        }
        finished = done;
        // The crash: the turn and the session dropped where they are,
        // nothing saved at the end.
    }
    let half = rng.random_bool(0.3);
    if half {
        // A crash mid-write: half a new file beside the session's.
        std::fs::write(
            sessions.join(format!("{id}.0123456789abcdef.tmp")),
            b"{\"id\":",
        )
        .unwrap();
    }

    // What a new process finds.
    let store = Store::new(&sessions);
    let Some(last) = store.last_in(&work) else {
        return fail("continue_takes_the_last_active", seed, "no session found");
    };
    if last.id != id {
        return fail(
            "continue_takes_the_last_active",
            seed,
            format!(
                "-c took {} (“{}”), not the one cut off",
                last.id, last.title
            ),
        );
    }
    let s = store.load(&id)?;
    if s.messages.first().is_none_or(|m| m.text() != prompt) {
        return fail(
            "crash_loses_at_most_one_step",
            seed,
            "the prompt isn't saved",
        );
    }
    for (i, m) in seen.iter().enumerate() {
        if s.messages.get(i + 1) != Some(m) {
            return fail(
                "crash_loses_at_most_one_step",
                seed,
                format!(
                    "message {} of the turn came out before the crash but isn't saved ({} of {} \
                     saved)",
                    i + 1,
                    s.messages.len().saturating_sub(1),
                    seen.len()
                ),
            );
        }
    }
    if !finished && s.cut_off().is_none() {
        return fail(
            "resume_is_valid",
            seed,
            "a turn cut off doesn't show as one",
        );
    }
    // Sealed, all of it: the sessions, their turn files, the index (not
    // the half-written file, nor the vault's own key file, here with no
    // keychain).
    let mut sealed = 0;
    for e in std::fs::read_dir(&sessions).unwrap().flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        if name.ends_with(".tmp") || name.starts_with("vault") {
            continue;
        }
        sealed += 1;
        let raw = std::fs::read(e.path()).unwrap();
        if !cloak_reqwest::vault::is_sealed(&raw)
            || raw.windows(prompt.len()).any(|w| w == prompt.as_bytes())
        {
            return fail("steps_stay_sealed", seed, format!("{name} isn't encrypted"));
        }
    }
    if sealed < 3 {
        return fail(
            "steps_stay_sealed",
            seed,
            "the sessions weren't there to check",
        );
    }

    // `-c`, then "continue".
    let next = d.join("next.json");
    std::fs::write(&next, json!([{"text": "Carrying on."}]).to_string()).unwrap();
    let mut app = build(d, &settings, &next, Resume::Last).await?;
    if app.agent.session.id != id {
        return fail("continue_takes_the_last_active", seed, "-c took another");
    }
    if !finished && app.agent.session.cut.is_none() {
        return fail("resume_is_valid", seed, "-c doesn't say it was cut off");
    }
    valid(&app.agent.session.messages).map_err(|e| format!("resume_is_valid: seed {seed}: {e}"))?;
    whole_turn(&mut app, "continue").await;
    app.save()?;
    drop(app);
    let s = Store::new(&sessions).load(&id)?;
    valid(&s.messages).map_err(|e| format!("resume_is_valid: seed {seed}: after continue: {e}"))?;
    if s.cut_off().is_some() || s.messages.last().is_none_or(|m| m.text() != "Carrying on.") {
        return fail("resume_is_valid", seed, "\"continue\" didn't end whole");
    }
    if sessions.join(format!("{id}.turn")).exists() {
        return fail("resume_is_valid", seed, "the turn file is still there");
    }
    Ok(format!(
        "{replies} replies, stopped after {stop_at} {}, finished {finished}, half a file {half}",
        if by_messages { "messages" } else { "events" }
    ))
}
