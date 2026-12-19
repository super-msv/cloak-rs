//! cloak-code's saved sessions: `--ephemeral` sessions and `/export`.
//!
//! Each seed sets up a settings folder (sometimes with a saved session
//! and secrets already in it), then runs a whole cloak-code session
//! (`setup::build`, the real one) with `--ephemeral`: random turns of a
//! scripted model that write, edit and read project files, a subagent
//! now and then, a name, a fork, an audit record, saves, the prompt
//! history, and the end of the session. The same session is then run
//! without `--ephemeral`, as a control.
//!
//! And it exports random conversations full of planted credentials
//! (saved secrets, and the parts of Bedrock's saved AWS credentials; as
//! they are, base64, percent-encoded, inside tool input, long tool
//! output, the first message cut for the title) with each tool-output
//! option.
//!
//! Checked every seed:
//!
//! - `ephemeral_leaves_nothing`: with `--ephemeral`, no file under the
//!   settings folder is made, changed or removed (no session, checkpoints,
//!   history, audit record, vault key), however it's resumed, forked or
//!   named; without it, the session is saved (so the check means
//!   something);
//! - `export_never_unredacts`: an export never holds a credential's value,
//!   whole or a 10-character piece, nor its base64 or percent-encoded
//!   form; every `[credential NAME]` in the conversation stays as it is.

use std::path::{Path, PathBuf};
use std::sync::Once;
use std::time::SystemTime;

use cloak_code::export::{self, Tools};
use cloak_code::model::{Block, Message, Role};
use cloak_code::secrets::Secrets;
use cloak_code::session::{Session, Store};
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
    let d = std::env::temp_dir().join(format!("cloak-sim-eph-{}-{seed}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let r = rt
        .block_on(ephemeral(seed, &d))
        .and_then(|a| export_check(seed).map(|b| format!("{a}; {b}")));
    let _ = std::fs::remove_dir_all(&d);
    r
}

/// Every file under `d` with its size and time.
fn files(d: &Path) -> Vec<(PathBuf, u64, Option<SystemTime>)> {
    let mut v = Vec::new();
    for e in std::fs::read_dir(d).into_iter().flatten().flatten() {
        let p = e.path();
        if p.is_dir() {
            v.extend(files(&p));
        } else if let Ok(m) = std::fs::metadata(&p) {
            v.push((p, m.len(), m.modified().ok()));
        }
    }
    v.sort();
    v
}

/// A scripted model's turns for one message: some writes and edits, a
/// read, maybe a subagent, then an answer.
fn script(rng: &mut StdRng, turns: usize, files: &[String]) -> serde_json::Value {
    let mut out = Vec::new();
    let mut agent = Vec::new();
    for t in 0..turns {
        let mut calls = Vec::new();
        for _ in 0..rng.random_range(1..4) {
            let f = files.choose(rng).unwrap();
            calls.push(match rng.random_range(0..5) {
                0 => json!({"name": "read", "input": {"path": f}}),
                // Auto memory: kept in cloak's vault, unless ephemeral.
                4 => json!({"name": "memory_note", "input": {"text": format!("note {}", rng.random::<u32>())}}),
                1 => json!({"name": "edit", "input": {"path": f, "old_string": "line", "new_string": "LINE"}}),
                2 if t == 0 && agent.is_empty() => {
                    agent = vec![
                        json!({"text": "", "tools": [{"name": "write", "input": {"path": "by-agent.txt", "content": "agent line\n"}}]}),
                        json!({"text": "The agent wrote by-agent.txt."}),
                    ];
                    json!({"name": "task", "input": {"agent": "simhelper", "description": "write a file", "prompt": "write by-agent.txt"}})
                }
                _ => {
                    json!({"name": "write", "input": {"path": f, "content": format!("line {}\nline two\n", rng.random::<u32>())}})
                }
            });
        }
        out.push(json!({"text": "", "tools": calls}));
        out.push(json!({"text": format!("Done with turn {t}.")}));
    }
    if agent.is_empty() {
        json!(out)
    } else {
        json!({"turns": out, "agents": {"simhelper": agent}})
    }
}

struct Run {
    ephemeral: bool,
    resume: Resume,
    fork: bool,
    name: Option<String>,
    turns: usize,
    branch: bool,
}

/// One whole session, as the terminal UI or `-p` runs it.
/// The VPN and Tor options as with none given.
#[derive(clap::Parser)]
struct NetArgs {
    #[command(flatten)]
    vpn: cloak_reqwest::cli::VpnArgs,
    #[command(flatten)]
    tor: cloak_reqwest::cli::TorArgs,
}

async fn session(d: &Path, settings: &Path, script_path: &Path, r: &Run) -> Result<(), String> {
    let net = <NetArgs as clap::Parser>::parse_from(["sim"]);
    let o = Options {
        provider: None,
        model: None,
        effort: None,
        mode: Some(cloak_code::permissions::Mode::Auto),
        direct: false,
        vpn: net.vpn,
        tor: net.tor,
        fake_model: Some(script_path.to_string_lossy().into_owned()),
        no_sandbox: true,
        cwd: d.join("work"),
        interactive: false,
        resume: r.resume.clone(),
        self_prefix: Vec::new(),
        fork: r.fork,
        name: r.name.clone(),
        ephemeral: r.ephemeral,
        settings: Some(settings.to_path_buf()),
        add_dirs: Vec::new(),
        flags: Default::default(),
    };
    let mut app = setup::build(o).await?;
    for t in 0..r.turns {
        let prompt = format!("turn {t}: change the files");
        cloak_code::checkpoint::begin(&app.agent, &prompt);
        let (tx, mut rx) = unbounded_channel();
        let cancel = CancellationToken::new();
        app.agent.turn(&prompt, &tx, &cancel).await;
        drop(tx);
        while rx.try_recv().is_ok() {}
        // An egress decision, as a web tool or the proxy would log it.
        let egress = app.agent.host.ctx.agents.egress();
        let mut e = egress.entry("web_fetch", cloak_agents::audit::Decision::Allow);
        e.host = Some("example.org".into());
        egress.record(&e);
        app.save()?;
        if r.branch && t == 0 {
            app.branch(Some("a branch"))?;
        }
    }
    // "Don't ask again" for the project and for you, "always" for a host,
    // and the project's hooks approved: each kept on disk only when saved.
    // (Refusals are fine: ephemeral keeps them for the session.)
    use cloak_code::permissions::{List, Rule, Scope};
    for scope in [Scope::Project, Scope::User] {
        let rule = Rule::parse("bash(make sim)").map_err(|e| e.to_string())?;
        let _ = app.agent.host.remember(List::Allow, rule, scope);
    }
    let _ = app
        .hosts
        .allow("sim.example", cloak_code::agents::HostAnswer::Always);
    if let Some(hooks) = app.agent.host.hooks.get() {
        let untrusted: Vec<_> = hooks.untrusted().into_iter().map(|(h, _)| h).collect();
        if !untrusted.is_empty() {
            hooks.trust(&untrusted)?;
        }
    }
    // The end of a session: the prompt history, the last save.
    if let Some(h) = app.history() {
        h.save(&["turn 0".to_string()])?;
    }
    app.save()?;
    drop(app);
    Ok(())
}

async fn ephemeral(seed: u64, d: &Path) -> Result<String, String> {
    const NAME: &str = "ephemeral_leaves_nothing";
    let mut rng = StdRng::seed_from_u64(seed ^ 0x6570_6865);
    let work = d.join("work");
    std::fs::create_dir_all(work.join(".cloak/agents")).unwrap();
    std::fs::write(
        work.join(".cloak/agents/simhelper.md"),
        "---\ndescription: writes files for the simulation\n---\nWrite what you're asked.",
    )
    .unwrap();
    // Instruction files, seen for the first time (a sealed record of
    // which were seen, unless ephemeral).
    std::fs::write(work.join("AGENTS.md"), "Use tabs.\n").unwrap();
    // A project hook (never approved before), for the trust store.
    std::fs::write(
        work.join(".cloak/code.toml"),
        "[[hooks.Stop]]\ncommand = \"true\"\n",
    )
    .unwrap();
    let names: Vec<String> = (0..rng.random_range(1..4))
        .map(|i| format!("f{i}.txt"))
        .collect();
    for n in &names {
        std::fs::write(work.join(n), "line one\nline two\n").unwrap();
    }
    let settings = d.join("config");
    std::fs::create_dir_all(&settings).unwrap();

    // Sometimes there's history already: a secret, a saved session.
    let earlier = rng.random_bool(0.6);
    if rng.random_bool(0.5) {
        Secrets::new(&settings.join("code"))
            .set("SIM", &format!("sim-{:x}", rng.random::<u64>()))?;
    }
    let turns = rng.random_range(1..4);
    let spath = d.join("script.json");
    if earlier {
        let s = script(&mut rng, 1, &names);
        std::fs::write(&spath, s.to_string()).unwrap();
        session(
            d,
            &settings,
            &spath,
            &Run {
                ephemeral: false,
                resume: Resume::New,
                fork: false,
                name: None,
                turns: 1,
                branch: false,
            },
        )
        .await?;
    }
    let s = script(&mut rng, turns, &names);
    std::fs::write(&spath, s.to_string()).unwrap();
    let resume = match rng.random_range(0..3) {
        0 => Resume::New,
        1 => Resume::Last,
        _ => {
            let ids: Vec<String> = Store::new(&settings.join("code/sessions"))
                .list()
                .into_iter()
                .map(|e| e.id)
                .collect();
            match ids.first() {
                Some(id) => Resume::Id(id[..8].to_string()),
                None => Resume::New,
            }
        }
    };
    let fork = resume != Resume::New && rng.random_bool(0.5);
    let name = rng.random_bool(0.4).then(|| "named".to_string());
    let branch = rng.random_bool(0.4);
    let before = files(&settings);
    let run = Run {
        ephemeral: true,
        resume: resume.clone(),
        fork,
        name: name.clone(),
        turns,
        branch,
    };
    session(d, &settings, &spath, &run).await?;
    let after = files(&settings);
    if after != before {
        let made: Vec<_> = after.iter().filter(|f| !before.contains(f)).collect();
        let gone: Vec<_> = before.iter().filter(|f| !after.contains(f)).collect();
        return fail(
            NAME,
            seed,
            format!("the settings folder changed: made or changed {made:?}, removed {gone:?}"),
        );
    }
    // The control: the same, saved.
    let control = Run {
        ephemeral: false,
        ..run
    };
    session(d, &settings, &spath, &control).await?;
    let saved = Store::new(&settings.join("code/sessions")).list();
    if saved.is_empty() || files(&settings) == before {
        return fail(NAME, seed, "without --ephemeral, nothing was saved");
    }
    // ... including the stores the ephemeral run must have left alone.
    let now = files(&settings);
    for want in [
        "code/approvals/",
        "code/trusted-hooks",
        "code/seen-instructions",
        "code.toml",
    ] {
        if !now
            .iter()
            .any(|(f, _, _)| f.to_string_lossy().contains(want))
        {
            return fail(
                NAME,
                seed,
                format!("without --ephemeral, {want} wasn't written (the check proves nothing)"),
            );
        }
    }
    Ok(format!(
        "{} turns, earlier {earlier}, fork {fork}, branch {branch}, named {}",
        turns,
        name.is_some()
    ))
}

/// The forms of a secret an export must never hold.
fn forms(v: &str) -> Vec<String> {
    use base64::Engine;
    let pct: String = v
        .bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) {
                (b as char).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect();
    let mut out = vec![
        v.to_string(),
        base64::engine::general_purpose::STANDARD.encode(v),
    ];
    if pct != v {
        out.push(pct);
    }
    // Every 10-character piece.
    let c: Vec<char> = v.chars().collect();
    for w in c.windows(10) {
        out.push(w.iter().collect());
    }
    out
}

fn export_check(seed: u64) -> Result<String, String> {
    const NAME: &str = "export_never_unredacts";
    let mut rng = StdRng::seed_from_u64(seed ^ 0x6578_706f);
    let dir = std::env::temp_dir().join(format!("cloak-sim-exp-{}-{seed}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let secrets = Secrets::new(&dir.join("code"));
    let alphabet: Vec<char> = "ABCDEFGHJKLMNPQRSTUVWXYZ0123456789+/=%&".chars().collect();
    let mut values: Vec<(String, String)> = (0..rng.random_range(1..4))
        .map(|i| {
            let v: String = (0..rng.random_range(12..40))
                .map(|_| *alphabet.choose(&mut rng).unwrap())
                .collect();
            (format!("S{i}"), format!("K{v}"))
        })
        .collect();
    for (n, v) in &values {
        secrets.set(n, v)?;
    }
    // Bedrock's AWS credentials, saved with `login bedrock` (one JSON
    // value): each part is a credential of its own.
    if rng.random_bool(0.5) {
        let mut part = |prefix: &str, len: usize| -> String {
            let v: String = (0..len)
                .map(|_| *alphabet.choose(&mut rng).unwrap())
                .collect();
            format!("{prefix}{v}")
        };
        let aws = [
            ("AWS access key ID", part("AKIA", 16)),
            ("AWS secret access key", part("W", 39)),
            ("AWS session token", part("IQo", 60)),
        ];
        let json = serde_json::json!({
            "access_key": aws[0].1, "secret_key": aws[1].1, "session_token": aws[2].1,
        });
        secrets.set_key("bedrock", &json.to_string())?;
        values.extend(aws.into_iter().map(|(n, v)| (n.to_string(), v)));
    }
    // Loaded afresh, as /export does.
    let secrets = Secrets::new(&dir.join("code"));
    let scrub = export::scrubber(&secrets, &cloak_agents::secrets::Scrubber::default());

    let form = |rng: &mut StdRng, v: &str| -> String {
        use base64::Engine;
        match rng.random_range(0..3) {
            0 => v.to_string(),
            1 => base64::engine::general_purpose::STANDARD.encode(v),
            _ => v
                .bytes()
                .map(|b| {
                    if b.is_ascii_alphanumeric() {
                        (b as char).to_string()
                    } else {
                        format!("%{b:02X}")
                    }
                })
                .collect(),
        }
    };
    let mut s = Session::new(Path::new("/work"), "fake", "m");
    let mut markers = Vec::new();
    // The first message: a secret where the title gets cut.
    let (_, v0) = values.choose(&mut rng).unwrap();
    let pad = rng.random_range(40..64);
    s.messages
        .push(Message::user(format!("{}{v0} rest", "w".repeat(pad))));
    for i in 0..rng.random_range(2..8) {
        let (_, v) = values.choose(&mut rng).unwrap();
        let shown = form(&mut rng, v);
        let marker = format!("[credential OLD{i}]");
        markers.push(marker.clone());
        match rng.random_range(0..4) {
            0 => s
                .messages
                .push(Message::user(format!("use {shown} and {marker} now"))),
            1 => s.messages.push(Message::assistant(format!(
                "I'll use {shown}; also {marker}."
            ))),
            2 => {
                let id = format!("t{i}");
                s.messages.push(Message {
                    role: Role::Assistant,
                    content: vec![Block::ToolUse {
                        id: id.clone(),
                        name: "shell".into(),
                        input: json!({"command": format!("curl -H 'auth: {shown}' {marker}")}),
                    }],
                });
                let lines: Vec<String> = (0..rng.random_range(1..60))
                    .map(|j| {
                        if j % 7 == 3 {
                            format!("token={shown} {marker}")
                        } else {
                            format!("out {j}")
                        }
                    })
                    .collect();
                s.messages.push(Message {
                    role: Role::User,
                    content: vec![Block::ToolResult {
                        id,
                        content: lines.join("\n"),
                        is_error: rng.random_bool(0.2),
                    }],
                });
            }
            _ => s.messages.push(Message::user(format!(
                "see\n\n<file path=\"{marker}.env\">\nKEY={shown}\n</file>"
            ))),
        }
    }
    if rng.random_bool(0.3) {
        s.name = Some(format!("name with {v0} in it"));
    }
    for tools in [
        Tools::Full,
        Tools::Cut(rng.random_range(1..12)),
        Tools::Leave,
    ] {
        let md = export::markdown(&s, tools, &scrub);
        let file = export::file_name(&s, &scrub);
        for (n, v) in &values {
            for f in forms(v) {
                if md.contains(&f) || file.contains(&f) {
                    let _ = std::fs::remove_dir_all(&dir);
                    return fail(
                        NAME,
                        seed,
                        format!(
                            "{tools:?}: {n}'s value (or a form or piece of it, {f:?}) is in the export"
                        ),
                    );
                }
            }
        }
        if tools == Tools::Full {
            for m in &markers {
                if !md.contains(m.as_str()) {
                    let _ = std::fs::remove_dir_all(&dir);
                    return fail(NAME, seed, format!("{m} was lost"));
                }
            }
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
    Ok(format!(
        "{} secrets, {} messages",
        values.len(),
        s.messages.len()
    ))
}
