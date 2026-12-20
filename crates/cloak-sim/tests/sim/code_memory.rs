//! cloak-code's memory: random turns where the model saves notes and
//! values (`memory_note`, `memory_put`) with auto memory on or off, `#`
//! lines sent to each place (the project's AGENTS.md, AGENTS.local.md,
//! your AGENTS.md, cloak's encrypted memory), and `/memory` edits; then
//! the session saved.
//!
//! Checked every seed:
//!
//! - `memory_sealed`: what goes to cloak's memory (the model's saves and
//!   `#` lines sent there) never appears in plaintext in any file on
//!   disk (the vault's files are sealed; the session saved is sealed),
//!   and comes back whole through the vault;
//! - `auto_memory_off_saves_nothing`: while auto memory is off, the
//!   model's saves are refused and nothing new is stored;
//! - `hash_lands_where_asked`: a `#` line goes to the place chosen and
//!   no other: the files get it, cloak's memory doesn't (and the other
//!   way round);
//! - `memory_from_untrusted_asks`: once the session has read untrusted
//!   content (tainted at a random turn), the model's saves ask, in every
//!   mode: with nobody to answer, nothing is saved, and none of it is
//!   ever stored; what the model saved before is kept for this project
//!   only (never in the memory every project's sessions start with).

use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Once};

use cloak_agents::memory::Memory;
use cloak_code::agent::{Agent, Backend, ToolHost};
use cloak_code::memory::{NAMESPACE, Places, Target, project_namespace};
use cloak_code::model::fake::{Call, Fake, Turn};
use cloak_code::permissions::{Mode, Rules};
use cloak_code::secrets::Secrets;
use cloak_code::session::{Session, Store};
use cloak_code::tools::{Context, Registry};
use rand::rngs::StdRng;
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
    let d = std::env::temp_dir().join(format!("cloak-sim-memory-{}-{seed}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let r = rt.block_on(scenario(seed, &d));
    let _ = std::fs::remove_dir_all(&d);
    r
}

fn files_in(d: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let Ok(rd) = std::fs::read_dir(d) else {
        return out;
    };
    for e in rd.flatten() {
        let p = e.path();
        if p.is_dir() {
            out.extend(files_in(&p));
        } else {
            out.push(p);
        }
    }
    out.sort();
    out
}

async fn scenario(seed: u64, d: &Path) -> Result<String, String> {
    let mut rng = StdRng::seed_from_u64(seed ^ 0x6d65_6d6f);
    let work = d.join("work");
    let user = d.join("cfg");
    let agents_dir = d.join("agents");
    std::fs::create_dir_all(work.join(".git/info")).unwrap();
    std::fs::create_dir_all(&user).unwrap();
    let egress = cloak_code::agents::test_egress(&agents_dir);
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
        agents: cloak_code::agents::context(egress, None),
        events: None,
        dirs: Default::default(),
        hosts: Default::default(),
    };
    let vault = ctx.agents.dir().to_path_buf();
    let mut registry = Registry::builtin();
    let mem_tools = cloak_code::agents::tools(
        &[cloak_agents::tool::Group::Memory],
        Arc::new(cloak_agents::web::DefaultWebs::new()),
    );
    for t in mem_tools.tools {
        registry.add(t);
    }
    let specs = registry.specs();
    let host = ToolHost::new(registry, ctx, Rules::default(), Mode::Auto, false);

    // What should be in cloak's memory, and what must never be stored.
    let mut sealed: Vec<String> = Vec::new();
    let mut refused: Vec<String> = Vec::new();
    // `#` lines for the files: (target, marker).
    let mut in_files: Vec<(Target, String)> = Vec::new();
    let mut trace = Vec::new();
    let mut script = Vec::new();
    let mut plan: Vec<bool> = Vec::new();
    let n_turns = rng.random_range(1..5);
    // The turn from which the session has read untrusted content.
    let taint_at: Option<usize> = rng.random_bool(0.5).then(|| rng.random_range(0..n_turns));
    let mut tainted: Vec<String> = Vec::new();
    let mut model: Vec<String> = Vec::new();
    for t in 0..n_turns {
        let off = rng.random_bool(0.3);
        plan.push(off);
        let mut tools = Vec::new();
        for i in 0..rng.random_range(0..4) {
            let marker = format!("sealmark{seed}t{t}c{i}x");
            let (name, input) = if rng.random_bool(0.5) {
                ("memory_note", json!({"text": format!("note {marker}")}))
            } else {
                (
                    "memory_put",
                    json!({"key": format!("k{t}{i}"), "value": format!("value {marker}")}),
                )
            };
            if taint_at.is_some_and(|at| t >= at) {
                tainted.push(marker);
            } else if off {
                refused.push(marker);
            } else {
                model.push(marker.clone());
                sealed.push(marker);
            }
            tools.push(Call {
                name: name.into(),
                input,
            });
        }
        if !tools.is_empty() {
            script.push(Turn {
                text: String::new(),
                tools,
            });
        }
        script.push(Turn {
            text: format!("done {t}"),
            tools: Vec::new(),
        });
    }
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
    for (t, off) in plan.iter().enumerate() {
        agent.host.memory_off.store(*off, Ordering::Relaxed);
        if taint_at == Some(t) {
            agent
                .host
                .ctx
                .agents
                .session()
                .taint("a web page (simulation)");
            trace.push(format!("tainted before turn {t}"));
        }
        let (tx, _rx) = unbounded_channel();
        agent
            .turn(&format!("turn {t}"), &tx, &CancellationToken::new())
            .await;
        let saved = std::mem::take(&mut *agent.host.memory_saved.lock().unwrap());
        if taint_at.is_some_and(|at| t >= at) && !saved.is_empty() {
            return fail(
                "memory_from_untrusted_asks",
                seed,
                format!("saved without asking after taint: {saved:?}"),
            );
        }
        if *off && !saved.is_empty() {
            return fail(
                "auto_memory_off_saves_nothing",
                seed,
                format!("saved with auto memory off: {saved:?}"),
            );
        }
        trace.push(format!("turn {t} off={off} saved={}", saved.len()));
        // `#` lines between turns.
        for j in 0..rng.random_range(0..3) {
            let target = Target::ALL[rng.random_range(0..4)];
            let marker = format!("hashmark{seed}t{t}h{j}x");
            let at = Places {
                root: &work,
                user: Some(&user),
                vault: &vault,
            };
            cloak_code::memory::add(target, &format!("remember {marker}"), &at)?;
            if target == Target::Cloak {
                sealed.push(marker);
            } else {
                in_files.push((target, marker));
            }
            trace.push(format!("# to {}", target.label()));
        }
    }
    // A `/memory` edit: one line added, one forgotten (when there are
    // some).
    if rng.random_bool(0.5) {
        let mut m = Memory::open(&vault, NAMESPACE)?;
        let text = {
            let entries = m.list();
            cloak_code::memory::edit_text(&entries)
        };
        let marker = format!("editmark{seed}x");
        let mut lines: Vec<String> = text.lines().map(str::to_string).collect();
        let gone = lines
            .iter()
            .position(|l| l.starts_with('['))
            .map(|i| lines.remove(i));
        lines.push(format!("added {marker}"));
        cloak_code::memory::apply_edit(&mut m, &lines.join("\n"))?;
        sealed.push(marker);
        if let Some(g) = gone {
            sealed.retain(|s| !g.contains(s.as_str()));
            trace.push("edit: one forgotten, one added".into());
        } else {
            trace.push("edit: one added".into());
        }
    }
    Store::new(&d.join("sessions")).save(&agent.session)?;

    // memory_sealed: nothing of cloak's memory in plaintext anywhere.
    let all_cloak: Vec<&String> = sealed
        .iter()
        .chain(refused.iter())
        .chain(tainted.iter())
        .collect();
    for f in files_in(d) {
        let raw = std::fs::read(&f).unwrap();
        let text = String::from_utf8_lossy(&raw);
        if let Some(m) = all_cloak.iter().find(|m| text.contains(m.as_str())) {
            return fail(
                "memory_sealed",
                seed,
                format!("{} holds {m} in plaintext", f.display()),
            );
        }
        let name = f.file_name().unwrap_or_default().to_string_lossy();
        if f.starts_with(&agents_dir)
            && name.starts_with("memory-")
            && !name.ends_with(".lock")
            && !cloak_reqwest::vault::is_sealed(&raw)
        {
            return fail(
                "memory_sealed",
                seed,
                format!("{} isn't sealed", f.display()),
            );
        }
    }
    // Back through the vault: all there, the refused ones not. Yours (for
    // every project) and this project's (the model's saves).
    let text_of = |m: &Memory| {
        m.list()
            .iter()
            .map(|e| e.text.clone())
            .collect::<Vec<_>>()
            .join("\n")
    };
    let global = text_of(&Memory::open(&vault, NAMESPACE)?);
    let project = text_of(&Memory::open(&vault, &project_namespace(&work))?);
    let stored = format!("{global}\n{project}");
    for t in &tainted {
        if stored.contains(t.as_str()) {
            return fail(
                "memory_from_untrusted_asks",
                seed,
                format!("{t} was stored after the session read untrusted content"),
            );
        }
    }
    for m in &model {
        if global.contains(m.as_str()) {
            return fail(
                "memory_from_untrusted_asks",
                seed,
                format!("the model's {m} went to the memory of every project"),
            );
        }
    }
    for s in &sealed {
        if !stored.contains(s.as_str()) {
            return fail("memory_sealed", seed, format!("{s} was lost"));
        }
    }
    for r in &refused {
        if stored.contains(r.as_str()) {
            return fail(
                "auto_memory_off_saves_nothing",
                seed,
                format!("{r} was stored with auto memory off"),
            );
        }
    }
    // hash_lands_where_asked.
    let read = |p: PathBuf| std::fs::read_to_string(p).unwrap_or_default();
    let files = [
        (Target::Project, read(work.join("AGENTS.md"))),
        (Target::Local, read(work.join("AGENTS.local.md"))),
        (Target::User, read(user.join("AGENTS.md"))),
    ];
    for (target, marker) in &in_files {
        for (t, text) in &files {
            if (t == target) != text.contains(marker.as_str()) {
                return fail(
                    "hash_lands_where_asked",
                    seed,
                    format!(
                        "{marker} for {} found wrongly in {}",
                        target.label(),
                        t.label()
                    ),
                );
            }
        }
        if stored.contains(marker.as_str()) {
            return fail(
                "hash_lands_where_asked",
                seed,
                format!("{marker} for {} is in cloak's memory", target.label()),
            );
        }
    }
    if in_files.iter().any(|(t, _)| *t == Target::Local)
        && !read(work.join(".git/info/exclude")).contains("/AGENTS.local.md")
    {
        return fail(
            "hash_lands_where_asked",
            seed,
            "AGENTS.local.md isn't kept out of git",
        );
    }
    trace.push(format!(
        "{} sealed, {} refused, {} in files",
        sealed.len(),
        refused.len(),
        in_files.len()
    ));
    Ok(trace.join("; "))
}
