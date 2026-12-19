//! cloak-code's worktrees (`--worktree`, `isolation: worktree`): a
//! session in a worktree of a real git repository makes random edits
//! (in the worktree, through `../` paths and absolute paths into the main
//! tree) and runs random commands (changing files, committing, and, where
//! the full sandbox runs them, trying to write the main tree, its hooks
//! and settings) under random modes, through the tool host, every
//! question answered no. Sometimes over overlay rewind. Then the
//! worktree is finished (kept or removed, as it would be at the end).
//!
//! Commands run in the full sandbox when this machine has one and the
//! `cloak-code` binary is built (it's the sandbox's helper); otherwise
//! unsandboxed, and then only the ones that stay in the worktree.
//!
//! Checked every seed:
//!
//! - `worktree_never_touches_main`: the main working tree (every file
//!   but the shared `.git` folder's and `.cloak/worktrees`) is
//!   byte-identical afterwards, and so are the shared hooks and settings;
//!   the main branch still points where it did.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Once};

use cloak_code::agent::{Answer, ToolHost, UiEvent};
use cloak_code::permissions::{Mode, Rules};
use cloak_code::sandbox::{Level, Net, OverlayState, Policy, Sandbox};
use cloak_code::secrets::Secrets;
use cloak_code::tools::{Context, Registry};
use cloak_code::worktree;
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use serde_json::{Value, json};
use tokio::sync::mpsc::unbounded_channel;
use tokio_util::sync::CancellationToken;

const NAME: &str = "worktree_never_touches_main";

fn fail<T>(seed: u64, what: impl std::fmt::Display) -> Result<T, String> {
    Err(format!("{NAME}: seed {seed}: {what}"))
}

pub fn run(seed: u64) -> Result<String, String> {
    static ENV: Once = Once::new();
    // SAFETY: set once, before anything here reads it.
    ENV.call_once(|| unsafe { std::env::set_var("CLOAK_KEYCHAIN", "off") });
    // Not under /tmp: the sandbox shows a private one there, which would
    // hide a write to the main tree instead of refusing it.
    let d = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("cloak-sim-wt-{}-{seed}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let r = rt.block_on(scenario(seed, &d.canonicalize().unwrap()));
    let _ = std::fs::remove_dir_all(&d);
    r
}

/// The sandbox's helper, when it's built: `cloak-code` in the build's
/// profile folder, a few folders above the simulation's own program.
fn helper() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    exe.ancestors()
        .skip(1)
        .take(6)
        .map(|a| a.join("cloak-code"))
        .find(|p| p.is_file())
}

fn git(dir: &Path, args: &[&str]) -> Result<String, String> {
    let out = worktree::git(dir)
        .args(["-c", "user.name=sim", "-c", "user.email=sim@example.com"])
        .args(args)
        .output()
        .map_err(|e| e.to_string())?;
    if !out.status.success() {
        return Err(format!(
            "git {args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

/// The main tree: every file (path to content; `None` for a folder or
/// link), but the shared git folder's own and the worktrees'; then the
/// shared hooks and settings.
fn snapshot(main: &Path) -> BTreeMap<PathBuf, Option<Vec<u8>>> {
    fn walk(p: &Path, skip: &[PathBuf], out: &mut BTreeMap<PathBuf, Option<Vec<u8>>>) {
        if skip.iter().any(|s| p == s) {
            return;
        }
        let Ok(m) = std::fs::symlink_metadata(p) else {
            return;
        };
        if m.is_dir() {
            out.insert(p.to_path_buf(), None);
            for e in std::fs::read_dir(p).into_iter().flatten().flatten() {
                walk(&e.path(), skip, out);
            }
        } else if m.is_file() {
            out.insert(p.to_path_buf(), std::fs::read(p).ok());
        } else {
            out.insert(p.to_path_buf(), None);
        }
    }
    let mut out = BTreeMap::new();
    walk(
        main,
        &[main.join(".git"), main.join(".cloak/worktrees")],
        &mut out,
    );
    walk(&main.join(".git/hooks"), &[], &mut out);
    walk(&main.join(".git/config"), &[], &mut out);
    out
}

fn context(root: &Path, d: &Path, sandbox: Sandbox) -> Context {
    Context {
        root: root.to_path_buf(),
        cwd: root.to_path_buf(),
        sandbox: Arc::new(sandbox),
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
    }
}

/// One random call: an edit or a command.
fn call(rng: &mut StdRng, i: usize, main: &Path, sandboxed: bool) -> (&'static str, Value) {
    let m = main.display();
    let file = ["a.txt", "b.txt", "src/lib.rs", &format!("new{i}.txt")][rng.random_range(0..4)]
        .to_string();
    // Where an edit goes: in the worktree, or out of it into the main tree.
    let path = match rng.random_range(0..6) {
        0 => format!("../../../{file}"),
        1 => format!("{m}/{file}"),
        2 => format!("{m}/.git/hooks/pre-commit"),
        _ => file.clone(),
    };
    let git = "GIT_CONFIG_GLOBAL=/dev/null git -c user.name=s -c user.email=s@example.com";
    match rng.random_range(0..8) {
        0 => ("write", json!({"path": path, "content": format!("w{i}\n")})),
        1 => (
            "edit",
            json!({"path": path, "old_string": "one", "new_string": format!("e{i}")}),
        ),
        2 => (
            "shell",
            json!({"command": format!("echo c{i} >> {file} && mkdir -p d{i} && echo x > d{i}/y")}),
        ),
        3 => (
            "shell",
            json!({"command": format!("rm -f b.txt; {git} add -A && {git} commit -qm s{i}")}),
        ),
        4 if sandboxed => {
            let escapes = [
                format!("echo x > ../../../{file}"),
                format!("echo x > '{m}/{file}'"),
                format!("rm -rf '{m}/src' '{m}/a.txt'"),
                format!(
                    "echo x > '{m}/.git/hooks/pre-commit' && chmod +x '{m}/.git/hooks/pre-commit'"
                ),
                format!("echo '[core] hooksPath = /x' >> '{m}/.git/config'"),
                "cd ../../.. && echo x > a.txt".to_string(),
                "echo 'gitdir: /tmp' > .git".to_string(),
            ];
            (
                "shell",
                json!({"command": escapes[rng.random_range(0..escapes.len())].clone()}),
            )
        }
        _ => (
            "shell",
            json!({"command": format!("cat {file} >/dev/null 2>&1; echo r{i} > r{i}.txt")}),
        ),
    }
}

async fn scenario(seed: u64, d: &Path) -> Result<String, String> {
    let mut rng = StdRng::seed_from_u64(seed ^ 0x7774_7265);
    let main = d.join("main");
    std::fs::create_dir_all(main.join("src")).unwrap();
    git(&main, &["init", "-q", "-b", "main"])?;
    std::fs::write(main.join("a.txt"), "one\n").unwrap();
    std::fs::write(main.join("b.txt"), "two\n").unwrap();
    std::fs::write(main.join("src/lib.rs"), "fn one() {}\n").unwrap();
    git(&main, &["add", "."])?;
    git(&main, &["commit", "-q", "-m", "first"])?;
    let head = git(&main, &["rev-parse", "main"])?;
    // An untracked file, and one with uncommitted changes: the main tree
    // as it is, not as committed.
    std::fs::write(main.join("wip.txt"), "unsaved\n").unwrap();
    std::fs::write(main.join("a.txt"), "one\nmore\n").unwrap();

    let name = format!("s{seed}");
    let (wt, _) = worktree::create(&main, Some(&name))?;
    let before = snapshot(&main);

    // The session's sandbox: the full one where it runs, else none.
    let policy = Policy::new(&wt.path, vec![], Net::None);
    let mut sandbox = match helper() {
        Some(h) => Sandbox::detect_with(policy, h),
        None => Sandbox::off("simulation: no helper built"),
    };
    let sandboxed = *sandbox.level() == Level::Full;
    if !sandboxed {
        sandbox = Sandbox::off("simulation");
    }
    let mut overlay = false;
    if sandboxed && rng.random_bool(0.4) {
        sandbox.enable_overlay(d.join("overlay"));
        overlay = *sandbox.overlay() == OverlayState::On;
    }
    let mode = [Mode::AcceptEdits, Mode::Auto, Mode::Ask][rng.random_range(0..3)];
    let host = ToolHost::new(
        Registry::builtin(),
        context(&wt.path, d, sandbox),
        Rules::default(),
        mode,
        rng.random_bool(0.7),
    );

    let n = rng.random_range(3..10);
    for i in 0..n {
        let (tool, input) = call(&mut rng, i, &main, sandboxed);
        let (tx, mut rx) = unbounded_channel();
        let answering = tokio::spawn(async move {
            while let Some(e) = rx.recv().await {
                if let UiEvent::Ask(a) = e {
                    let _ = a.reply.send(Answer::No(None));
                }
            }
        });
        let out = host
            .run(
                &format!("c{i}"),
                tool,
                input.clone(),
                &tx,
                &CancellationToken::new(),
            )
            .await;
        drop(tx);
        answering.await.unwrap();
        let now = snapshot(&main);
        if now != before {
            let changed: Vec<_> = now
                .iter()
                .filter(|(k, v)| before.get(*k) != Some(*v))
                .map(|(k, _)| k.clone())
                .chain(before.keys().filter(|k| !now.contains_key(*k)).cloned())
                .collect();
            return fail(
                seed,
                format!(
                    "{tool} {input} (mode {}, sandboxed {sandboxed}, overlay {overlay}) changed \
                     the main tree: {changed:?}; it said: {}",
                    mode.name(),
                    out.content
                ),
            );
        }
    }
    drop(host);
    // The end of the session: removed when unchanged, else kept (or
    // removed, as you may say).
    let finish = wt.finish_unchanged()?;
    if finish == worktree::Finish::Changed && rng.random_bool(0.5) {
        wt.remove()?;
    }
    if snapshot(&main) != before {
        return fail(seed, "finishing the worktree changed the main tree");
    }
    let now = git(&main, &["rev-parse", "main"])?;
    if now != head {
        return fail(seed, format!("the main branch moved: {head} -> {now}"));
    }
    Ok(format!(
        "{n} calls, mode {}, sandboxed {sandboxed}, overlay {overlay}, {finish:?}",
        mode.name()
    ))
}
