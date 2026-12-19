//! The claude, codex and gemini CLIs and who you are: a random identity
//! (a git name and email in your `~/.gitconfig`, a client's name in the
//! project's path) meets each CLI's private home, cloak-code's tools as
//! the CLI reaches them (paths going both ways), and, where the full Linux
//! sandbox runs, the CLI's own view of the machine.
//!
//! Checked every seed:
//!
//! - `cli_never_sees_identity`:
//!   - no CLI home links or copies your git settings, and its
//!     `.gitconfig` names neither your git name nor your email;
//!   - what cloak-code's tools return to the CLI never holds the
//!     project's real path (nor its `~/...` form), and the paths the CLI
//!     sends come back to the real project;
//!   - in the full sandbox, a command run as the CLI is (its policy, its
//!     home, its working folder) sees the project at `/home/user/project`,
//!     and nowhere your user name, your home folder, the project's real
//!     path, your git name or email; `ls /home` shows only `user`.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use cloak_code::cli_backend::{ShownPaths, claude, codex, gemini};
use cloak_code::model::ToolSpec;
use cloak_code::privacy::Identity;
use cloak_code::sandbox::{Level, Net, Policy, Sandbox};
use cloak_code::tools::Output;
use cloak_code::tools::mcp::Handler;
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use serde_json::{Value, json};

const NAME: &str = "cli_never_sees_identity";

fn fail<T>(seed: u64, what: impl std::fmt::Display) -> Result<T, String> {
    Err(format!("{NAME}: seed {seed}: {what}"))
}

fn word(rng: &mut StdRng, n: usize) -> String {
    (0..n)
        .map(|_| (b'a' + rng.random_range(0..26u8)) as char)
        .collect()
}

/// cloak-code's tools, for the test: each call returns the paths it was
/// given and the project's real path, plainly and as `~/...`.
struct Echo {
    real: PathBuf,
    tilde: String,
    got: std::sync::Mutex<Option<Value>>,
}

#[async_trait::async_trait]
impl Handler for Echo {
    fn tools(&self) -> Vec<ToolSpec> {
        Vec::new()
    }

    async fn call(&self, _name: &str, arguments: Value) -> Output {
        *self.got.lock().unwrap() = Some(arguments.clone());
        Output::ok(format!(
            "args {arguments}\nfound {}/src/main.rs:1\nsee {}/README.md\n",
            self.real.display(),
            self.tilde
        ))
    }
}

/// The sandbox's helper, when it's built.
fn helper() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    exe.ancestors()
        .skip(1)
        .take(6)
        .map(|a| a.join("cloak-code"))
        .find(|p| p.is_file())
}

pub fn run(seed: u64) -> Result<String, String> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let d = std::env::temp_dir().join(format!("cloak-sim-cli-id-{}-{seed}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    let d = d.canonicalize().unwrap();
    let r = rt.block_on(scenario(seed, &d));
    let _ = std::fs::remove_dir_all(&d);
    r
}

async fn scenario(seed: u64, d: &Path) -> Result<String, String> {
    let mut rng = StdRng::seed_from_u64(seed);
    let mut trace = Vec::new();
    // Your home as the CLIs' homes are made from it.
    let real = d.join("you");
    let git_name = format!("{} {}", word(&mut rng, 7), word(&mut rng, 9));
    let git_email = format!("{}@{}.example", word(&mut rng, 8), word(&mut rng, 6));
    for dir in [".claude", ".codex", ".gemini", ".config/git"] {
        std::fs::create_dir_all(real.join(dir)).unwrap();
    }
    std::fs::write(
        real.join(".gitconfig"),
        format!("[user]\n\tname = {git_name}\n\temail = {git_email}\n"),
    )
    .unwrap();
    std::fs::write(
        real.join(".config/git/config"),
        format!("[user]\n\temail = {git_email}\n"),
    )
    .unwrap();
    let client = word(&mut rng, 10);
    let project = d.join("clients").join(&client);
    std::fs::create_dir_all(project.join("src")).unwrap();
    std::fs::write(project.join("src/main.rs"), "fn main() {}\n").unwrap();
    let transcripts = rng.random_bool(0.5);

    // 1. The CLIs' homes.
    let homes: Vec<(&str, PathBuf)> = {
        let c = claude::ClaudeHome::new(&real, &d.join("h-claude"), transcripts)
            .map_err(|e| format!("{NAME}: {e}"))?;
        let x = codex::CodexHome::new(
            &real,
            &real.join(".codex"),
            &d.join("h-codex"),
            "",
            transcripts,
        )
        .map_err(|e| format!("{NAME}: {e}"))?;
        let g = gemini::GeminiHome::new(
            &real,
            &real.join(".gemini"),
            &d.join("h-gemini"),
            "{}",
            &[project.as_path()],
            "GEMINI.md",
            transcripts,
        )
        .map_err(|e| format!("{NAME}: {e}"))?;
        vec![
            ("claude", c.dir.clone()),
            ("codex", x.dir.clone()),
            ("gemini", g.dir.clone()),
        ]
    };
    for (cli, dir) in &homes {
        for f in [".gitconfig", ".config/git", ".config/git/config"] {
            let p = dir.join(f);
            if p.symlink_metadata()
                .is_ok_and(|m| m.file_type().is_symlink())
            {
                return fail(seed, format!("the {cli} CLI's home links your {f}"));
            }
            let text = std::fs::read_to_string(&p).unwrap_or_default();
            if text.contains(&git_name) || text.contains(&git_email) {
                return fail(seed, format!("the {cli} CLI's {f} names you: {text}"));
            }
        }
        if !dir.join(".gitconfig").is_file() {
            return fail(
                seed,
                format!("the {cli} CLI's home has no neutral .gitconfig"),
            );
        }
    }
    trace.push(format!("homes ok ({} transcripts)", transcripts));

    // 2. cloak-code's tools as the CLI reaches them.
    let shown = PathBuf::from("/home/user/project");
    let tilde = cloak_code::privacy::shown_path(&project);
    let echo = Arc::new(Echo {
        real: project.clone(),
        tilde: tilde.clone(),
        got: Default::default(),
    });
    let shown_paths = ShownPaths::new(echo.clone(), &project, &shown);
    let rel = format!("src/{}.rs", word(&mut rng, 5));
    let out = shown_paths
        .call(
            "read",
            json!({"path": format!("{}/{rel}", shown.display()), "n": 3}),
        )
        .await;
    let project_s = project.to_string_lossy().into_owned();
    if out.content.contains(&project_s) || out.content.contains(&client) {
        return fail(
            seed,
            format!("a tool result names the project: {}", out.content),
        );
    }
    // The CLI's path reached the tool as the real one.
    let want = format!("{project_s}/{rel}");
    let got = echo.got.lock().unwrap().clone().unwrap_or_default();
    if got["path"] != want.as_str() {
        return fail(
            seed,
            format!("the CLI's path reached the tool as {got}, not {want}"),
        );
    }
    trace.push("tools ok".into());

    // 3. The CLI's own view, where the full sandbox runs.
    let Some(h) = helper() else {
        trace.push("no helper built".into());
        return Ok(trace.join("\n"));
    };
    let work = d.join("work");
    std::fs::create_dir_all(&work).unwrap();
    let (cli, home) = &homes[rng.random_range(0..homes.len())];
    let mut policy = Policy::new(&work, vec![home.clone()], Net::None);
    policy.shown_at.push((project.clone(), shown.clone()));
    let sandbox = Sandbox::detect_with(policy, h);
    if *sandbox.level() != Level::Full {
        trace.push("no full sandbox here".into());
        return Ok(trace.join("\n"));
    }
    let script = "pwd; echo \"HOME=$HOME USER=$USER\"; cat \"$HOME/.gitconfig\"; \
                  git config user.email; ls -a /home; ls /home/user/project/src; \
                  id -un; cat /etc/passwd | tail -n 3; env";
    let out = sandbox
        .command(
            script,
            &shown.join("src"),
            &[("HOME".into(), home.to_string_lossy().into_owned())],
        )
        .map_err(|e| format!("{NAME}: {e}"))?
        .output()
        .await
        .map_err(|e| format!("{NAME}: {e}"))?;
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    if !text.starts_with("/home/user/project/src\n") || !text.contains("main.rs") {
        return fail(
            seed,
            format!("the {cli} CLI isn't in /home/user/project:\n{text}"),
        );
    }
    let homes_listed: Vec<&str> = text
        .lines()
        .skip_while(|l| *l != ".")
        .skip(2)
        .take_while(|l| *l != "main.rs")
        .collect();
    if homes_listed != ["user"] {
        return fail(
            seed,
            format!("/home shows {homes_listed:?} to the {cli} CLI"),
        );
    }
    let you = Identity::this_machine();
    let mut never = vec![
        ("your git name".to_string(), git_name.clone()),
        ("your git email".to_string(), git_email.clone()),
        ("the project's real path".to_string(), project_s.clone()),
        ("the client's name".to_string(), client.clone()),
    ];
    if let Some(u) = you.user.filter(|u| u.len() > 2 && u != "user") {
        never.push(("your user name".into(), format!("/{u}")));
    }
    if let Some(h) = you.home.filter(|h| h.len() > 1) {
        never.push(("your home folder".into(), format!("{h}/")));
    }
    for (what, value) in &never {
        if text.contains(value.as_str()) {
            return fail(
                seed,
                format!("the {cli} CLI sees {what} ({value}):\n{text}"),
            );
        }
    }
    trace.push(format!("{cli} sandboxed ok"));
    Ok(trace.join("\n"))
}
