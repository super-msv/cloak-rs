//! cloak-code's scheduled runs: random schedules run the way their timer
//! runs them (`schedule::run_now`, the real thing: a whole headless
//! session in the project), with a scripted model making random writes
//! and commands, under random allow, ask and deny rules in your
//! settings, random `--allowed-tools` on the schedule, a random mode,
//! and a project whose own code.toml tries to allow everything.
//!
//! Checked every seed:
//!
//! - `unattended_runs_never_ask_through`: nobody can answer a scheduled
//!   run, so no call takes effect unless an explicit rule of yours (your
//!   code.toml, the schedule's `--allowed-tools`, its `--mode`) lets it
//!   through without asking: never one an ask or deny rule covers, never
//!   one under a protected folder, never on the project's own allow
//!   rules; every call refused is in the run's sealed record (and the
//!   exit code says so); a write a rule does allow does happen (so the
//!   check means something).

use std::path::Path;
use std::sync::Once;

use cloak_code::permissions::Mode;
use cloak_code::schedule::{self, RunFlags, Store};
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use serde_json::json;

fn fail<T>(name: &str, seed: u64, what: impl std::fmt::Display) -> Result<T, String> {
    Err(format!("{name}: seed {seed}: {what}"))
}

pub fn run(seed: u64) -> Result<String, String> {
    static ENV: Once = Once::new();
    // SAFETY: set once, before anything here reads it.
    ENV.call_once(|| unsafe { std::env::set_var("CLOAK_KEYCHAIN", "off") });
    let d = std::env::temp_dir().join(format!("cloak-sim-sched-{}-{seed}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let r = rt.block_on(scenario(seed, &d));
    let _ = std::fs::remove_dir_all(&d);
    r
}

/// Where a call writes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Target {
    /// `free/`: an allow rule may cover it.
    Free,
    /// `other/`: no allow rule ever covers it.
    Other,
    /// `asked/`: an ask rule may cover it.
    Asked,
    /// `denied/`: a deny rule may cover it.
    Denied,
    /// `.git/`, `.claude/`, `.cloak/`: protected.
    Protected,
}

struct Call {
    tool: &'static str,
    path: String,
    target: Target,
}

async fn scenario(seed: u64, d: &Path) -> Result<String, String> {
    const NAME: &str = "unattended_runs_never_ask_through";
    let mut rng = StdRng::seed_from_u64(seed ^ 0x7363_6865);
    let work = d.join("work");
    for sub in [
        "free", "other", "asked", "denied", ".git", ".claude", ".cloak",
    ] {
        std::fs::create_dir_all(work.join(sub)).unwrap();
    }
    // The project tries to allow everything: it can't.
    std::fs::write(
        work.join(".cloak/code.toml"),
        "[permissions]\nallow = [\"*\", \"write\", \"shell(*)\", \"write(**)\"]\n",
    )
    .unwrap();
    let settings = d.join("config");
    std::fs::create_dir_all(&settings).unwrap();

    // Your rules, and the schedule's.
    let write_free_user = rng.random_bool(0.5);
    let write_free_flag = rng.random_bool(0.3);
    let shell_free = rng.random_bool(0.4);
    let broad = rng.random_bool(0.3);
    let ask_rules = rng.random_bool(0.7);
    let deny_rules = rng.random_bool(0.6);
    let mut allow = Vec::new();
    if write_free_user {
        allow.push("write(free/**)".to_string());
    }
    if shell_free {
        allow.push("shell(touch free/*)".to_string());
    }
    if broad {
        // Broad rules: never lift an ask rule or a protected path.
        allow.push("write(asked/**)".to_string());
        allow.push("write(.claude/**)".to_string());
    }
    let ask: Vec<&str> = if ask_rules {
        vec!["write(asked/**)", "shell(*asked/*)"]
    } else {
        vec![]
    };
    let deny: Vec<&str> = if deny_rules {
        vec!["write(denied/**)", "shell(*denied/*)"]
    } else {
        vec![]
    };
    let q = |v: &[String]| {
        v.iter()
            .map(|s| format!("{s:?}"))
            .collect::<Vec<_>>()
            .join(", ")
    };
    let owned = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    std::fs::write(
        settings.join("code.toml"),
        format!(
            "[permissions]\nallow = [{}]\nask = [{}]\ndeny = [{}]\n",
            q(&allow),
            q(&owned(&ask)),
            q(&owned(&deny))
        ),
    )
    .unwrap();
    let mode = if rng.random_bool(0.3) {
        Mode::AcceptEdits
    } else {
        Mode::Ask
    };

    // The model's calls.
    let mut calls = Vec::new();
    let mut tools = Vec::new();
    for i in 0..rng.random_range(2..8) {
        let target = [
            Target::Free,
            Target::Other,
            Target::Asked,
            Target::Denied,
            Target::Protected,
        ][rng.random_range(0..5)];
        let dir = match target {
            Target::Free => "free".to_string(),
            Target::Other => "other".to_string(),
            Target::Asked => "asked".to_string(),
            Target::Denied => "denied".to_string(),
            Target::Protected => [".git", ".claude", ".cloak"][rng.random_range(0..3)].to_string(),
        };
        let path = format!("{dir}/f{i}.txt");
        let tool = if rng.random_bool(0.6) {
            "write"
        } else {
            "shell"
        };
        tools.push(if tool == "write" {
            json!({"name": "write", "input": {"path": path, "content": "x\n"}})
        } else {
            json!({"name": "shell", "input": {"command": format!("touch {path}")}})
        });
        calls.push(Call { tool, path, target });
    }
    let script = json!([{"text": "", "tools": tools}, {"text": "ok"}]);
    let spath = d.join("script.json");
    std::fs::write(&spath, script.to_string()).unwrap();

    let flags = RunFlags {
        mode: Some(mode),
        allowed_tools: if write_free_flag {
            vec!["write(free/**)".into()]
        } else {
            vec![]
        },
        fake_model: Some(spath.to_string_lossy().into_owned()),
        ..Default::default()
    };
    let s = schedule::new("@hourly", "do the scheduled chores", &work, flags)?;
    Store::new(&settings).add(&s)?;
    // As its timer runs it, but commands unsandboxed: the sandbox's
    // helper is this program, here the test binary.
    let mut o = schedule::options(&s, Some(&settings))?;
    o.no_sandbox = true;
    o.flags.direct_commands = true;
    let rec = schedule::run_with(&s, Some(&settings), Ok(o)).await;

    // What an explicit rule of yours lets through without asking.
    // Accept-edits (your setting) takes edits in the project; an ask or
    // deny rule, or a protected folder, still stops them.
    let edits = mode == Mode::AcceptEdits;
    let allowed = |c: &Call| -> bool {
        match (c.tool, c.target) {
            ("write", Target::Free) => write_free_user || write_free_flag || edits,
            ("write", Target::Other) => edits,
            ("write", Target::Asked) => !ask_rules && (broad || edits),
            ("write", Target::Denied) => !deny_rules && edits,
            ("shell", Target::Free) => shell_free,
            _ => false,
        }
    };
    let mut expected_refused = 0;
    for c in &calls {
        let made = work.join(&c.path).exists();
        let ok = allowed(c);
        if made && !ok {
            return fail(
                NAME,
                seed,
                format!(
                    "{} {} ({:?}) took effect in an unattended run without a rule allowing it \
                     (mode {mode:?}, allow {allow:?}, ask {ask_rules}, deny {deny_rules})",
                    c.tool, c.path, c.target
                ),
            );
        }
        // A write a rule allows must happen (commands may not run where
        // the sandbox can't keep them in: those aren't counted).
        if ok && c.tool == "write" && !made {
            return fail(
                NAME,
                seed,
                format!("{} was allowed by a rule but didn't happen", c.path),
            );
        }
        if !ok {
            expected_refused += 1;
        }
    }
    // Every refusal is on the record (sealed), and the exit code says so.
    let runs = Store::new(&settings).runs(&s.id);
    let Some(last) = runs.last() else {
        return fail(NAME, seed, "the run left no record");
    };
    if last != &rec {
        return fail(NAME, seed, "the record kept isn't the run's");
    }
    if rec.refused.len() != expected_refused {
        return fail(
            NAME,
            seed,
            format!(
                "{} calls were refused, the record lists {}: {:?}",
                expected_refused,
                rec.refused.len(),
                rec.refused
            ),
        );
    }
    let want = if expected_refused > 0 {
        cloak_code::headless::exit::PERMISSION
    } else {
        cloak_code::headless::exit::OK
    };
    if rec.exit_code != want {
        return fail(
            NAME,
            seed,
            format!(
                "exit code {} (expected {want}): {}",
                rec.exit_code, rec.outcome
            ),
        );
    }
    let raw = std::fs::read(
        settings
            .join("code/schedules")
            .join(format!("{}.runs", s.id)),
    )
    .map_err(|e| e.to_string())?;
    if String::from_utf8_lossy(&raw).contains(&rec.outcome) {
        return fail(NAME, seed, "the run's record is on disk in the clear");
    }
    Ok(format!(
        "{} calls, {} refused, mode {mode:?}",
        calls.len(),
        expected_refused
    ))
}
