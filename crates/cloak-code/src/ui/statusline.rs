//! A custom status line: `statusline = "COMMAND"` in your code.toml.
//!
//! The command gets the session as JSON on stdin and its first line of
//! output takes the place of the footer's second row. It runs in the
//! sandbox with no network at all, the project read-only, for at most
//! two seconds; it runs again when something it's told changes (or every
//! few seconds). If it fails, times out or prints nothing, the built-in
//! row shows instead, and why is in the debug log (`RUST_LOG=debug`).
//!
//! What it gets (the field names follow Claude Code's where they mean the
//! same, plus cloak's own: route, sandbox, taint):
//!
//! ```json
//! {
//!   "hook_event_name": "Status",
//!   "version": "0.8.0",
//!   "cwd": "/home/me/app",
//!   "workspace": { "current_dir": "/home/me/app", "project_dir": "/home/me/app" },
//!   "model": { "id": "claude-opus-5-5", "display_name": "claude-opus-5-5" },
//!   "provider": "Anthropic API",
//!   "mode": "accept edits",
//!   "effort": "high",
//!   "cost": { "total_cost_usd": 0.12 },
//!   "context_window": { "used_percentage": 23, "context_window_size": 200000,
//!                       "total_input_tokens": 12345, "total_output_tokens": 1000 },
//!   "route": { "label": "VPN ch", "direct": false, "local": false },
//!   "sandbox": { "level": "sandboxed", "weak": false },
//!   "taint": null,
//!   "jobs": 0
//! }
//! ```
//!
//! A two-line example:
//!
//! ```toml
//! statusline = "jq -r '\"\\(.model.id) · \\(.route.label) · \\(.context_window.used_percentage)%\"'"
//! ```

use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use tokio::io::AsyncWriteExt;

use super::state::Stats;
use super::status::Facts;
use super::text;
use super::theme::Palette;
use crate::sandbox::{Net, Sandbox};
use crate::setup::App;

/// How long the command may take.
const TIMEOUT: Duration = Duration::from_secs(2);
/// How often it runs again when nothing changed.
const EVERY: Duration = Duration::from_secs(10);

#[derive(Default)]
struct Shared {
    /// Its last good line.
    text: Option<String>,
    /// It's running now.
    running: bool,
}

/// The command, where it runs, and its last line.
pub struct StatusLine {
    command: String,
    sandbox: Arc<Sandbox>,
    root: PathBuf,
    shared: Arc<Mutex<Shared>>,
    last_input: Value,
    last_run: Option<Instant>,
}

impl StatusLine {
    /// The status line set in code.toml, if any: sandboxed like the
    /// session's commands, but with no network and the project only
    /// readable (a scratch folder of its own is its working space).
    pub fn from_app(app: &App) -> Option<StatusLine> {
        let command = app.config.statusline.clone()?.trim().to_string();
        if command.is_empty() {
            return None;
        }
        let sandbox = match app.sandbox.policy() {
            Some(p) => {
                let scratch = app.runtime().join("statusline");
                if let Err(e) = crate::external::private_dir(&scratch) {
                    tracing::debug!("status line: {e}");
                    return None;
                }
                let mut p = p.clone();
                p.net = Net::None;
                p.home_readable.push(p.workspace.clone());
                // The program itself, wherever it is (a script in your
                // home, say), readable.
                if let Some(prog) = program(&command) {
                    p.home_readable.extend(crate::external::program_dirs(&prog));
                }
                p.workspace = scratch;
                p.writable = Vec::new();
                Sandbox::with_level(
                    p,
                    std::env::current_exe().unwrap_or_default(),
                    app.sandbox.level().clone(),
                )
            }
            None => Sandbox::off("the sandbox is off"),
        };
        Some(StatusLine::new(
            command,
            Arc::new(sandbox),
            app.root.clone(),
        ))
    }

    /// A status line running `command` in `sandbox`, for the project at
    /// `root`.
    pub fn new(command: String, sandbox: Arc<Sandbox>, root: PathBuf) -> StatusLine {
        StatusLine {
            command,
            sandbox,
            root,
            shared: Arc::default(),
            last_input: Value::Null,
            last_run: None,
        }
    }

    /// Runs the command again if what it's told changed (or it's been a
    /// while), unless it's still running. Doesn't wait for it.
    pub fn poke(&mut self, facts: &Facts, stats: &Stats) {
        let input = input(facts, stats, &self.root);
        if self.shared.lock().unwrap().running {
            return;
        }
        let fresh = self.last_run.is_some_and(|t| t.elapsed() < EVERY);
        if input == self.last_input && fresh {
            return;
        }
        let Ok(rt) = tokio::runtime::Handle::try_current() else {
            return;
        };
        self.last_input = input.clone();
        self.last_run = Some(Instant::now());
        self.shared.lock().unwrap().running = true;
        let (command, sandbox, root, shared) = (
            self.command.clone(),
            self.sandbox.clone(),
            self.root.clone(),
            self.shared.clone(),
        );
        rt.spawn(async move {
            let got = run(&command, &sandbox, &root, &input).await;
            let mut s = shared.lock().unwrap();
            s.running = false;
            match got {
                Ok(t) => s.text = Some(t),
                Err(e) => {
                    tracing::debug!("status line `{command}`: {e}");
                    s.text = None;
                }
            }
        });
    }

    /// Its last line, made safe to draw: colours kept (unless colours
    /// are off), every other control sequence dropped. None: show the
    /// built-in row.
    pub fn text(&self, pal: &Palette) -> Option<String> {
        let t = self.shared.lock().unwrap().text.clone()?;
        let t = clean(&t, pal.colored());
        (!text::strip_ansi(&t).trim().is_empty()).then_some(t)
    }

    /// Runs it now and waits (for tests): its line, or why not.
    pub async fn run_now(&self, facts: &Facts, stats: &Stats) -> Result<String, String> {
        run(
            &self.command,
            &self.sandbox,
            &self.root,
            &input(facts, stats, &self.root),
        )
        .await
    }
}

/// The program a command line starts with, found (`~/` is your home).
fn program(command: &str) -> Option<PathBuf> {
    let first = command.split_whitespace().next()?;
    let first = match (first.strip_prefix("~/"), std::env::var_os("HOME")) {
        (Some(rest), Some(home)) => PathBuf::from(home).join(rest),
        _ => PathBuf::from(first),
    };
    crate::external::which(&first.to_string_lossy())
}

/// What the command is told.
pub fn input(f: &Facts, s: &Stats, root: &std::path::Path) -> Value {
    let dir = root.display().to_string();
    json!({
        "hook_event_name": "Status",
        "version": env!("CARGO_PKG_VERSION"),
        "cwd": dir,
        "workspace": {"current_dir": dir, "project_dir": dir},
        "model": {"id": f.model, "display_name": f.model},
        "provider": f.provider_name(),
        "mode": f.mode.name(),
        "effort": f.effort,
        "cost": {"total_cost_usd": f.cost},
        "context_window": {
            "used_percentage": f.context_pct,
            "context_window_size": s.window,
            "total_input_tokens": f.tokens_in,
            "total_output_tokens": f.tokens_out,
        },
        "route": {"label": f.route, "direct": f.route_warn, "local": f.local()},
        "sandbox": {"level": f.sandbox, "weak": f.sandbox_weak},
        "taint": f.taint,
        "jobs": f.jobs,
    })
}

async fn run(
    command: &str,
    sandbox: &Sandbox,
    root: &std::path::Path,
    input: &Value,
) -> Result<String, String> {
    let mut cmd = sandbox.command(command, root, &[])?;
    cmd.stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .kill_on_drop(true);
    let mut child = sandbox
        .spawn(&mut cmd)
        .map_err(|e| format!("couldn't start it: {e}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        // A command that doesn't read its input is fine.
        let _ = stdin.write_all(input.to_string().as_bytes()).await;
    }
    let out = tokio::time::timeout(TIMEOUT, child.wait_with_output())
        .await
        .map_err(|_| format!("it took more than {}s", TIMEOUT.as_secs()))?
        .map_err(|e| e.to_string())?;
    if !out.status.success() {
        return Err(format!("it failed ({})", out.status));
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let first = text.lines().next().unwrap_or("").trim_end().to_string();
    if first.trim().is_empty() {
        return Err("it printed nothing".into());
    }
    Ok(first)
}

/// `s` as one line without escape sequences, control characters or bidi
/// controls ([`cloak_reqwest::safe`]); colour sequences (`ESC [ … m`)
/// kept when `colors`, else dropped too.
pub fn clean(s: &str, colors: bool) -> String {
    let keep = cloak_reqwest::safe::Keep {
        sgr: colors,
        ..Default::default()
    };
    let s = s.trim_end_matches(['\r', '\n']);
    let mut out = cloak_reqwest::safe::clean(s, keep).into_owned();
    if colors && out.contains('\u{1b}') {
        out.push_str("\u{1b}[0m");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::permissions::Mode;

    #[test]
    fn cleaned() {
        assert_eq!(clean("a\u{1b}[31mred\u{1b}[0m b", false), "ared b");
        assert_eq!(clean("a\u{1b}[31mred", true), "a\u{1b}[31mred\u{1b}[0m");
        // Cursor moves, bells and bidi overrides go, and other escapes
        // with what they carry.
        assert_eq!(clean("x\u{1b}[2Jy\u{1b}]0;t\u{7}z\u{202e}w", true), "xyzw");
        assert_eq!(clean("a\tb\r\n", false), "a b");
    }

    #[test]
    fn its_input() {
        let f = Facts {
            model: "m".into(),
            mode: Mode::Plan,
            route: "direct".into(),
            route_warn: true,
            cost: Some(0.5),
            ..Facts::default()
        };
        let v = input(&f, &Stats::default(), std::path::Path::new("/p"));
        assert_eq!(v["model"]["id"], "m");
        assert_eq!(v["mode"], "plan");
        assert_eq!(v["route"]["direct"], true);
        assert_eq!(v["cost"]["total_cost_usd"], 0.5);
        assert_eq!(v["workspace"]["project_dir"], "/p");
        assert!(v["taint"].is_null());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn runs_and_falls_back() {
        let dir = tempfile::tempdir().unwrap();
        let off = Arc::new(Sandbox::off("test"));
        let f = Facts {
            model: "the-model".into(),
            ..Facts::default()
        };
        let s = Stats::default();
        let ok = StatusLine::new(
            "read x; echo \"$x\" | sed 's/.*\"id\":\"\\([^\"]*\\)\".*/model \\1/'; echo second"
                .into(),
            off.clone(),
            dir.path().into(),
        );
        assert_eq!(ok.run_now(&f, &s).await.unwrap(), "model the-model");
        let fails = StatusLine::new("exit 3".into(), off.clone(), dir.path().into());
        assert!(fails.run_now(&f, &s).await.is_err());
        let silent = StatusLine::new("true".into(), off.clone(), dir.path().into());
        assert!(silent.run_now(&f, &s).await.is_err());
        let slow = StatusLine::new("sleep 5".into(), off, dir.path().into());
        let t = Instant::now();
        assert!(
            slow.run_now(&f, &s)
                .await
                .unwrap_err()
                .contains("more than")
        );
        assert!(t.elapsed() < Duration::from_secs(4));
    }
}
