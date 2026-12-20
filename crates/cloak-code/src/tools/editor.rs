//! An editor's own files and terminals, when one drives cloak-code (`cloak
//! code acp`) and offers them.
//!
//! Every check comes first and stays cloak-code's: the tool host decides
//! (rules, modes, protected paths, taint) before a tool runs, and only then
//! does a tool ask the editor. What the editor gets is narrow:
//!
//! - **Reading** a text file the check allowed, so the model sees what the
//!   editor shows (unsaved changes too). Images and binary files are read
//!   from disk.
//! - **Writing** a file the check allowed, at the real target the check
//!   pinned, so the editor's buffer follows. Only when no link is on the
//!   way right now (the same no-follow walk the tools use); otherwise
//!   cloak-code writes it itself, which refuses a link swapped in.
//! - **Running** a command in an editor terminal: the very command cloak's
//!   sandbox builds (the same refusal where the network can't be held to
//!   the proxy), with the environment cleared as the sandbox clears it.
//!   Never for a command that uses a secret (`$CLOAK_SECRET_NAME`): those
//!   run here, so the value never passes through the editor. Never without
//!   an enforcing sandbox (Linux namespaces or Landlock, macOS's profile):
//!   with none, or with Windows' job object, which needs the process
//!   started here, cloak-code runs the command itself.
//!
//! The editor is set for the length of a turn ([`scope`]); a tool that runs
//! outside it (a background subagent, a call over MCP) just uses the disk
//! and its own processes, with the same checks.

use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use tokio_util::sync::CancellationToken;

use super::{Context, Output, nofollow, truncate_middle};

/// What an editor offers.
#[async_trait::async_trait]
pub trait Editor: Send + Sync {
    /// It reads text files (`fs/read_text_file`).
    fn reads(&self) -> bool;
    /// It writes text files (`fs/write_text_file`).
    fn writes(&self) -> bool;
    /// It runs commands in its terminals (`terminal/*`).
    fn terminal(&self) -> bool;
    /// A text file's content, as the editor has it.
    async fn read_text(&self, path: &Path) -> Result<String, String>;
    /// Writes a text file.
    async fn write_text(&self, path: &Path, text: &str) -> Result<(), String>;
    /// Runs `argv` in a terminal, in `cwd`, with exactly `env` added to
    /// the editor's environment, until it ends, `timeout` passes or
    /// `cancel` fires (then it's killed).
    async fn run(&self, command: Command, cancel: &CancellationToken) -> Result<Ran, String>;
    /// A tool changed `path` (the pinned target) from `before` (none: a new
    /// file) to `after`, however it wrote it: for the editor to show.
    fn changed(&self, _path: &Path, _before: Option<&str>, _after: &str) {}
}

/// A command for an editor terminal.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Command {
    /// The program and its arguments.
    pub argv: Vec<String>,
    /// Environment variables to set.
    pub env: Vec<(String, String)>,
    /// Where it runs.
    pub cwd: PathBuf,
    /// Most output bytes the editor keeps.
    pub output_limit: usize,
    /// How long it may run.
    pub timeout: Duration,
}

/// How a command in an editor terminal ended.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Ran {
    /// Its output (stdout and stderr together).
    pub output: String,
    /// Its exit code.
    pub code: Option<i32>,
    /// The signal that stopped it.
    pub signal: Option<String>,
    /// The timeout stopped it.
    pub timed_out: bool,
    /// The user stopped it.
    pub interrupted: bool,
}

tokio::task_local! {
    static EDITOR: Arc<dyn Editor>;
}

/// Runs `f` with `editor` as the editor its tools use.
pub async fn scope<F: Future>(editor: Arc<dyn Editor>, f: F) -> F::Output {
    EDITOR.scope(editor, f).await
}

/// The editor for this turn, if one drives it.
pub fn current() -> Option<Arc<dyn Editor>> {
    EDITOR.try_with(Arc::clone).ok()
}

/// The editor's text of a file cloak-code read as `bytes` from disk (its
/// unsaved changes, say), or `bytes` as they are: for text only, and only
/// when the editor reads.
pub async fn text_of(path: &Path, bytes: Vec<u8>) -> Vec<u8> {
    let Some(ed) = current().filter(|e| e.reads()) else {
        return bytes;
    };
    if std::str::from_utf8(&bytes).is_err() {
        return bytes;
    }
    match ed.read_text(path).await {
        Ok(t) => t.into_bytes(),
        Err(e) => {
            tracing::debug!("the editor couldn't read {}: {e}", path.display());
            bytes
        }
    }
}

/// Tells this turn's editor, if there is one, that a tool changed `path`
/// (see [`Editor::changed`]).
pub fn changed(path: &Path, before: Option<&[u8]>, after: &str) {
    if let Some(ed) = current() {
        let before = before.map(String::from_utf8_lossy);
        ed.changed(path, before.as_deref(), after);
    }
}

/// Writes `text` to `path` (absolute, links resolved: the pinned target):
/// through the editor when it writes and no link is on the way now, else
/// (or if the editor fails) as [`nofollow::write`] does.
pub async fn write(path: &Path, text: &[u8]) -> std::io::Result<()> {
    if let Some(ed) = current().filter(|e| e.writes())
        && let Ok(s) = std::str::from_utf8(text)
        && plain_target(path)
    {
        match ed.write_text(path, s).await {
            Ok(()) => return Ok(()),
            Err(e) => tracing::debug!("the editor couldn't write {}: {e}", path.display()),
        }
    }
    nofollow::write(path, text)
}

/// Whether `path` can be handed to the editor: its folders reached (made
/// if missing) without a link, and the file a regular one reached the same
/// way, or not there yet.
fn plain_target(path: &Path) -> bool {
    let Some(parent) = path.parent() else {
        return false;
    };
    if !path.is_absolute() || nofollow::make_dir(parent).is_err() {
        return false;
    }
    match std::fs::symlink_metadata(path) {
        Ok(m) => m.file_type().is_file() && nofollow::read(path).is_ok(),
        Err(e) => e.kind() == std::io::ErrorKind::NotFound,
    }
}

/// The variable names an editor terminal's environment uses to carry the
/// sandbox's values to the cleared environment.
const CARRY: &str = "CLOAK_CODE_ENV_";

/// Whether `s` is a plain variable name (safe in a shell word unquoted).
fn plain_name(s: &str) -> bool {
    let mut c = s.chars();
    c.next()
        .is_some_and(|f| f.is_ascii_alphabetic() || f == '_')
        && c.all(|x| x.is_ascii_alphanumeric() || x == '_')
}

/// The editor-terminal form of a sandboxed command: `/bin/sh` clears the
/// editor's environment (`env -i`) and sets exactly the sandbox's, passed
/// in variables of their own so no value shows on a command line. None:
/// it can't be put so (an odd variable name).
fn cleared(program: &str, args: &[String], env: &[(String, String)]) -> Option<Command> {
    let mut script = String::from("exec /usr/bin/env -i");
    let mut carry = Vec::new();
    for (i, (k, v)) in env.iter().enumerate() {
        if !plain_name(k) {
            return None;
        }
        script.push_str(&format!(" \"{k}=${CARRY}{i}\""));
        carry.push((format!("{CARRY}{i}"), v.clone()));
    }
    script.push_str(" \"$@\"");
    let mut argv = vec![
        "/bin/sh".to_string(),
        "-c".to_string(),
        script,
        "cloak-code-sandbox".to_string(),
        program.to_string(),
    ];
    argv.extend(args.iter().cloned());
    Some(Command {
        argv,
        env: carry,
        cwd: PathBuf::new(),
        output_limit: 0,
        timeout: Duration::ZERO,
    })
}

/// Runs `command` in the editor's terminal, if this turn has an editor
/// that offers one and the command may go there (see the module). None:
/// run it here.
pub async fn run_command(
    command: &str,
    timeout: Duration,
    output: usize,
    ctx: &Context,
) -> Option<Output> {
    let ed = current().filter(|e| e.terminal())?;
    if !cfg!(unix) || !enforcing(ctx.sandbox.level()) {
        return None;
    }
    // A secret's value never passes through the editor.
    match ctx.secrets.inject(command) {
        Ok(env) if env.is_empty() => {}
        _ => return None,
    }
    let built = match ctx.sandbox.command(command, &ctx.cwd, &[]) {
        Ok(c) => c,
        // The same refusal as running it here (the unenforced network).
        Err(e) => return Some(Output::error(e)),
    };
    let std = built.as_std();
    let program = std.get_program().to_string_lossy().into_owned();
    let args: Vec<String> = std
        .get_args()
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    let env: Vec<(String, String)> = std
        .get_envs()
        .filter_map(|(k, v)| {
            Some((
                k.to_string_lossy().into_owned(),
                v?.to_string_lossy().into_owned(),
            ))
        })
        .collect();
    let mut cmd = cleared(&program, &args, &env)?;
    cmd.cwd = std
        .get_current_dir()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| ctx.cwd.clone());
    cmd.output_limit = output * 4;
    cmd.timeout = timeout;
    let ran = match ed.run(cmd, &ctx.cancel).await {
        Ok(r) => r,
        Err(e) => {
            tracing::debug!("the editor's terminal failed: {e}");
            return None;
        }
    };
    if ran.interrupted {
        return Some(Output::error("interrupted by the user"));
    }
    let note = if ran.timed_out {
        format!("\n[timed out after {}s and was stopped]", timeout.as_secs())
    } else {
        match (ran.code, &ran.signal) {
            (Some(0), _) => String::new(),
            (Some(c), _) => format!("\n[exit code {c}]"),
            (None, _) => "\n[stopped by a signal]".into(),
        }
    };
    let failed = !note.is_empty();
    let mut content = truncate_middle(ran.output.trim_end(), output);
    if content.is_empty() && !failed {
        content = "(no output)".into();
    }
    content.push_str(&note);
    Some(Output {
        content,
        is_error: failed,
        ..Output::default()
    })
}

/// Whether a sandbox level keeps a command in by itself, however it's
/// started (so an editor may start it).
fn enforcing(level: &crate::sandbox::Level) -> bool {
    use crate::sandbox::Level;
    matches!(
        level,
        Level::Full | Level::Restricted(_) | Level::MacProfile
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_environment_is_cleared_and_values_stay_off_the_command_line() {
        let env = vec![
            ("PATH".to_string(), "/usr/bin:/bin".to_string()),
            (
                "HTTPS_PROXY".to_string(),
                "http://u:secret@127.0.0.1:9".to_string(),
            ),
        ];
        let c = cleared("/opt/cloak-code", &["x".to_string()], &env).unwrap();
        assert_eq!(c.argv[0], "/bin/sh");
        assert!(c.argv[2].starts_with("exec /usr/bin/env -i "));
        assert!(c.argv.iter().all(|a| !a.contains("secret")));
        assert_eq!(&c.argv[4..], ["/opt/cloak-code", "x"]);
        assert_eq!(
            c.env,
            vec![
                ("CLOAK_CODE_ENV_0".to_string(), "/usr/bin:/bin".to_string()),
                (
                    "CLOAK_CODE_ENV_1".to_string(),
                    "http://u:secret@127.0.0.1:9".to_string()
                ),
            ]
        );
        // An odd name can't be put in the script: run it here instead.
        assert!(cleared("/x", &[], &[("A B".into(), "1".into())]).is_none());
        assert!(cleared("/x", &[], &[("$(x)".into(), "1".into())]).is_none());
    }

    #[cfg(unix)]
    #[test]
    fn the_cleared_command_runs_with_only_its_environment() {
        let c = cleared(
            "/bin/sh",
            &["-c".into(), "echo \"$KEEP|${LEAK:-none}\"".into()],
            &[("KEEP".into(), "it's \"kept\" $HOME".into())],
        )
        .unwrap();
        let out = std::process::Command::new(&c.argv[0])
            .args(&c.argv[1..])
            .envs(c.env.iter().map(|(k, v)| (k, v)))
            .env("LEAK", "editor")
            .output()
            .unwrap();
        assert_eq!(
            String::from_utf8_lossy(&out.stdout).trim(),
            "it's \"kept\" $HOME|none"
        );
    }

    #[cfg(unix)]
    #[test]
    fn plain_targets_only() {
        let d = tempfile::tempdir().unwrap();
        let base = crate::permissions::resolve_links(d.path());
        std::fs::write(base.join("f"), "x").unwrap();
        assert!(plain_target(&base.join("f")));
        assert!(plain_target(&base.join("new/sub/g")));
        std::os::unix::fs::symlink(base.join("f"), base.join("l")).unwrap();
        assert!(!plain_target(&base.join("l")));
        std::os::unix::fs::symlink(&base, base.join("dir")).unwrap();
        assert!(!plain_target(&base.join("dir/f")));
    }
}
