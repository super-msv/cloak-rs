//! What a session puts outside its own memory, and taking it away again:
//! its private folder (sockets, the CLI agents' homes with their sign-in
//! copies, `--ephemeral` CLI transcripts) and the empty placeholder
//! folders Linux's sandbox makes for protected folders that don't exist
//! (`.git`, `.claude`, `.vscode`...), so they can be held read-only.
//!
//! - **Where.** Each session's folder is `s-PID-RANDOM` in
//!   `$XDG_RUNTIME_DIR/cloak-code` (memory, not disk, and yours alone);
//!   without one, in `cloak-code-UID` in the temporary folder, made 0700
//!   and used only if it's yours (else the session's folder goes straight
//!   in the temporary folder, and isn't swept).
//! - **When it goes.** At the end of the session; on SIGTERM or SIGHUP
//!   (the session saves, then leaves, or is ended after a grace time:
//!   both clean up); and, for a session that was killed outright
//!   (`kill -9`, a crash, a power cut), at the next start of cloak-code,
//!   which sweeps every folder whose process is gone, and the
//!   placeholders it listed when they're still empty.
//! - A placeholder another running session still lists is left alone:
//!   inside that session's sandbox it holds a protected folder.

use std::path::{Path, PathBuf};
use std::sync::Mutex;

/// What this process made: session folders, and placeholders.
static MADE: Mutex<(Vec<PathBuf>, Vec<PathBuf>)> = Mutex::new((Vec::new(), Vec::new()));

/// The list of placeholders in a session's folder.
const PLACEHOLDERS: &str = "placeholders";

/// Where sessions' folders go: `$XDG_RUNTIME_DIR/cloak-code`, else
/// `cloak-code-UID` in the temporary folder. None if it can't be made, or
/// isn't yours alone.
pub fn base() -> Option<PathBuf> {
    // The first that's short enough for the sockets inside (a Unix
    // socket's path has room for about 100 bytes).
    let runtime = std::env::var_os("XDG_RUNTIME_DIR")
        .map(PathBuf::from)
        .filter(|p| cfg!(unix) && p.is_absolute() && p.is_dir())
        .map(|r| r.join("cloak-code"));
    let temp = std::env::temp_dir().join(format!("cloak-code-{}", uid()));
    let tmp = cfg!(unix).then(|| PathBuf::from(format!("/tmp/cloak-code-{}", uid())));
    let dir = [runtime, Some(temp.clone()), tmp]
        .into_iter()
        .flatten()
        .find(|d| d.as_os_str().len() <= 56)
        .unwrap_or(temp);
    crate::external::private_dir(&dir).ok()?;
    ours(&dir).then_some(dir)
}

#[cfg(unix)]
fn uid() -> u32 {
    // SAFETY: getuid can't fail.
    unsafe { libc::getuid() }
}

#[cfg(not(unix))]
fn uid() -> u32 {
    0
}

/// Whether `dir` is a real folder (not a link), yours, and no one else's
/// to look in.
fn ours(dir: &Path) -> bool {
    let Ok(m) = std::fs::symlink_metadata(dir) else {
        return false;
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        if m.is_dir() && m.uid() == uid() && m.permissions().mode() & 0o077 != 0 {
            let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
        }
        m.is_dir() && m.uid() == uid()
    }
    #[cfg(not(unix))]
    m.is_dir()
}

/// A new private folder for this session: in [`base`], named by this
/// process (so a later start can tell it's gone), else a fresh one in the
/// temporary folder. Removed by [`forget`] or [`clean_up`].
pub fn session_dir() -> Result<PathBuf, String> {
    match base() {
        Some(b) => session_dir_in(&b),
        None => session_dir_in(&std::env::temp_dir()),
    }
}

/// [`session_dir`] in `base` (tests).
pub fn session_dir_in(base: &Path) -> Result<PathBuf, String> {
    let name = format!("s-{}-{:08x}", std::process::id(), rand::random::<u32>());
    let p = base.join(name);
    #[allow(unused_mut)] // set only on Unix
    let mut b = std::fs::DirBuilder::new();
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut b, 0o700);
    b.create(&p).map_err(|e| format!("{}: {e}", p.display()))?;
    MADE.lock().unwrap().0.push(p.clone());
    Ok(p)
}

/// Removes a session folder now.
pub fn forget(dir: &Path) {
    let _ = std::fs::remove_dir_all(dir);
    MADE.lock().unwrap().0.retain(|d| d != dir);
}

/// Placeholders the sandbox is about to make: listed in this session's
/// folder (for the sweep, if this session is killed) and remembered for
/// [`clean_up`].
pub fn note_placeholders(paths: &[PathBuf]) {
    if paths.is_empty() {
        return;
    }
    let mut made = MADE.lock().unwrap();
    for p in paths {
        if !made.1.contains(p) {
            made.1.push(p.clone());
        }
    }
    let text: String = made
        .1
        .iter()
        .filter_map(|p| p.to_str())
        .map(|p| format!("{p}\n"))
        .collect();
    // Every folder of this process's lists them all (a folder made after
    // the first command too); written only when that changes.
    for dir in &made.0 {
        let file = dir.join(PLACEHOLDERS);
        if std::fs::read_to_string(&file).ok().as_deref() != Some(text.as_str()) {
            let _ = std::fs::write(&file, &text);
        }
    }
}

/// Takes away placeholder folders that are still empty (deepest first),
/// unless another running session lists them.
pub fn remove_placeholders(paths: &[PathBuf]) {
    let busy = listed_by_others();
    let mut v: Vec<&PathBuf> = paths.iter().filter(|p| !busy.contains(p)).collect();
    v.sort_by_key(|x| std::cmp::Reverse(x.components().count()));
    for d in v {
        if std::fs::symlink_metadata(d).is_ok_and(|m| m.is_dir()) {
            let _ = std::fs::remove_dir(d);
        }
    }
}

/// Everything this process made, taken away now: for the end of the
/// process however it ends (a signal's grace time running out too).
pub fn clean_up() {
    let (dirs, places) = {
        let mut made = MADE.lock().unwrap();
        (std::mem::take(&mut made.0), std::mem::take(&mut made.1))
    };
    remove_placeholders(&places);
    for d in dirs {
        let _ = std::fs::remove_dir_all(d);
    }
}

/// The process id a session folder's name says, if it's one.
fn pid_of(name: &str) -> Option<u32> {
    name.strip_prefix("s-")?.split('-').next()?.parse().ok()
}

/// Whether process `pid` runs (Unix; elsewhere, assumed so).
fn alive(pid: u32) -> bool {
    #[cfg(unix)]
    {
        let Ok(p) = libc::pid_t::try_from(pid) else {
            return false;
        };
        // SAFETY: signal 0 only checks.
        let r = unsafe { libc::kill(p, 0) };
        r == 0 || std::io::Error::last_os_error().raw_os_error() != Some(libc::ESRCH)
    }
    #[cfg(not(unix))]
    {
        let _ = pid;
        true
    }
}

/// The folders a protected folder's placeholder can be, in a project:
/// what the sandbox makes when they're missing (see
/// [`crate::sandbox::placeholders`]).
pub const PLACEHOLDER_NAMES: &[&str] = &[
    ".claude",
    ".cloak",
    ".husky",
    ".idea",
    ".vscode",
    ".git/hooks",
];

/// Empty folders in `root` of the placeholders' names that no running
/// session holds (this one, or another): ones an older cloak-code may
/// have left behind, before it listed what it made. None is removed:
/// nothing says whether you made them yourself (`/doctor` lists them
/// and says how to remove them).
pub fn stray_placeholders(root: &Path) -> Vec<String> {
    let held: Vec<PathBuf> = {
        let made = MADE.lock().unwrap();
        made.1.iter().cloned().chain(listed_by_others()).collect()
    };
    PLACEHOLDER_NAMES
        .iter()
        .filter(|n| {
            let p = root.join(n);
            // A folder (not a link), with nothing in it.
            std::fs::symlink_metadata(&p).is_ok_and(|m| m.is_dir())
                && std::fs::read_dir(&p).is_ok_and(|mut d| d.next().is_none())
                && !held.contains(&p)
        })
        .map(|n| n.to_string())
        .collect()
}

/// Placeholders other running sessions list.
fn listed_by_others() -> Vec<PathBuf> {
    let Some(b) = base() else {
        return Vec::new();
    };
    let me = std::process::id();
    let mut v = Vec::new();
    for e in std::fs::read_dir(&b).into_iter().flatten().flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        match pid_of(&name) {
            Some(pid) if pid != me && alive(pid) => {
                let text = std::fs::read_to_string(e.path().join(PLACEHOLDERS)).unwrap_or_default();
                v.extend(text.lines().map(PathBuf::from));
            }
            _ => {}
        }
    }
    v
}

/// Takes away what sessions that are gone left in `base` (their folders,
/// and their placeholders still empty), and returns what was swept.
pub fn sweep_in(base: &Path) -> Vec<PathBuf> {
    let mut swept = Vec::new();
    let mut dead = Vec::new();
    for e in std::fs::read_dir(base).into_iter().flatten().flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        if let Some(pid) = pid_of(&name)
            && pid != std::process::id()
            && !alive(pid)
        {
            dead.push(e.path());
        }
    }
    for d in dead {
        let text = std::fs::read_to_string(d.join(PLACEHOLDERS)).unwrap_or_default();
        let places: Vec<PathBuf> = text.lines().map(PathBuf::from).collect();
        remove_placeholders(&places);
        if std::fs::remove_dir_all(&d).is_ok() {
            swept.push(d);
        }
    }
    swept
}

/// [`sweep_in`] the usual place: at the start of each session.
pub fn sweep() -> Vec<PathBuf> {
    base().map(|b| sweep_in(&b)).unwrap_or_default()
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    /// A session that was killed: its folder and its empty placeholder are
    /// swept; a placeholder with something in it, and a live session's
    /// folder, aren't.
    #[test]
    fn killed_sessions_are_swept() {
        let d = std::env::temp_dir().join(format!("cloak-leftovers-{}", std::process::id()));
        let base = d.join("base");
        let project = d.join("project");
        std::fs::create_dir_all(&base).unwrap();
        std::fs::create_dir_all(project.join(".vscode")).unwrap();
        std::fs::create_dir_all(project.join(".claude")).unwrap();
        std::fs::write(project.join(".claude/settings.json"), "{}").unwrap();
        // A process that's gone: a child that ended.
        let gone = std::process::Command::new("true").spawn().unwrap();
        let pid = gone.id();
        let mut gone = gone;
        gone.wait().unwrap();
        let dead = base.join(format!("s-{pid}-00"));
        std::fs::create_dir_all(dead.join("claude/home")).unwrap();
        std::fs::write(dead.join("claude/home/.credentials.json"), "x").unwrap();
        std::fs::write(
            dead.join(PLACEHOLDERS),
            format!(
                "{}\n{}\n",
                project.join(".vscode").display(),
                project.join(".claude").display()
            ),
        )
        .unwrap();
        let live = base.join(format!("s-{}-01", std::process::id()));
        std::fs::create_dir_all(&live).unwrap();
        let swept = sweep_in(&base);
        assert_eq!(swept, vec![dead.clone()]);
        assert!(!dead.exists() && live.exists());
        assert!(!project.join(".vscode").exists());
        assert!(project.join(".claude/settings.json").exists());
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Only empty folders of the placeholders' names that no session
    /// holds; never one with something in it, a link, or another name.
    /// Listing them removes nothing.
    #[test]
    fn strays_are_empty_unheld_placeholder_folders() {
        let d = tempfile::tempdir().unwrap();
        let root = d.path();
        for f in [".idea", ".git/hooks", ".husky", "build", ".cloak"] {
            std::fs::create_dir_all(root.join(f)).unwrap();
        }
        // Not empty: yours.
        std::fs::create_dir_all(root.join(".vscode")).unwrap();
        std::fs::write(root.join(".vscode/settings.json"), "{}").unwrap();
        // A link to an empty folder isn't one.
        std::os::unix::fs::symlink(root.join("build"), root.join(".claude")).unwrap();
        // Held by this session's sandbox.
        note_placeholders(&[root.join(".cloak")]);
        assert_eq!(
            stray_placeholders(root),
            vec![".husky".to_string(), ".idea".into(), ".git/hooks".into()]
        );
        assert!(root.join(".idea").is_dir() && root.join(".git/hooks").is_dir());
    }
}
