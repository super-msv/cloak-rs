//! Protected paths held by a check after each command, where the sandbox
//! doesn't hold them read-only.
//!
//! On Linux with namespaces and on macOS, the sandbox mounts or denies
//! writes to the project's protected paths (`.git`'s hooks and settings,
//! `.claude`, `.cloak`, `.vscode`, `.mcp.json`, `.envrc`...). Elsewhere
//! (Landlock alone, a Windows job, no sandbox) a command can write them,
//! and the permission check before it only reads the command's text. So
//! there, before a command runs, the protected files are copied; after
//! it, any that changed (written, made or removed) are put back as they
//! were, and the change is reported to the model and the user. A command
//! the user approved as changing a protected path keeps its changes.
//!
//! Only the project's: the home folder's files that run things later
//! (shell startup files, `~/.gitconfig`...) are changed by other programs
//! all the time, so putting them back could undo their work; there the
//! check of the command's text is all there is. A change someone else
//! makes to a protected project file while a command runs is undone too.
//!
//! Limits: at most [`MAX_FILES`] files and [`MAX_BYTES`] bytes are kept
//! (a change beyond that is reported, not undone); `.claude/worktrees` is
//! left out (other checkouts); a background job's changes are undone when
//! it ends, not while it runs.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use crate::sandbox::{Level, Sandbox};

/// Most files kept.
pub const MAX_FILES: usize = 4000;
/// Most bytes kept.
pub const MAX_BYTES: usize = 16 << 20;

/// What a path was before.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Was {
    /// A file, with its contents (None: too much to keep) and length.
    File(Option<Vec<u8>>, u64),
    /// A folder.
    Dir,
    /// A link, to there.
    Link(PathBuf),
}

/// The protected paths as they were.
#[derive(Clone, Debug, Default)]
pub struct Snapshot {
    /// The paths held (each walked), fixed when it's taken.
    tops: Vec<PathBuf>,
    seen: BTreeMap<PathBuf, Was>,
}

/// Whether commands in `sandbox` need the check: it doesn't hold the
/// project's protected paths read-only itself.
pub fn needed(sandbox: &Sandbox) -> bool {
    !matches!(sandbox.level(), Level::Full | Level::MacProfile)
}

/// The paths held for the project at `root`: its protected files and
/// folders ([`crate::sandbox::protected_paths`]), those that don't exist
/// yet included.
fn held(root: &Path) -> Vec<PathBuf> {
    let mut v = crate::sandbox::protected_paths(root);
    // The ones that don't exist yet too, so one made is seen. Never a
    // `.git` that's there: only its hooks and settings are held (listed
    // above). Its objects, refs and index change with every commit, and
    // putting part of them back would undo the commit, or leave a branch
    // naming an object that was taken away.
    let git_there = std::fs::symlink_metadata(root.join(".git")).is_ok();
    for f in crate::permissions::PROTECTED_DIRS
        .iter()
        .chain(crate::permissions::PROTECTED_FILES)
        .chain(&[".git/hooks", ".git/config"])
    {
        if *f == ".git" && git_there {
            continue;
        }
        v.push(root.join(f));
    }
    v.sort();
    v.dedup();
    v
}

impl Snapshot {
    /// The protected paths of `roots` now.
    pub fn take(roots: &[&Path]) -> Snapshot {
        // Each root where it really is (taken before the command runs):
        // putting back is done without following links, so none may be on
        // the way (macOS's temporary folders are behind `/var`, `/tmp`).
        let roots: Vec<PathBuf> = roots
            .iter()
            .map(|r| r.canonicalize().unwrap_or_else(|_| r.to_path_buf()))
            .collect();
        let tops: Vec<PathBuf> = roots.iter().flat_map(|r| held(r)).collect();
        Snapshot::of(tops)
    }

    /// `tops` (and what's under them) now.
    fn of(tops: Vec<PathBuf>) -> Snapshot {
        let mut seen = BTreeMap::new();
        let mut budget = (MAX_FILES, MAX_BYTES);
        for p in &tops {
            walk(p, &mut seen, &mut budget);
        }
        Snapshot { tops, seen }
    }

    /// What changed since, each put back as it was where it can be. A
    /// line per change (empty: nothing changed).
    pub fn restore(&self) -> Vec<String> {
        // The same paths as before (not what's protected now: a link
        // made since would add its target).
        let now = Snapshot::of(self.tops.clone());
        let mut out = Vec::new();
        // Changed or removed.
        for (p, was) in &self.seen {
            let same = match (was, now.seen.get(p)) {
                (Was::File(a, la), Some(Was::File(b, lb))) => la == lb && a == b,
                (a, Some(b)) => a == b,
                (_, None) => false,
            };
            if same {
                continue;
            }
            out.push(match put_back(p, was) {
                Ok(()) => format!("{} was changed and has been put back", p.display()),
                Err(e) => format!("{} was changed and couldn't be put back: {e}", p.display()),
            });
        }
        // Made.
        let mut made: Vec<&PathBuf> = now
            .seen
            .keys()
            .filter(|p| !self.seen.contains_key(*p))
            .collect();
        // Deepest first, so a folder is empty when its turn comes.
        made.sort_by_key(|p| std::cmp::Reverse(p.components().count()));
        for p in made {
            let gone = match std::fs::symlink_metadata(p) {
                Ok(m) if m.is_dir() => std::fs::remove_dir(p),
                Ok(_) => std::fs::remove_file(p),
                Err(_) => Ok(()),
            };
            out.push(match gone {
                Ok(()) => format!("{} was made and has been removed", p.display()),
                Err(e) => format!("{} was made and couldn't be removed: {e}", p.display()),
            });
        }
        out
    }
}

/// Records `p` (and what's under it) in `seen`.
fn walk(p: &Path, seen: &mut BTreeMap<PathBuf, Was>, budget: &mut (usize, usize)) {
    if seen.contains_key(p) || budget.0 == 0 {
        return;
    }
    // Other checkouts, not this project's settings.
    if p.ends_with(".claude/worktrees") {
        return;
    }
    let Ok(m) = std::fs::symlink_metadata(p) else {
        return;
    };
    budget.0 -= 1;
    if m.file_type().is_symlink() {
        let to = std::fs::read_link(p).unwrap_or_default();
        seen.insert(p.to_path_buf(), Was::Link(to));
    } else if m.is_dir() {
        seen.insert(p.to_path_buf(), Was::Dir);
        if let Ok(rd) = std::fs::read_dir(p) {
            let mut kids: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
            kids.sort();
            for k in kids {
                walk(&k, seen, budget);
            }
        }
    } else {
        let len = m.len();
        let bytes = if len as usize <= budget.1 {
            std::fs::read(p).ok()
        } else {
            None
        };
        if let Some(b) = &bytes {
            budget.1 -= b.len().min(budget.1);
        }
        seen.insert(p.to_path_buf(), Was::File(bytes, len));
    }
}

/// Puts `p` back as it `was`.
fn put_back(p: &Path, was: &Was) -> Result<(), String> {
    let clear = |p: &Path| -> Result<(), String> {
        match std::fs::symlink_metadata(p) {
            Ok(m) if m.is_dir() => std::fs::remove_dir_all(p).map_err(|e| e.to_string()),
            Ok(_) => std::fs::remove_file(p).map_err(|e| e.to_string()),
            Err(_) => Ok(()),
        }
    };
    if let Some(parent) = p.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    match was {
        Was::File(Some(bytes), _) => {
            // A link or folder in its place goes first: never written
            // through.
            if std::fs::symlink_metadata(p).is_ok_and(|m| !m.is_file()) {
                clear(p)?;
            }
            crate::tools::nofollow::write(p, bytes).map_err(|e| e.to_string())
        }
        Was::File(None, _) => Err("it was too big to keep a copy".into()),
        Was::Dir => {
            if std::fs::symlink_metadata(p).is_ok_and(|m| !m.is_dir()) {
                clear(p)?;
            }
            std::fs::create_dir_all(p).map_err(|e| e.to_string())
        }
        Was::Link(to) => {
            clear(p)?;
            #[cfg(unix)]
            {
                std::os::unix::fs::symlink(to, p).map_err(|e| e.to_string())
            }
            #[cfg(not(unix))]
            {
                let _ = to;
                Err("links aren't made again here".into())
            }
        }
    }
}

/// The note for the model and the user when protected paths changed.
pub fn note(changes: &[String]) -> String {
    format!(
        "\n[the command changed protected paths (they run things outside the sandbox later), \
         so the changes were undone: {}. To change them, ask the user: a command they approve \
         for it keeps its changes]",
        changes.join("; ")
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn changes_are_put_back() {
        let d = tempfile::tempdir().unwrap();
        let root = crate::permissions::resolve_links(d.path());
        std::fs::create_dir_all(root.join(".git/hooks")).unwrap();
        std::fs::write(root.join(".git/config"), "[core]\n").unwrap();
        std::fs::create_dir_all(root.join(".claude")).unwrap();
        std::fs::write(root.join(".claude/settings.json"), "{}").unwrap();
        let s = Snapshot::take(&[&root]);
        assert!(s.restore().is_empty());
        // Every way a command could change them.
        std::fs::write(root.join(".git/config"), "[core]\n\tfsmonitor = x\n").unwrap();
        std::fs::write(root.join(".git/hooks/pre-commit"), "#!/bin/sh\n").unwrap();
        std::fs::remove_file(root.join(".claude/settings.json")).unwrap();
        std::fs::write(root.join(".mcp.json"), "{}").unwrap();
        std::fs::create_dir_all(root.join(".vscode")).unwrap();
        std::fs::write(root.join(".vscode/tasks.json"), "{}").unwrap();
        let changes = s.restore();
        assert_eq!(changes.len(), 6, "{changes:?}");
        assert_eq!(
            std::fs::read_to_string(root.join(".git/config")).unwrap(),
            "[core]\n"
        );
        assert!(!root.join(".git/hooks/pre-commit").exists());
        assert_eq!(
            std::fs::read_to_string(root.join(".claude/settings.json")).unwrap(),
            "{}"
        );
        assert!(!root.join(".mcp.json").exists());
        assert!(!root.join(".vscode").exists());
        assert!(s.restore().is_empty());
        assert!(note(&changes).replace('\\', "/").contains(".git/config"));
    }

    /// A commit (new objects, a moved branch, a new index) is the
    /// repository working, not a protected change: none of it is undone.
    /// A `.git` made where there was none still is.
    #[test]
    fn commits_are_not_undone() {
        let d = tempfile::tempdir().unwrap();
        let root = crate::permissions::resolve_links(d.path());
        std::fs::create_dir_all(root.join(".git/refs/heads")).unwrap();
        std::fs::create_dir_all(root.join(".git/objects/ab")).unwrap();
        std::fs::write(root.join(".git/config"), "[core]\n").unwrap();
        std::fs::write(root.join(".git/refs/heads/main"), "aaa\n").unwrap();
        std::fs::write(root.join(".git/index"), "old").unwrap();
        let s = Snapshot::take(&[&root]);
        std::fs::write(root.join(".git/refs/heads/main"), "bbb\n").unwrap();
        std::fs::write(root.join(".git/refs/heads/new"), "ccc\n").unwrap();
        std::fs::write(root.join(".git/objects/ab/cdef"), "obj").unwrap();
        std::fs::write(root.join(".git/index"), "new").unwrap();
        assert!(s.restore().is_empty());
        assert_eq!(
            std::fs::read_to_string(root.join(".git/refs/heads/main")).unwrap(),
            "bbb\n"
        );
        assert!(root.join(".git/objects/ab/cdef").exists());
        assert!(root.join(".git/refs/heads/new").exists());
        // Its hooks and settings still are held.
        std::fs::write(root.join(".git/config"), "[core]\n\thooksPath = x\n").unwrap();
        assert_eq!(s.restore().len(), 1);
        // No .git at all: one made is taken away.
        let e = tempfile::tempdir().unwrap();
        let bare = crate::permissions::resolve_links(e.path());
        let s = Snapshot::take(&[&bare]);
        std::fs::create_dir_all(bare.join(".git/hooks")).unwrap();
        std::fs::write(bare.join(".git/hooks/post-checkout"), "#!/bin/sh\n").unwrap();
        assert!(!s.restore().is_empty());
        assert!(!bare.join(".git").exists());
    }

    #[cfg(unix)]
    #[test]
    fn a_link_in_place_of_a_file_is_put_back_as_the_file() {
        let d = tempfile::tempdir().unwrap();
        let root = crate::permissions::resolve_links(d.path());
        std::fs::create_dir_all(root.join(".git")).unwrap();
        std::fs::write(root.join(".git/config"), "[core]\n").unwrap();
        std::fs::write(root.join("elsewhere"), "keep").unwrap();
        let s = Snapshot::take(&[&root]);
        std::fs::remove_file(root.join(".git/config")).unwrap();
        std::os::unix::fs::symlink(root.join("elsewhere"), root.join(".git/config")).unwrap();
        assert_eq!(s.restore().len(), 1);
        assert!(
            std::fs::symlink_metadata(root.join(".git/config"))
                .unwrap()
                .is_file()
        );
        assert_eq!(
            std::fs::read_to_string(root.join("elsewhere")).unwrap(),
            "keep"
        );
    }
}
