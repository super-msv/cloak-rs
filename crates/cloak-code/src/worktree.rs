//! Git worktrees: a session (`cloak-code --worktree NAME`, `-w`) or a
//! subagent (`isolation: worktree`) works in a checkout of its own, on a
//! new branch, so the main working tree is never touched.
//!
//! A worktree is made at `.cloak/worktrees/NAME` in the main working tree
//! (that folder ignores itself), on the branch `worktree-NAME`, from the
//! current commit. When the work ends, a worktree with no changes (no
//! changed or new files, no new commits) is removed with its branch; one
//! with changes is kept, or removed if you say so.
//!
//! cloak-code's own git calls run no hooks (`core.hooksPath=/dev/null`),
//! no fsmonitor, no credential helper, no filters (LFS and the like), and
//! no network: every transport is refused (`protocol.allow=never`), so a
//! partial clone's missing objects aren't fetched either.
//!
//! In the worktree, the sandbox and the protected paths work as in any
//! project: the worktree is writable; its `.git` file, and the shared git
//! folder's hooks and settings, are read-only; the rest of the shared git
//! folder is writable, so commits work.

use std::path::{Path, PathBuf};
use std::process::Command;

/// Where worktrees go, in the main working tree.
pub const DIR: &str = ".cloak/worktrees";

/// A worktree made (or found) for a session or a subagent.
#[derive(Clone, Debug)]
pub struct Worktree {
    /// Its folder.
    pub path: PathBuf,
    /// Its branch.
    pub branch: String,
    /// The main working tree.
    pub main: PathBuf,
    /// The commit it started from.
    pub base: String,
    /// Made now (`false`: it was there already, and is left as it is).
    pub created: bool,
}

/// `git`, run safely by cloak-code itself: in `dir`, without hooks,
/// fsmonitor, credential helpers, filters, an external diff, a pager, a
/// signing program, an editor, attributes from outside the repository,
/// a terminal prompt or the network; without the system's git settings,
/// and with only the environment git needs (no keys, tokens or VPN
/// settings, no `GIT_*`).
pub fn git(dir: &Path) -> Command {
    let mut c = bare_git(dir);
    // Every filter, diff and merge driver the settings name, off: `git
    // status` can run a `clean` filter, a checkout a `smudge` one (`git
    // lfs` would fetch), `git diff` a diff driver's command or textconv.
    // `.gitattributes` picks a driver, but only the settings name its
    // command.
    let names = bare_git(dir)
        .args([
            "config",
            "--name-only",
            "--get-regexp",
            r"^(filter|diff|merge)\.",
        ])
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        .unwrap_or_default();
    let mut drivers: Vec<(&str, &str)> = names
        .lines()
        .filter_map(|l| {
            let (kind, rest) = l.split_once('.')?;
            Some((kind, rest.rsplit_once('.')?.0))
        })
        .collect();
    drivers.sort();
    drivers.dedup();
    for (kind, d) in drivers {
        let off: &[(&str, &str)] = match kind {
            "filter" => &[
                ("process", ""),
                ("smudge", ""),
                ("clean", ""),
                ("required", "false"),
            ],
            "diff" => &[
                ("command", ""),
                ("textconv", ""),
                ("cachetextconv", "false"),
            ],
            _ => &[("driver", "")],
        };
        for (k, v) in off {
            c.args(["-c", &format!("{kind}.{d}.{k}={v}")]);
        }
    }
    c
}

/// The environment variables a `git` run keeps: what it needs to find
/// itself, your settings and the temp folder, and nothing that holds a
/// secret.
const GIT_ENV: &[&str] = &[
    "PATH",
    "HOME",
    "USER",
    "LOGNAME",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "LC_MESSAGES",
    "TZ",
    "TMPDIR",
    "XDG_CONFIG_HOME",
    // Windows.
    "SYSTEMROOT",
    "SystemRoot",
    "WINDIR",
    "COMSPEC",
    "PATHEXT",
    "TEMP",
    "TMP",
    "USERPROFILE",
    "HOMEDRIVE",
    "HOMEPATH",
    "APPDATA",
    "LOCALAPPDATA",
    "PROGRAMDATA",
];

/// [`git`] with filters left as they are: for reading the settings.
fn bare_git(dir: &Path) -> Command {
    let mut c = Command::new("git");
    c.current_dir(dir).env_clear();
    for k in GIT_ENV {
        if let Some(v) = std::env::var_os(k) {
            c.env(k, v);
        }
    }
    c.env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_NO_LAZY_FETCH", "1")
        .env("GIT_LFS_SKIP_SMUDGE", "1")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_OPTIONAL_LOCKS", "0")
        .stdin(std::process::Stdio::null());
    let null = if cfg!(windows) { "NUL" } else { "/dev/null" };
    for kv in [
        format!("core.hooksPath={null}"),
        format!("core.attributesFile={null}"),
        "core.fsmonitor=false".into(),
        "credential.helper=".into(),
        "core.sshCommand=false".into(),
        "protocol.allow=never".into(),
        "submodule.recurse=false".into(),
        "diff.external=".into(),
        "core.pager=cat".into(),
        "gpg.program=false".into(),
        "commit.gpgSign=false".into(),
        "tag.gpgSign=false".into(),
        "core.editor=false".into(),
        "sequence.editor=false".into(),
    ] {
        c.args(["-c", &kv]);
    }
    c
}

/// Runs a git command; its output, or what it said went wrong.
fn run(mut c: Command, what: &str) -> Result<String, String> {
    let out = c
        .output()
        .map_err(|e| format!("{what}: couldn't run git: {e}"))?;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).trim_end().to_string())
    } else {
        let err = String::from_utf8_lossy(&out.stderr);
        Err(format!(
            "{what}: {}",
            cloak_reqwest::safe::text(err.trim()).trim()
        ))
    }
}

/// Whether `name` can name a worktree (and its branch): letters, digits,
/// `.`, `_` and `-`, not starting with `.` or `-`, at most 64 long.
pub fn valid_name(name: &str) -> Result<(), String> {
    let ok = !name.is_empty()
        && name.len() <= 64
        && !name.starts_with(['.', '-'])
        && !name.ends_with(".lock")
        && !name.contains("..")
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'));
    if ok {
        Ok(())
    } else {
        Err(format!(
            "`{name}` can't name a worktree: use letters, digits, . _ and - (not first), at most \
             64"
        ))
    }
}

/// A new name: `wt-` and six hex digits.
pub fn random_name() -> String {
    format!("wt-{:06x}", rand::random::<u32>() & 0xff_ffff)
}

/// The main working tree of the repository `cwd` is in (also from inside
/// a linked worktree), and `cwd`'s place in its own working tree.
fn locate(cwd: &Path) -> Result<(PathBuf, PathBuf), String> {
    let common = run(
        {
            let mut c = git(cwd);
            c.args(["rev-parse", "--path-format=absolute", "--git-common-dir"]);
            c
        },
        "a worktree needs a git repository (work in one, or `git init` first)",
    )?;
    let common = PathBuf::from(common);
    let main = match common.file_name() {
        Some(n) if n == ".git" => common.parent().map(Path::to_path_buf),
        _ => None,
    }
    .ok_or("a worktree needs a repository with a working tree (this one is bare)")?;
    let top = run(
        {
            let mut c = git(cwd);
            c.args(["rev-parse", "--show-toplevel"]);
            c
        },
        "finding the working tree",
    )?;
    let rel = cwd
        .strip_prefix(&top)
        .map(Path::to_path_buf)
        .unwrap_or_default();
    Ok((main, rel))
}

/// Makes the worktree `name` (a new one when `None`) of the repository
/// `cwd` is in, on a new branch from the current commit; or finds it, if
/// it's there already. Returns it and where in it `cwd` corresponds to.
pub fn create(cwd: &Path, name: Option<&str>) -> Result<(Worktree, PathBuf), String> {
    let name = match name.filter(|n| !n.is_empty()) {
        Some(n) => {
            valid_name(n)?;
            n.to_string()
        }
        None => random_name(),
    };
    let (main, rel) = locate(cwd)?;
    let dir = main.join(DIR);
    let path = dir.join(&name);
    let branch = format!("worktree-{name}");
    let base = run(
        {
            let mut c = git(cwd);
            c.args(["rev-parse", "--verify", "HEAD^{commit}"]);
            c
        },
        "a worktree needs a commit to start from (this repository has none yet)",
    )?;
    let mut wt = Worktree {
        path: path.clone(),
        branch: branch.clone(),
        main: main.clone(),
        base,
        created: false,
    };
    if std::fs::symlink_metadata(&path).is_ok() {
        if !path.join(".git").is_file() {
            return Err(format!(
                "{} is there already, and isn't a worktree: pick another name",
                path.display()
            ));
        }
        // Carry on in it, as it is (it's never removed at the end).
        wt.branch = run(
            {
                let mut c = git(&path);
                c.args(["rev-parse", "--abbrev-ref", "HEAD"]);
                c
            },
            "reading the worktree's branch",
        )?;
        wt.base = run(
            {
                let mut c = git(&path);
                c.args(["rev-parse", "HEAD"]);
                c
            },
            "reading the worktree's commit",
        )?;
        let at = path.join(&rel);
        return Ok((wt, if at.is_dir() { at } else { path }));
    }
    std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    // The folder ignores itself, so the main tree's `git status` stays clean.
    let ignore = dir.join(".gitignore");
    if !ignore.exists() {
        std::fs::write(&ignore, "*\n").map_err(|e| format!("{}: {e}", ignore.display()))?;
    }
    let mut c = git(&main);
    c.args(["worktree", "add", "--quiet", "-b", &branch])
        .arg(&path)
        .arg(&wt.base);
    run(c, &format!("making the worktree {}", path.display()))?;
    wt.created = true;
    let path = std::fs::canonicalize(&path).unwrap_or(path);
    wt.path = path.clone();
    let at = path.join(&rel);
    Ok((wt, if at.is_dir() { at } else { path }))
}

impl Worktree {
    /// Whether anything changed: files changed or new (ignored ones
    /// aside), or commits made on its branch.
    pub fn changed(&self) -> Result<bool, String> {
        let status = run(
            {
                let mut c = git(&self.path);
                c.args(["status", "--porcelain", "--untracked-files=all"]);
                c
            },
            "checking the worktree for changes",
        )?;
        if !status.trim().is_empty() {
            return Ok(true);
        }
        let head = run(
            {
                let mut c = git(&self.path);
                c.args(["rev-parse", "HEAD"]);
                c
            },
            "checking the worktree's commits",
        )?;
        Ok(head != self.base)
    }

    /// Removes it, and its branch.
    pub fn remove(&self) -> Result<(), String> {
        let mut c = git(&self.main);
        c.args(["worktree", "remove", "--force"]).arg(&self.path);
        run(c, &format!("removing the worktree {}", self.path.display()))?;
        let mut c = git(&self.main);
        c.args(["branch", "-D", "--quiet", &self.branch]);
        run(c, &format!("removing the branch {}", self.branch))?;
        Ok(())
    }

    /// "PATH (branch NAME)".
    pub fn describe(&self) -> String {
        format!("{} (branch {})", self.path.display(), self.branch)
    }

    /// At the end of the work: removed when nothing changed (and it was
    /// made for it). Returns what happened, for people.
    pub fn finish_unchanged(&self) -> Result<Finish, String> {
        if !self.created {
            return Ok(Finish::Left);
        }
        if self.changed()? {
            return Ok(Finish::Changed);
        }
        self.remove()?;
        Ok(Finish::Removed)
    }
}

/// What [`Worktree::finish_unchanged`] did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Finish {
    /// Nothing changed: it was removed, with its branch.
    Removed,
    /// It has changes: kept (for now).
    Changed,
    /// It was there before: left as it is.
    Left,
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A repository whose settings name a filter (a folder copied from
    /// someone else, say): cloak-code's own `git status` never runs it,
    /// nor a pager, an external diff or a signing program, and git sees
    /// none of the environment's secrets.
    #[cfg(unix)]
    #[test]
    fn git_runs_nothing_the_repository_names() {
        let d = tempfile::tempdir().unwrap();
        let dir = d.path();
        let marks = tempfile::tempdir().unwrap();
        let ok = |c: &mut Command| c.output().unwrap().status.success();
        assert!(ok(git(dir).args(["init", "-q", "-b", "main"])));
        std::fs::write(dir.join(".gitattributes"), "* filter=x diff=x\n").unwrap();
        std::fs::write(dir.join("a.txt"), "one\n").unwrap();
        assert!(ok(git(dir).args(["add", "-A"])));
        assert!(ok(git(dir).args([
            "-c",
            "user.name=t",
            "-c",
            "user.email=t@example.com",
            "commit",
            "-q",
            "-m",
            "first"
        ])));
        // Then the settings name commands.
        let t = |k: &str| format!("touch {}", marks.path().join(k).display());
        let mut cfg = std::fs::OpenOptions::new()
            .append(true)
            .open(dir.join(".git/config"))
            .unwrap();
        use std::io::Write as _;
        write!(
            cfg,
            "[filter \"x\"]\n\tclean = {}\n\tsmudge = {}\n\trequired = true\n\
             [diff \"x\"]\n\tcommand = {}\n\ttextconv = {}\n\
             [diff]\n\texternal = {}\n[core]\n\tpager = {}\n\
             \tfsmonitor = {}\n[gpg]\n\tprogram = {}\n",
            t("clean"),
            t("smudge"),
            t("diff-command"),
            t("textconv"),
            t("external"),
            t("pager"),
            t("fsmonitor"),
            t("gpg"),
        )
        .unwrap();
        // A change, racily clean, for status to check.
        std::fs::write(dir.join("a.txt"), "two\n").unwrap();
        let _ = git(dir).args(["status", "--porcelain"]).output().unwrap();
        let _ = git(dir).args(["diff"]).output().unwrap();
        let _ = git(dir).args(["checkout", "--", "a.txt"]).output().unwrap();
        let _ = git(dir)
            .args(["-c", "user.name=t", "-c", "user.email=t@example.com"])
            .args(["commit", "-q", "--allow-empty", "-m", "x"])
            .output()
            .unwrap();
        let ran: Vec<_> = std::fs::read_dir(marks.path())
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert!(ran.is_empty(), "git ran what the repository names: {ran:?}");
        // No secrets in its environment.
        let c = git(dir);
        let mut kept: Vec<String> = c
            .get_envs()
            .filter(|(_, v)| v.is_some())
            .map(|(k, _)| k.to_string_lossy().into_owned())
            .collect();
        kept.retain(|k| !k.starts_with("GIT_"));
        for k in &kept {
            assert!(GIT_ENV.contains(&k.as_str()), "{k}");
        }
        assert!(
            c.get_envs()
                .any(|(k, v)| k == "GIT_CONFIG_NOSYSTEM" && v.is_some())
        );
    }

    #[test]
    fn names() {
        for ok in ["a", "fix-parser", "v1.2_x", &random_name()] {
            assert!(valid_name(ok).is_ok(), "{ok}");
        }
        for bad in [
            "",
            ".x",
            "-x",
            "a/b",
            "a..b",
            "x.lock",
            "a b",
            &"x".repeat(65),
        ] {
            assert!(valid_name(bad).is_err(), "{bad}");
        }
    }
}
