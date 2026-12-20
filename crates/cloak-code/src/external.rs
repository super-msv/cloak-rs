//! Programs cloak-code keeps running for a session (the claude CLI, MCP
//! servers): each sandboxed, in its own process group (stopped together
//! with everything it started), with its own proxy whose connections
//! cloak-agents' egress policy decides and logs under the program's name
//! (`cloak agent log --agent code` shows them).

use std::path::{Path, PathBuf};
use std::sync::Arc;

use cloak_agents::egress::Egress as Policy;
use tokio::process::{Child, Command};

use crate::net::Network;
use crate::proxy::{self, AuditLog, Done, Record, Route};
use crate::sandbox::Net;

/// The proxy's policy for one program: the egress policy, logged under
/// its name, and the session's own list.
pub struct ToolEgress {
    /// The policy.
    pub egress: Policy,
    /// The name its connections are logged under.
    pub tool: String,
    /// The session's list, for `/permissions`.
    pub log: Arc<AuditLog>,
    /// What the policy was asked about.
    pub asked: crate::agents::Asked,
}

impl proxy::Egress for ToolEgress {
    fn open(&self, host: &str, port: u16, route: &Route) -> Result<Done, String> {
        self.asked.ask(host, port);
        let ip = host.parse().ok();
        let name = if ip.is_some() { None } else { Some(host) };
        let permit = self
            .egress
            .connection_by(&self.tool, name, ip, port, route)
            .map_err(|e| format!("{}: {e}", self.tool))?;
        Ok(Box::new(move |bytes, failed| match failed {
            None => permit.finish(bytes),
            Some(why) => permit.fail(bytes, why),
        }))
    }

    fn who(&self) -> String {
        self.tool.clone()
    }

    fn record(&self, mut record: Record) {
        crate::agents::log_refusal(&self.egress, &self.asked, &self.tool, &record);
        record.note = format!("{}: {}", self.tool, record.note);
        proxy::Egress::record(&*self.log, record);
    }
}

/// Starts a proxy for one program (its socket in `dir`, which the program
/// mustn't be able to write) and returns the sandbox's network for it.
pub async fn proxy_for(
    network: Arc<Network>,
    egress: Policy,
    tool: &str,
    log: Arc<AuditLog>,
    dir: &Path,
) -> Result<Net, String> {
    let p = proxy::start(
        network,
        Arc::new(ToolEgress {
            egress,
            tool: tool.to_string(),
            log,
            asked: Default::default(),
        }),
        dir,
    )
    .await
    .map_err(|e| format!("starting the proxy for {tool}: {e}"))?;
    Ok(Net::Proxy {
        port: p.port,
        socket: p.socket,
        auth: p.auth,
    })
}

/// A running program, stopped with its whole process group when dropped
/// or killed.
pub struct Proc {
    /// The process.
    pub child: Child,
    #[cfg_attr(not(unix), allow(dead_code))]
    group: Option<i32>,
}

/// Puts the command in a process group of its own (so stopping it stops
/// what it started, and the terminal's Ctrl-C isn't its business).
pub fn own_group(cmd: &mut Command) {
    #[cfg(unix)]
    cmd.process_group(0);
    #[cfg(not(unix))]
    let _ = cmd;
}

impl Proc {
    /// Wraps a child started with [`own_group`].
    pub fn new(child: Child) -> Proc {
        let group = child.id().map(|p| p as i32);
        Proc { child, group }
    }

    /// Stops it and everything it started, and waits for it.
    pub async fn kill(&mut self) {
        self.kill_group();
        let _ = self.child.kill().await;
    }

    fn kill_group(&mut self) {
        #[cfg(unix)]
        if let Some(g) = self.group.take()
            && g > 0
        {
            // SAFETY: a plain kill(2) of the group we made.
            unsafe { libc::kill(-g, libc::SIGKILL) };
        }
    }
}

impl Drop for Proc {
    fn drop(&mut self) {
        self.kill_group();
        let _ = self.child.start_kill();
    }
}

/// Where `program` is: as given if it has a slash, else on `PATH`.
pub fn which(program: &str) -> Option<PathBuf> {
    let p = Path::new(program);
    if p.components().count() > 1 {
        return p.exists().then(|| p.to_path_buf());
    }
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path)
        .map(|d| d.join(program))
        .find(|c| c.is_file())
}

/// The editor to run a file in: `$VISUAL`, else `$EDITOR`, else one
/// that's installed (nano, vim, nvim, then vi; Notepad on Windows). It
/// may come with arguments (`code --wait`). `None`: none is set or found.
pub fn editor() -> Option<String> {
    let set = ["VISUAL", "EDITOR"]
        .iter()
        .filter_map(|v| std::env::var(v).ok())
        .find(|e| !e.trim().is_empty());
    if set.is_some() {
        return set;
    }
    if cfg!(windows) {
        return Some("notepad".into());
    }
    ["editor", "nano", "vim", "nvim", "vi"]
        .into_iter()
        .find(|e| which(e).is_some())
        .map(str::to_string)
}

/// The folders a program needs to be readable in the sandbox: its own,
/// and (for a link) the real one's.
pub fn program_dirs(program: &Path) -> Vec<PathBuf> {
    [
        Some(program.to_path_buf()),
        std::fs::canonicalize(program).ok(),
    ]
    .into_iter()
    .flatten()
    .filter_map(|p| p.parent().map(Path::to_path_buf))
    .collect()
}

/// The package a program was installed in, when it marks itself as one
/// (Codex's standalone install: `…/releases/VERSION/bin/codex`, with
/// `codex-package.json` in `…/releases/VERSION`): its files beside `bin`
/// are the program's too.
pub fn package_root(program: &Path) -> Option<PathBuf> {
    const MARKS: &[&str] = &["codex-package.json"];
    let real = std::fs::canonicalize(program).ok()?;
    real.ancestors()
        .skip(1)
        .take(3)
        .find(|d| MARKS.iter().any(|m| d.join(m).is_file()))
        .map(Path::to_path_buf)
}

/// A folder only this user can open.
pub fn private_dir(p: &Path) -> Result<(), String> {
    #[allow(unused_mut)] // set only on Unix
    let mut b = std::fs::DirBuilder::new();
    b.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut b, 0o700);
    b.create(p).map_err(|e| format!("{}: {e}", p.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_programs() {
        assert!(which("sh").is_some() || cfg!(windows));
        assert!(which("surely-not-a-program-here").is_none());
        let dirs = program_dirs(Path::new("/bin/sh"));
        assert!(dirs.iter().any(|d| d == Path::new("/bin")) || cfg!(windows));
        assert_eq!(package_root(Path::new("/bin/sh")), None);
    }

    /// Codex's standalone package, reached through links: its folder.
    #[cfg(unix)]
    #[test]
    fn finds_a_packages_folder() {
        let d = tempfile::tempdir().unwrap();
        let rel = d.path().join("packages/standalone/releases/1.0/");
        std::fs::create_dir_all(rel.join("bin")).unwrap();
        std::fs::create_dir_all(rel.join("codex-resources")).unwrap();
        std::fs::write(rel.join("codex-package.json"), "{}").unwrap();
        std::fs::write(rel.join("bin/codex"), "").unwrap();
        let current = d.path().join("packages/standalone/current");
        std::os::unix::fs::symlink(&rel, &current).unwrap();
        let link = d.path().join("codex");
        std::os::unix::fs::symlink(current.join("bin/codex"), &link).unwrap();
        let root = package_root(&link).unwrap();
        assert_eq!(root, std::fs::canonicalize(&rel).unwrap());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn killing_stops_the_whole_group() {
        let dir = tempfile::tempdir().unwrap();
        let pidfile = dir.path().join("pid");
        let mut cmd = Command::new("/bin/sh");
        cmd.arg("-c")
            .arg(format!("sleep 30 & echo $! > {}; wait", pidfile.display()));
        own_group(&mut cmd);
        let mut p = Proc::new(cmd.spawn().unwrap());
        let mut grandchild = 0;
        for _ in 0..100 {
            if let Ok(s) = std::fs::read_to_string(&pidfile)
                && let Ok(n) = s.trim().parse::<i32>()
            {
                grandchild = n;
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        assert!(grandchild > 0);
        p.kill().await;
        let mut gone = false;
        for _ in 0..100 {
            // SAFETY: signal 0 only checks the process exists.
            if unsafe { libc::kill(grandchild, 0) } != 0 {
                gone = true;
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        assert!(gone, "the grandchild was stopped too");
    }
}
