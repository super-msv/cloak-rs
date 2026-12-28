//! Commands run sandboxed, with nothing to install.
//!
//! - **Linux, full**: a helper (cloak-code itself, started again) enters
//!   new user, mount, PID, IPC, UTS and network namespaces, builds a new
//!   root view (the system read-only, the project and any `allow_write`
//!   folders writable, a private home and `/tmp`, files that run outside
//!   the sandbox such as `.git/hooks` read-only), then adds Landlock
//!   (writes only there; no signals out, no abstract or outside Unix
//!   sockets), seccomp (no mount, namespaces, bpf, perf, modules, kexec,
//!   keyrings, userfaultfd, io_uring, TIOCSTI; only Unix, IP and netlink
//!   sockets), no new privileges, no capabilities, a new session (no
//!   terminal), process and memory limits, and a clean environment. The
//!   network inside is loopback only, with `HTTP(S)_PROXY` pointing to
//!   cloak-code's proxy outside ([`crate::proxy`]), which goes through
//!   cloak's routes and logs every connection.
//! - **Linux, restricted**: where unprivileged user namespaces are off,
//!   Landlock and seccomp alone (with Landlock 4+, TCP connections only to
//!   the proxy's port; no UDP; Unix sockets only with Landlock 9+). Said
//!   plainly at the start and in the status line.
//! - **macOS**: `sandbox-exec` with a generated deny-by-default profile:
//!   writes only to the project and temporary folders, network only to the
//!   proxy, no Apple events, pasteboard or keychain.
//! - **Windows**: a job object (the whole tree is stopped with the command,
//!   limited, kept away from the desktop and clipboard). No file or network
//!   isolation: the proxy is only asked for, through the environment.
//!
//! It never weakens silently: [`Sandbox::label`], [`Sandbox::describe`]
//! and [`Sandbox::details`] say what's in force.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde::{Deserialize, Serialize};

pub mod devices;
#[cfg(target_os = "linux")]
pub mod linux;
#[cfg(any(target_os = "macos", test))]
pub mod macos;
#[cfg(target_os = "linux")]
pub mod overlay;
#[cfg(windows)]
pub mod windows;

/// How strong the sandbox is.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Level {
    /// Namespaces, Landlock, seccomp.
    Full,
    /// Landlock and seccomp, no namespaces (why: the reason).
    Restricted(String),
    /// macOS's sandbox profile.
    MacProfile,
    /// A Windows job object.
    Job,
    /// None (why).
    Off(String),
}

/// The network inside.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Net {
    /// Only through the proxy.
    Proxy {
        /// Its port on 127.0.0.1 (inside the sandbox, and outside it
        /// without namespaces).
        port: u16,
        /// The socket it listens on (Linux: what the inside port leads to).
        socket: Option<PathBuf>,
        /// `user:password` for it.
        auth: String,
    },
    /// None.
    None,
}

/// What a sandboxed command may touch.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Policy {
    /// The project: writable.
    pub workspace: PathBuf,
    /// More writable folders (and files).
    pub writable: Vec<PathBuf>,
    /// More folders shown read-only: toolchains in your home (`~/.cargo`...)
    /// and the folders of programs it runs.
    pub home_readable: Vec<PathBuf>,
    /// Your home folder (replaced by an empty private one, unless
    /// `real_home`).
    pub home: PathBuf,
    /// Show the real home folder, read-only (for programs that need their
    /// own settings there).
    pub real_home: bool,
    /// Hidden (shown empty) even with `real_home`: cloak's own settings,
    /// SSH, GnuPG and cloud keys.
    #[serde(default)]
    pub hidden: Vec<PathBuf>,
    /// The network.
    pub net: Net,
    /// Read-only even inside writable folders: files that run or load
    /// outside the sandbox later (`.git/hooks`, `.git/config`, `.cloak`,
    /// `.claude`, `.vscode`...). Linux (full) and macOS. A path inside one
    /// of `writable` (other than the project) is left writable.
    #[serde(default)]
    pub protected: Vec<PathBuf>,
    /// The protected folders that didn't exist when the policy was made
    /// (`.claude`, `.vscode`, git's hooks folder...): on Linux each
    /// command's sandbox makes an empty one and holds it read-only, so a
    /// command can't create it with something inside; macOS's rules cover
    /// paths that don't exist. Removed again, if still empty, when the
    /// session's sandbox goes ([`Sandbox`]'s drop).
    #[serde(default)]
    pub placeholders: Vec<PathBuf>,
    /// Unix sockets (or folders of them) made outside that commands may
    /// connect to. Others are refused where the system can tell them apart
    /// (Linux with Landlock 9+, macOS).
    #[serde(default)]
    pub sockets: Vec<PathBuf>,
    /// Process and memory limits.
    #[serde(default)]
    pub limits: Limits,
    /// Where the sandbox can't keep the network to cloak's proxy: what
    /// holds instead (unset: it can, or nothing was decided).
    #[serde(default)]
    pub unenforced: Option<Unenforced>,
    /// Pass the real `LANG`, `LC_*` and `TZ` on (`[sandbox] real_locale`);
    /// otherwise the persona's.
    #[serde(default)]
    pub real_locale: bool,
    /// The identity commands see (`[identity]`): user name, machine name,
    /// time zone and language. UTC, `C.UTF-8`, `user` and `sandbox` unless
    /// set otherwise.
    #[serde(default)]
    pub persona: cloak_reqwest::persona::Persona,
    /// Folders shown read-only at another path (real, shown), in the full
    /// Linux sandbox only: a CLI agent sees the project as
    /// `/home/user/project`, not where it really is. Paths in the
    /// command, its folder and its environment are moved the same way.
    #[serde(default)]
    pub shown_at: Vec<(PathBuf, PathBuf)>,

    /// The repository's shared git folder, when the project is a linked
    /// worktree (`git worktree add`, `cloak-code --worktree`): writable so
    /// commits work, its hooks and settings held read-only like a
    /// project's own `.git` ([`shared_git`]).
    #[serde(default)]
    pub shared_git: Option<PathBuf>,
    /// Run the command over an overlay of the project (Linux, full
    /// sandbox, `[sandbox] overlay`): what it changes lands in a folder of
    /// cloak-code's, which applies it afterwards and so knows each change
    /// exactly ([`Sandbox::command_tracked`]).
    #[serde(default)]
    pub overlay: Option<Overlay>,
    /// Devices commands may use (`[sandbox] allow`, `/sandbox allow`, a
    /// command's own approved `devices`): none by default
    /// ([`devices`]).
    #[serde(default)]
    pub devices: Vec<devices::Allow>,
    /// A display of its own instead of yours (the computer-use desktop's
    /// virtual one): with the `display` device allowed, commands get it
    /// (its socket, and its cookie read-only), never your Wayland or X11
    /// session.
    #[serde(default)]
    pub display: Option<OwnDisplay>,
}

/// A display commands use instead of yours ([`Policy::display`]).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OwnDisplay {
    /// `:N`.
    pub display: String,
    /// Its cookie's file.
    pub xauthority: PathBuf,
}

impl Policy {
    /// What the devices' plan reads for `var`: the own display's, where
    /// there is one, else yours.
    pub fn display_var(&self, var: &str) -> Option<String> {
        match (&self.display, var) {
            (Some(d), "DISPLAY") => Some(d.display.clone()),
            (Some(d), "XAUTHORITY") => Some(d.xauthority.to_string_lossy().into_owned()),
            (Some(_), "WAYLAND_DISPLAY") => None,
            _ => std::env::var(var).ok(),
        }
    }
}

/// An overlay for one command (Linux): the project is the lower layer.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Overlay {
    /// Where the command's changes go.
    pub upper: PathBuf,
    /// Overlayfs's own work folder (same file system as `upper`).
    pub work: PathBuf,
    /// Folders of the project shown as they are, not through the
    /// overlay: `.git` and ignored build folders (`target`,
    /// `node_modules`), which commands write straight to.
    pub direct: Vec<PathBuf>,
}

/// Where the sandbox can't keep commands' network to cloak's proxy
/// (Windows, Linux without user namespaces below Landlock 4, other
/// systems, or no sandbox): what holds instead. Never in the clear
/// automatically.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Unenforced {
    /// Nothing does: commands don't start (the text says how to let them).
    Refused(String),
    /// The system-wide cloak VPN's kill switch keeps every connection on
    /// this machine in the VPN.
    SystemVpn,
    /// You allowed direct connections (`--direct-commands`, `--direct`).
    Allowed,
}

/// The proxy variables a command gets: the six that point at cloak's
/// proxy, then the two that leave nothing out of it.
const PROXY_VARS: [&str; 8] = [
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "http_proxy",
    "https_proxy",
    "all_proxy",
    "NO_PROXY",
    "no_proxy",
];

/// How to start the system-wide cloak VPN, for this system.
pub fn system_vpn_command() -> &'static str {
    if cfg!(windows) {
        "cloak up (in an Administrator terminal)"
    } else {
        "sudo cloak up"
    }
}

/// What to do where the sandbox can't keep `what`'s network to cloak's
/// proxy: the two ways to allow it, said exactly.
pub fn unenforced_fix() -> String {
    format!(
        "start the system-wide cloak VPN (`{}`), which keeps every connection on this machine \
         in the VPN, or allow direct connections for commands: --direct-commands (or \
         CLOAK_CODE_DIRECT_COMMANDS=1, or `direct_commands = true` under [sandbox] in \
         code.toml; --direct allows them for the model too)",
        system_vpn_command()
    )
}

/// What holds where the network can't be enforced (`enforced` false):
/// the system VPN, else your opt-in, else nothing (commands refused, with
/// `what` and `sandbox` named in the reason). `None` where it's enforced.
pub fn unenforced(
    enforced: bool,
    system_vpn: bool,
    allowed: bool,
    sandbox: &str,
) -> Option<Unenforced> {
    if enforced {
        None
    } else if system_vpn {
        Some(Unenforced::SystemVpn)
    } else if allowed {
        Some(Unenforced::Allowed)
    } else {
        Some(Unenforced::Refused(format!(
            "commands don't run: this sandbox ({sandbox}) can't keep their network to cloak's \
             proxy, so they could connect directly, from your IP address. To run them, {}",
            unenforced_fix()
        )))
    }
}

/// Limits for a sandboxed command (Linux: rlimits; Windows: the job).
/// `None` is the default; `Some(u64::MAX)` is no limit.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Limits {
    /// Processes and threads at once. Default 4096.
    pub processes: Option<u64>,
    /// Memory, in bytes (Linux: each process's data; Windows: the whole
    /// job). Default: three quarters of this machine's memory.
    pub memory: Option<u64>,
    /// The largest file a command may write, in bytes. Default: no limit
    /// (a warning is shown when the project's disk runs low instead).
    pub file_size: Option<u64>,
}

/// The default process limit.
pub const DEFAULT_PROCESSES: u64 = 4096;

impl Limits {
    /// The process limit in force (`None`: unlimited).
    pub fn processes(&self) -> Option<u64> {
        match self.processes {
            None => Some(DEFAULT_PROCESSES),
            Some(u64::MAX) => None,
            Some(n) => Some(n),
        }
    }

    /// The memory limit in force (`None`: unlimited or unknown).
    pub fn memory(&self) -> Option<u64> {
        match self.memory {
            None => total_memory().map(|m| m / 4 * 3),
            Some(u64::MAX) => None,
            Some(n) => Some(n),
        }
    }

    /// The file size limit in force.
    pub fn file_size(&self) -> Option<u64> {
        self.file_size.filter(|n| *n != u64::MAX)
    }
}

/// This machine's memory, in bytes.
pub fn total_memory() -> Option<u64> {
    #[cfg(target_os = "linux")]
    {
        // SAFETY: sysinfo into a zeroed struct.
        let mut s: libc::sysinfo = unsafe { std::mem::zeroed() };
        if unsafe { libc::sysinfo(&mut s) } == 0 {
            return Some(s.totalram as u64 * s.mem_unit.max(1) as u64);
        }
        None
    }
    #[cfg(windows)]
    {
        windows::total_memory()
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    {
        None
    }
}

/// Home-folder files that hold secrets: hidden (shown empty) wherever the
/// sandbox shows that part of the home folder.
pub const SECRETS: &[&str] = &[
    ".ssh",
    ".gnupg",
    ".aws",
    ".azure",
    ".config/gcloud",
    ".config/gh",
    ".config/hub",
    ".config/op",
    ".kube",
    ".docker",
    ".netrc",
    ".git-credentials",
    ".config/git/credentials",
    ".cargo/credentials",
    ".cargo/credentials.toml",
    ".npmrc",
    ".yarnrc.yml",
    ".pypirc",
    ".gem/credentials",
    ".terraform.d/credentials.tfrc.json",
    ".password-store",
    ".local/share/keyrings",
    ".vault-token",
];

/// Project folders that run or configure things outside the sandbox,
/// held read-only even when they don't exist yet ([`placeholders`]).
pub const PROTECTED_FOLDERS: &[&str] = &[".git", ".claude", ".cloak", ".vscode", ".idea", ".husky"];

/// The protected folders of `workspace` that don't exist (yet): the ones
/// in [`PROTECTED_FOLDERS`], and git's configured hooks folder
/// (`core.hooksPath`, husky's `.husky/_`) when it's in the project.
///
/// Not covered: files git hooks or tools run from the work tree that
/// aren't in those folders (pre-commit's `.pre-commit-config.yaml` with
/// `repo: local`, lefthook's `lefthook.yml`, scripts a hook calls). The
/// edit and write tools ask before changing protected paths; commands
/// can change those files.
pub fn placeholders(workspace: &Path) -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = PROTECTED_FOLDERS
        .iter()
        .map(|f| workspace.join(f))
        .collect();
    if let Some(h) = hooks_path(&git_config(workspace), workspace) {
        v.push(h);
    }
    // Git's own hooks folders, made when missing so they can be held
    // read-only (Linux): taken away again like the others.
    if std::fs::symlink_metadata(workspace.join(".git")).is_ok_and(|m| m.is_dir()) {
        v.push(workspace.join(".git/hooks"));
    }
    if let Some(common) = shared_git(workspace) {
        v.push(common.join("hooks"));
    }
    v.retain(|p| std::fs::symlink_metadata(p).is_err());
    v
}

/// The git settings file that holds for `workspace`: its `.git/config`,
/// or a linked worktree's shared one.
fn git_config(workspace: &Path) -> PathBuf {
    match shared_git(workspace) {
        Some(common) => common.join("config"),
        None => workspace.join(".git/config"),
    }
}

/// The repository's shared git folder, when `workspace` is a linked
/// worktree: its `.git` file names the worktree's own git folder
/// (`gitdir: …/.git/worktrees/NAME`), whose `commondir` names the shared
/// one. `None` for anything else.
pub fn shared_git(workspace: &Path) -> Option<PathBuf> {
    let dot = workspace.join(".git");
    if !std::fs::symlink_metadata(&dot).ok()?.is_file() {
        return None;
    }
    let text = std::fs::read_to_string(&dot).ok()?;
    let own = text.lines().find_map(|l| l.strip_prefix("gitdir:"))?.trim();
    let own = workspace.join(own);
    let common = std::fs::read_to_string(own.join("commondir")).ok()?;
    let common = std::fs::canonicalize(own.join(common.trim())).ok()?;
    common.join("HEAD").exists().then_some(common)
}

/// A git folder's hooks and settings (and its submodules' and
/// worktrees'), which run programs outside the sandbox later.
fn git_dir_protected(git: &Path, workspace: &Path, v: &mut Vec<PathBuf>) {
    let is_dir = |p: &Path| {
        std::fs::symlink_metadata(p)
            .map(|m| m.is_dir())
            .unwrap_or(false)
    };
    v.push(git.join("hooks"));
    for f in ["config", "config.worktree", "info/attributes"] {
        v.push(git.join(f));
    }
    // Submodules' and worktrees' own hooks and settings.
    let mut stack = vec![(git.join("modules"), 0)];
    while let Some((dir, depth)) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&dir) else {
            continue;
        };
        for e in rd.flatten() {
            let p = e.path();
            if !is_dir(&p) {
                continue;
            }
            if p.join("HEAD").exists() {
                v.extend([p.join("hooks"), p.join("config")]);
            }
            if depth < 4 {
                stack.push((p.join("modules"), depth + 1));
                stack.push((p, depth + 1));
            }
        }
    }
    if let Ok(rd) = std::fs::read_dir(git.join("worktrees")) {
        for e in rd.flatten() {
            v.push(e.path().join("config.worktree"));
        }
    }
    if let Some(h) = hooks_path(&git.join("config"), workspace) {
        v.push(h);
    }
}

/// Paths in a project that run or load outside the sandbox later: git's
/// hooks and settings (`core.fsmonitor`, `core.hooksPath` and aliases run
/// programs), cloak's and the claude CLI's project settings, editor tasks,
/// direnv. The ones that exist (and `.git/hooks`, made when missing), and
/// the protected folders that don't ([`placeholders`]).
pub fn protected_paths(workspace: &Path) -> Vec<PathBuf> {
    let mut v = Vec::new();
    let git = workspace.join(".git");
    let is_dir = |p: &Path| {
        std::fs::symlink_metadata(p)
            .map(|m| m.is_dir())
            .unwrap_or(false)
    };
    if is_dir(&git) {
        git_dir_protected(&git, workspace, &mut v);
    } else if git.exists() {
        // A worktree's or submodule's `.git` file: where git looks.
        v.push(git.clone());
        // A linked worktree's shared git folder: writable (commits), its
        // hooks and settings not.
        if let Some(common) = shared_git(workspace) {
            git_dir_protected(&common, workspace, &mut v);
        }
    }
    // (An existing .git is pinned, its hooks and settings held, above.)
    for f in PROTECTED_FOLDERS.iter().chain(&[".mcp.json", ".envrc"]) {
        if *f != ".git" {
            v.push(workspace.join(f));
        }
    }
    v.retain(|p| p.ends_with(".git/hooks") || std::fs::symlink_metadata(p).is_ok());
    v.extend(placeholders(workspace));
    // A link's target too, when it's in the project (the link itself can't
    // be held read-only; its target can).
    let targets: Vec<PathBuf> = v
        .iter()
        .filter(|p| std::fs::symlink_metadata(p).is_ok_and(|m| m.file_type().is_symlink()))
        .filter_map(|p| std::fs::canonicalize(p).ok())
        .filter(|t| t.starts_with(workspace))
        .collect();
    v.extend(targets);
    v.sort();
    v.dedup();
    v
}

/// `core.hooksPath` from a git config file, when it's in the project.
pub(crate) fn hooks_path(config: &Path, workspace: &Path) -> Option<PathBuf> {
    let text = std::fs::read_to_string(config).ok()?;
    let mut core = false;
    let mut found = None;
    for line in text.lines() {
        let l = line.trim();
        if l.starts_with('[') {
            let name = l.trim_start_matches('[').trim_end_matches(']').trim();
            core = name.eq_ignore_ascii_case("core");
            continue;
        }
        if core
            && let Some((k, v)) = l.split_once('=')
            && k.trim().eq_ignore_ascii_case("hookspath")
        {
            found = Some(v.trim().trim_matches('"').to_string());
        }
    }
    let v = found?;
    let p = match v.strip_prefix("~/") {
        Some(rest) => PathBuf::from(std::env::var_os("HOME")?).join(rest),
        None => workspace.join(v),
    };
    p.starts_with(workspace).then_some(p)
}

static PERSONA: std::sync::RwLock<Option<cloak_reqwest::persona::Persona>> =
    std::sync::RwLock::new(None);

/// Sets the identity every policy made from now on presents
/// ([`Policy::persona`]): the session's `[identity]`, once, at the start,
/// so commands, hooks, MCP servers, CLI agents and the browser agree.
pub fn present(persona: cloak_reqwest::persona::Persona) {
    *PERSONA.write().unwrap_or_else(|e| e.into_inner()) = Some(persona);
}

/// The identity policies present: [`present`]'s, or the default.
pub fn presented() -> cloak_reqwest::persona::Persona {
    PERSONA
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
        .unwrap_or_default()
}

impl Policy {
    /// For a project, with the toolchain folders of your home that exist.
    pub fn new(workspace: &Path, writable: Vec<PathBuf>, net: Net) -> Policy {
        let home = std::env::var_os("HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("/nonexistent"));
        let home_readable = [
            ".cargo",
            ".rustup",
            ".local/bin",
            ".local/lib",
            ".local/share/mise",
            ".nvm",
            ".pyenv",
            ".bun",
            ".deno",
            "go",
            ".sdkman",
            ".gitconfig",
            ".config/git",
        ]
        .iter()
        .map(|d| home.join(d))
        .filter(|p| p.exists())
        .collect();
        // Secrets, and the coding CLIs' sign-ins (a CLI agent gets a copy
        // in a home of its own, never these).
        let mut hidden: Vec<PathBuf> = SECRETS
            .iter()
            .chain(crate::permissions::CLI_CREDENTIALS)
            .map(|d| home.join(d))
            .collect();
        if let Some(c) = cloak_reqwest::envfile::config_dir() {
            hidden.push(c);
        }
        hidden.retain(|p| p.exists());
        // Where links lead, too (dotfiles kept elsewhere).
        let targets: Vec<PathBuf> = hidden
            .iter()
            .filter_map(|p| std::fs::canonicalize(p).ok())
            .filter(|t| !hidden.contains(t))
            .collect();
        hidden.extend(targets);
        let mut home_readable: Vec<PathBuf> = home_readable;
        // cloak-code itself (the claude CLI's MCP relay runs it).
        if let Some(dir) = std::env::current_exe()
            .ok()
            .and_then(|e| e.parent().map(Path::to_path_buf))
        {
            home_readable.push(dir);
        }
        Policy {
            workspace: workspace.to_path_buf(),
            writable,
            home_readable,
            home,
            real_home: false,
            hidden,
            net,
            protected: protected_paths(workspace),
            placeholders: placeholders(workspace),
            sockets: Vec::new(),
            limits: Limits::default(),
            unenforced: None,
            real_locale: false,
            persona: presented(),
            shown_at: Vec::new(),

            shared_git: shared_git(workspace),
            overlay: None,
            devices: Vec::new(),
            display: None,
        }
    }

    /// The environment a command gets with no sandbox (`--no-sandbox`,
    /// `[sandbox] enabled = false`): the clean one ([`Policy::env`]: none
    /// of your other variables, which may hold tokens), with what
    /// services need to work as they do from your terminal: your session
    /// (`XDG_RUNTIME_DIR`, the session bus, for `systemd-run --user`),
    /// and this machine left out of cloak's proxy (`NO_PROXY`), since
    /// nothing holds commands to the proxy here and a connection to this
    /// machine never leaves it. Where you allowed direct connections
    /// (`--direct`, `--direct-commands`), no proxy at all: a server the
    /// agent restarts connects as it does from your terminal.
    pub fn env_unsandboxed(&self, extra: &[(String, String)]) -> Vec<(String, String)> {
        let mut env = self.env(&[]);
        for k in SESSION {
            if let Ok(v) = std::env::var(k) {
                env.push((k.to_string(), v));
            }
        }
        if matches!(self.unenforced, Some(Unenforced::Allowed)) {
            env.retain(|(k, _)| !PROXY_VARS.contains(&k.as_str()));
        } else if matches!(self.net, Net::Proxy { .. }) {
            env.retain(|(k, _)| k != "NO_PROXY" && k != "no_proxy");
            env.push(("NO_PROXY".into(), LOOPBACK.into()));
            env.push(("no_proxy".into(), LOOPBACK.into()));
        }
        env.extend(extra.iter().cloned());
        env
    }

    /// The environment a command gets: a few safe variables from ours,
    /// the proxy, and `extra` (secrets it referenced). Nothing that names
    /// you or this machine: the user, locale and time zone are the
    /// persona's (`user`, `C.UTF-8` and `UTC` by default) unless
    /// `real_locale`.
    pub fn env(&self, extra: &[(String, String)]) -> Vec<(String, String)> {
        let mut env: Vec<(String, String)> = Vec::new();
        for k in [
            "PATH",
            "TERM",
            "COLORTERM",
            "NO_COLOR",
            "CARGO_HOME",
            "RUSTUP_HOME",
            "GOPATH",
            "GOROOT",
            "JAVA_HOME",
            "SHELL",
        ] {
            if let Ok(v) = std::env::var(k) {
                env.push((k.into(), v));
            }
        }
        if !cfg!(windows) {
            env.push(("USER".into(), self.persona.user.clone()));
            env.push(("LOGNAME".into(), self.persona.user.clone()));
        }
        if self.real_locale {
            for k in ["LANG", "LANGUAGE", "TZ"] {
                if let Ok(v) = std::env::var(k) {
                    env.push((k.into(), v));
                }
            }
            for (k, v) in std::env::vars() {
                if k.starts_with("LC_") {
                    env.push((k, v));
                }
            }
        } else {
            env.push(("LANG".into(), self.persona.lang()));
            env.push(("TZ".into(), self.persona.timezone.clone()));
        }
        if cfg!(windows) {
            // What Windows programs need to start at all (Winsock wants
            // SystemRoot), and where their temporary files go.
            for k in WINDOWS_ENV {
                if let Ok(v) = std::env::var(k) {
                    let v = if *k == "USERNAME" {
                        self.persona.user.clone()
                    } else {
                        v
                    };
                    env.push((k.to_string(), v));
                }
            }
        } else {
            env.push(("HOME".into(), self.home.to_string_lossy().into_owned()));
            env.push(("TMPDIR".into(), "/tmp".into()));
        }
        if let Net::Proxy { port, auth, .. } = &self.net {
            let url = format!("http://{auth}@127.0.0.1:{port}");
            for k in &PROXY_VARS[..6] {
                env.push((k.to_string(), url.clone()));
            }
            env.push(("NO_PROXY".into(), String::new()));
            env.push(("no_proxy".into(), String::new()));
        }
        env.extend(extra.iter().cloned());
        env
    }
}

/// What `NO_PROXY` leaves out of cloak's proxy without a sandbox: this
/// machine.
pub const LOOPBACK: &str = "localhost,127.0.0.1,::1";

/// Your session's variables commands get without a sandbox, so services
/// they start or restart (`systemd-run --user`, `systemctl --user`) work.
const SESSION: &[&str] = &["XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS"];

/// The user name commands see by default (`USER`, `LOGNAME`; `USERNAME`
/// on Windows; and in the full sandbox, `whoami`): not yours. `[identity]
/// user` changes it ([`Policy::persona`]).
pub const NEUTRAL_USER: &str = cloak_reqwest::persona::DEFAULT_USER;

/// The host name commands see by default in the full sandbox (`hostname`,
/// `/etc/hostname`).
pub const NEUTRAL_HOST: &str = cloak_reqwest::persona::DEFAULT_HOSTNAME;

/// The variables a Windows command keeps (none of them secret).
const WINDOWS_ENV: &[&str] = &[
    "SystemRoot",
    "SystemDrive",
    "windir",
    "ComSpec",
    "PATHEXT",
    "TEMP",
    "TMP",
    "USERPROFILE",
    "USERNAME",
    "HOMEDRIVE",
    "HOMEPATH",
    "APPDATA",
    "LOCALAPPDATA",
    "ProgramData",
    "ProgramFiles",
    "ProgramFiles(x86)",
    "ProgramW6432",
    "CommonProgramFiles",
    "CommonProgramFiles(x86)",
    "NUMBER_OF_PROCESSORS",
    "PROCESSOR_ARCHITECTURE",
    "OS",
];

/// How commands run.
pub struct Sandbox {
    level: Level,
    policy: Option<Policy>,
    /// The program that turns into the sandbox helper (cloak-code itself).
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    exe: PathBuf,
    #[cfg(windows)]
    jobs: std::sync::Mutex<Vec<windows::Job>>,
    overlay: OverlayState,
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    overlay_dir: Option<Arc<OverlayDir>>,
    /// The devices allowed now (the policy's, then `/sandbox allow`'s):
    /// shared with the copies for subagents and worktrees.
    allowed: Arc<std::sync::RwLock<Vec<devices::Allow>>>,
}

/// Overlay rewind (`[sandbox] overlay = true`): whether what commands
/// change in the project is captured exactly, so `/rewind` can undo it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OverlayState {
    /// Not asked for: commands' changes are found by scanning the
    /// project before and after.
    Off,
    /// On: commands run over an overlay of the project.
    On,
    /// Asked for, but not available here (why): scanning instead.
    Unavailable(String),
}

/// The folder each command's overlay is made in, removed with the
/// session.
pub struct OverlayDir {
    base: PathBuf,
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    next: std::sync::atomic::AtomicU64,
}

impl Drop for OverlayDir {
    fn drop(&mut self) {
        remove_tree(&self.base);
    }
}

/// Removes a folder of cloak-code's own, even one overlayfs left without
/// permissions (its work folder).
pub fn remove_tree(dir: &Path) {
    let failed = std::fs::remove_dir_all(dir).is_err();
    #[cfg(unix)]
    if failed {
        use std::os::unix::fs::PermissionsExt;
        let mut stack = vec![dir.to_path_buf()];
        while let Some(d) = stack.pop() {
            if std::fs::symlink_metadata(&d).is_ok_and(|m| m.is_dir()) {
                let _ = std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700));
                for e in std::fs::read_dir(&d).into_iter().flatten().flatten() {
                    stack.push(e.path());
                }
            }
        }
        let _ = std::fs::remove_dir_all(dir);
    }
    #[cfg(not(unix))]
    let _ = failed;
}

/// One command's overlay, while its changes wait to be applied. Its
/// folder goes when it's dropped.
pub struct Tracked {
    dir: PathBuf,
    /// Where the command's changes are.
    pub upper: PathBuf,
    /// The project (links resolved).
    pub root: PathBuf,
    /// Paths of the project never applied from the overlay: the folders
    /// shown directly, and the protected ones (read-only inside; only the
    /// sandbox's placeholders can show up there).
    pub skip: Vec<PathBuf>,
}

impl Drop for Tracked {
    fn drop(&mut self) {
        remove_tree(&self.dir);
    }
}

/// Whether overlayfs's mount options can name `p` (no `,`, `:` or `\`).
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn overlay_safe(p: &Path) -> bool {
    p.to_str().is_some_and(|s| !s.contains([',', ':', '\\']))
}

/// The folders of `workspace` a command's overlay shows directly: `.git`
/// (a folder), and top-level folders git ignores (build output such as
/// `target` or `node_modules`), whose changes the checkpoints don't
/// track anyway and which can be large.
pub fn overlay_direct(workspace: &Path) -> Vec<PathBuf> {
    let mut v = Vec::new();
    let git = workspace.join(".git");
    if std::fs::symlink_metadata(&git).is_ok_and(|m| m.is_dir()) {
        v.push(git);
    }
    let mut b = ignore::gitignore::GitignoreBuilder::new(workspace);
    b.add(workspace.join(".gitignore"));
    b.add(workspace.join(".git/info/exclude"));
    let Ok(ig) = b.build() else {
        return v;
    };
    for e in std::fs::read_dir(workspace).into_iter().flatten().flatten() {
        let p = e.path();
        if e.file_type().is_ok_and(|t| t.is_dir()) && ig.matched(&p, true).is_ignore() {
            v.push(p);
        }
    }
    v
}

impl Drop for Sandbox {
    /// Takes away the placeholder folders the sandbox made for protected
    /// folders that didn't exist, when they're still empty (deepest
    /// first): the project is left as it was found.
    fn drop(&mut self) {
        let Some(p) = &self.policy else { return };
        // Not those another session's sandbox holds.
        crate::leftovers::remove_placeholders(&p.placeholders);
    }
}

/// The variable that starts the helper (Linux): the policy, as JSON.
pub const HELPER_ENV: &str = "CLOAK_CODE_SANDBOX";

/// Call first thing in `main`, before any threads start: when this process
/// was started as the sandbox helper, it becomes the sandboxed command and
/// never returns. Otherwise it does nothing.
pub fn helper_main() {
    #[cfg(target_os = "linux")]
    linux::helper_main();
}

/// The shell commands run in.
fn shell() -> (String, &'static str) {
    if cfg!(windows) {
        ("cmd.exe".into(), "/C")
    } else {
        ("/bin/sh".into(), "-c")
    }
}

impl Sandbox {
    /// No sandbox, saying why.
    pub fn off(why: &str) -> Sandbox {
        Sandbox {
            level: Level::Off(why.into()),
            policy: None,
            exe: PathBuf::new(),
            #[cfg(windows)]
            jobs: Default::default(),
            overlay: OverlayState::Off,
            overlay_dir: None,
            allowed: Arc::default(),
        }
    }

    /// The strongest sandbox this machine allows, tried for real.
    pub fn detect(policy: Policy) -> Sandbox {
        Sandbox::detect_with(policy, std::env::current_exe().unwrap_or_default())
    }

    /// The same, with `exe` as the helper (a program whose `main` calls
    /// [`helper_main`] first).
    pub fn detect_with(policy: Policy, exe: PathBuf) -> Sandbox {
        let level = Sandbox::probe(&policy, &exe);
        Sandbox::with_level(policy, exe, level)
    }

    #[cfg(target_os = "linux")]
    fn probe(policy: &Policy, exe: &Path) -> Level {
        linux::probe(policy, exe)
    }

    #[cfg(target_os = "macos")]
    fn probe(_policy: &Policy, _exe: &Path) -> Level {
        if Path::new("/usr/bin/sandbox-exec").exists() {
            Level::MacProfile
        } else {
            Level::Off("sandbox-exec is missing".into())
        }
    }

    #[cfg(windows)]
    fn probe(_policy: &Policy, _exe: &Path) -> Level {
        Level::Job
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    fn probe(_policy: &Policy, _exe: &Path) -> Level {
        Level::Off("no sandbox for this system yet".into())
    }

    /// A sandbox at a given level, without probing (for tests, and to
    /// force the restricted one).
    pub fn with_level(policy: Policy, exe: PathBuf, level: Level) -> Sandbox {
        let allowed = Arc::new(std::sync::RwLock::new(policy.devices.clone()));
        Sandbox {
            level,
            policy: Some(policy),
            exe,
            #[cfg(windows)]
            jobs: Default::default(),
            overlay: OverlayState::Off,
            overlay_dir: None,
            allowed,
        }
    }

    /// The devices commands may use now ([`devices`]).
    pub fn allowed(&self) -> Vec<devices::Allow> {
        self.allowed
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Lets commands use more devices from now on (`/sandbox allow`), in
    /// this sandbox and its copies (subagents', worktrees').
    pub fn allow(&self, more: &[devices::Allow]) {
        let mut a = self.allowed.write().unwrap_or_else(|e| e.into_inner());
        devices::merge(&mut a, more);
    }

    /// Takes devices away again (`/sandbox deny`).
    pub fn disallow(&self, these: &[devices::Allow]) {
        self.allowed
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|a| !these.contains(a));
    }

    /// Where allowing devices doesn't decide what commands can reach
    /// (everything but the full Linux sandbox): what holds instead.
    pub fn devices_note(&self) -> Option<String> {
        devices_note_at(&self.level)
    }

    /// The policy a command runs with: the session's devices, and
    /// `extra` (one command's approved ones), in it.
    #[cfg_attr(not(any(target_os = "linux", target_os = "macos")), allow(dead_code))]
    fn policy_for(&self, policy: &Policy, extra: &[devices::Allow]) -> Policy {
        let mut p = policy.clone();
        p.devices = self.allowed();
        devices::merge(&mut p.devices, extra);
        p
    }

    /// The same sandbox with another credential for its proxy (a
    /// subagent's, so its commands' connections are its own in the audit
    /// log). None when commands don't go through a proxy.
    pub fn with_auth(&self, auth: &str) -> Option<Sandbox> {
        let mut policy = self.policy.clone()?;
        let Net::Proxy { auth: a, .. } = &mut policy.net else {
            return None;
        };
        *a = auth.to_string();
        let mut s = Sandbox::with_level(policy, self.exe.clone(), self.level.clone());
        s.overlay = self.overlay.clone();
        s.overlay_dir = self.overlay_dir.clone();
        s.allowed = self.allowed.clone();
        Some(s)
    }

    /// The same kind of sandbox (its level, its helper) for another
    /// policy: the browser's, say. Off stays off.
    pub fn for_policy(&self, policy: Policy) -> Sandbox {
        match &self.level {
            Level::Off(why) => Sandbox::off(why),
            level => Sandbox::with_level(policy, self.exe.clone(), level.clone()),
        }
    }

    /// The same sandbox for another project folder (a worktree): writable
    /// there instead, with its own protected paths, and its shared git
    /// folder's hooks and settings held read-only. Everything else (the
    /// network, limits, extra folders, overlay) is as it was.
    pub fn for_workspace(&self, workspace: &Path) -> Sandbox {
        let Some(mut policy) = self.policy.clone() else {
            return match &self.level {
                Level::Off(why) => Sandbox::off(why),
                _ => Sandbox::off("no policy"),
            };
        };
        policy.workspace = workspace.to_path_buf();
        policy.protected = protected_paths(workspace);
        policy.placeholders = placeholders(workspace);
        policy.shared_git = shared_git(workspace);
        let mut s = Sandbox::with_level(policy, self.exe.clone(), self.level.clone());
        s.overlay = self.overlay.clone();
        s.overlay_dir = self.overlay_dir.clone();
        s.allowed = self.allowed.clone();
        s
    }

    /// Overlay rewind: whether commands' changes are captured exactly.
    pub fn overlay(&self) -> &OverlayState {
        &self.overlay
    }

    /// Turns overlay rewind on (`[sandbox] overlay = true`), if this
    /// machine can: the full sandbox on Linux, with overlayfs in a user
    /// namespace (Linux 5.11+) on a file system with user extended
    /// attributes. Tried for real, in `base` (a private folder of the
    /// session's, removed with it). Otherwise it says why, and the scan
    /// stays.
    pub fn enable_overlay(&mut self, base: PathBuf) {
        self.overlay = match self.try_overlay(&base) {
            Ok(()) => {
                self.overlay_dir = Some(Arc::new(OverlayDir {
                    base,
                    next: Default::default(),
                }));
                OverlayState::On
            }
            Err(why) => {
                remove_tree(&base);
                OverlayState::Unavailable(why)
            }
        };
    }

    fn try_overlay(&self, base: &Path) -> Result<(), String> {
        if self.level != Level::Full {
            return Err(format!(
                "it needs the full sandbox (Linux with user namespaces); here it's {}",
                self.label()
            ));
        }
        #[cfg(target_os = "linux")]
        {
            let policy = self.policy.as_ref().ok_or("no sandbox policy")?;
            if !overlay_safe(&policy.workspace) || !overlay_safe(base) {
                return Err(
                    "the project's path, or the temporary folder's, has a comma, colon or \
                     backslash, which overlayfs can't take"
                        .into(),
                );
            }
            linux::probe_overlay(policy, &self.exe, base)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = base;
            Err("overlayfs is Linux only".into())
        }
    }

    /// [`Sandbox::command`], with the command's changes to the project
    /// captured exactly when overlay rewind is on: it then works on an
    /// overlay, and its changes wait in the returned [`Tracked`] until
    /// they're applied ([`crate::checkpoint::Journal::apply_overlay`]),
    /// after it ends. `None` when it's off (the command changes the
    /// project directly).
    pub fn command_tracked(
        &self,
        script: &str,
        cwd: &Path,
        env: &[(String, String)],
    ) -> Result<(tokio::process::Command, Option<Tracked>), String> {
        self.command_tracked_with(script, cwd, env, &[])
    }

    /// [`Sandbox::command_tracked`], with `extra` devices for this command
    /// alone (approved for it).
    pub fn command_tracked_with(
        &self,
        script: &str,
        cwd: &Path,
        env: &[(String, String)],
        extra: &[devices::Allow],
    ) -> Result<(tokio::process::Command, Option<Tracked>), String> {
        #[cfg(target_os = "linux")]
        if let (OverlayState::On, Some(dir), Some(policy), None) = (
            &self.overlay,
            &self.overlay_dir,
            &self.policy,
            self.refusal(),
        ) {
            let n = dir.next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let own = dir.base.join(n.to_string());
            let (upper, work) = (own.join("upper"), own.join("work"));
            if overlay_safe(&policy.workspace)
                && std::fs::create_dir_all(&upper).is_ok()
                && std::fs::create_dir_all(&work).is_ok()
            {
                let root =
                    std::fs::canonicalize(&policy.workspace).unwrap_or(policy.workspace.clone());
                let direct = overlay_direct(&policy.workspace);
                let mut skip = direct.clone();
                skip.extend(policy.protected.iter().cloned());
                skip.extend(policy.placeholders.iter().cloned());
                skip.extend(
                    policy
                        .writable
                        .iter()
                        .filter(|w| w.starts_with(&policy.workspace))
                        .cloned(),
                );
                let skip = skip
                    .into_iter()
                    .map(|p| match p.strip_prefix(&policy.workspace) {
                        Ok(rel) => root.join(rel),
                        Err(_) => p,
                    })
                    .collect();
                let mut p = self.policy_for(policy, extra);
                p.overlay = Some(Overlay {
                    upper: upper.clone(),
                    work,
                    direct,
                });
                let (sh, flag) = shell();
                let argv = [sh, flag.to_string(), script.to_string()];
                let cmd = linux::command(&self.exe, &p, &self.level, &argv, cwd, env)?;
                return Ok((
                    cmd,
                    Some(Tracked {
                        dir: own,
                        upper,
                        root,
                        skip,
                    }),
                ));
            }
            remove_tree(&own);
        }
        let (sh, flag) = shell();
        let argv = [sh, flag.to_string(), script.to_string()];
        Ok((self.command_argv_with(&argv, cwd, env, extra)?, None))
    }

    /// What's in force.
    pub fn level(&self) -> &Level {
        &self.level
    }

    /// Whether commands can't reach the network except as the policy says
    /// (no network, or only cloak's proxy): enforced by namespaces, the
    /// macOS profile, or Landlock's network rules, not just asked for in
    /// the environment.
    pub fn network_enforced(&self) -> bool {
        match &self.level {
            Level::Full | Level::MacProfile => true,
            Level::Restricted(_) => landlock_net(),
            Level::Job | Level::Off(_) => false,
        }
    }

    /// What holds where the network isn't enforced ([`Unenforced`]); `None`
    /// where it is, or where nothing was decided.
    pub fn unenforced(&self) -> Option<&Unenforced> {
        if self.network_enforced() {
            return None;
        }
        self.policy.as_ref()?.unenforced.as_ref()
    }

    /// Decides it, at the start of a session (see [`unenforced`]).
    pub fn set_unenforced(&mut self, u: Option<Unenforced>) {
        if let Some(p) = &mut self.policy {
            p.unenforced = u;
        }
    }

    /// Why commands don't start here, if they don't: the network can't be
    /// kept to cloak's proxy, and nothing else covers it.
    pub fn refusal(&self) -> Option<&str> {
        match self.unenforced() {
            Some(Unenforced::Refused(why)) => Some(why),
            _ => None,
        }
    }

    /// For the status line.
    pub fn label(&self) -> String {
        let level = match &self.level {
            Level::Full => "sandboxed",
            Level::Restricted(_) => "sandbox: no namespaces",
            Level::MacProfile => "sandboxed (macOS)",
            Level::Job => "sandbox: job only",
            Level::Off(_) => "no sandbox",
        };
        match self.unenforced() {
            None => level.into(),
            Some(Unenforced::SystemVpn) => format!("{level} · system VPN"),
            Some(Unenforced::Allowed) => format!("{level} · direct"),
            Some(Unenforced::Refused(_)) => format!("{level} · commands off"),
        }
    }

    /// What [`Sandbox::unenforced`] means, as a sentence (empty where the
    /// network is enforced).
    fn unenforced_note(&self) -> String {
        match self.unenforced() {
            None => String::new(),
            Some(Unenforced::SystemVpn) => " The system-wide cloak VPN is on, with its kill \
                switch: whatever they connect to goes through it."
                .into(),
            Some(Unenforced::Allowed) => " You allowed that (--direct-commands or --direct): \
                what they connect to sees your IP address."
                .into(),
            Some(Unenforced::Refused(why)) => {
                let mut c = why.chars();
                let first: String = c
                    .next()
                    .map(|f| f.to_uppercase().collect())
                    .unwrap_or_default();
                format!(" {first}{}.", c.as_str())
            }
        }
    }

    /// A sentence for the start of a session.
    pub fn describe(&self) -> String {
        format!("{}{}", self.describe_level(), self.unenforced_note())
    }

    fn describe_level(&self) -> String {
        let net = match self.policy.as_ref().map(|p| &p.net) {
            Some(Net::None) => "no network",
            _ => "network only through cloak's proxy",
        };
        match &self.level {
            Level::Full => format!(
                "Commands run sandboxed: the system read-only, only the project and /tmp \
                 writable (git hooks and settings read-only), a private home, other processes \
                 hidden, {net}{}.",
                landlock_note()
            ),
            Level::Restricted(why) => format!(
                "Commands run with Landlock and seccomp only ({why}): writes are limited to the \
                 project and /tmp, but there are no namespaces, so they can read your files \
                 (your secrets too) and see your processes, git hooks aren't protected{}{}. To \
                 get the full sandbox, allow unprivileged user namespaces.",
                if linux_net_restricted() {
                    ""
                } else {
                    ", and the network isn't limited to the proxy (Landlock 4+ needed)"
                },
                landlock_note()
            ),
            Level::MacProfile => format!(
                "Commands run under a deny-by-default sandbox profile: writes only to the \
                 project and temporary folders (git hooks and settings read-only), {net}, no \
                 Apple events, pasteboard or keychain; your files can be read (secrets hidden)."
            ),
            Level::Job => "Commands run in a job object (stopped together, limited, kept off \
                the desktop and clipboard), with no file or network isolation on Windows: \
                they can change any of your files, and the proxy is only asked for through \
                the environment, not enforced."
                .into(),
            Level::Off(why) if self.policy.is_some() => format!(
                "Commands run without a sandbox ({why}): they can change any of your files, \
                 reach localhost directly and use your session (systemctl --user, D-Bus), and \
                 cloak's proxy is only asked for through their environment (a clean one, \
                 without your other variables), not enforced."
            ),
            Level::Off(why) => format!("Commands run without a sandbox ({why})."),
        }
    }

    /// What's enforced, one line each (for `/permissions`).
    pub fn details(&self) -> Vec<String> {
        let Some(p) = &self.policy else {
            return vec![self.describe()];
        };
        let mut v = Vec::new();
        let net = match &p.net {
            Net::None => "none".to_string(),
            Net::Proxy { port, .. } => format!("only through cloak's proxy (127.0.0.1:{port})"),
        };
        let protected = if p.protected.is_empty() {
            "nothing to protect here".to_string()
        } else {
            p.protected
                .iter()
                .map(|x| {
                    x.strip_prefix(&p.workspace)
                        .unwrap_or(x)
                        .display()
                        .to_string()
                })
                .collect::<Vec<_>>()
                .join(", ")
        };
        let limits = format!(
            "{} processes, {} memory per process",
            p.limits
                .processes()
                .map_or("unlimited".into(), |n| n.to_string()),
            p.limits
                .memory()
                .map_or("unlimited".into(), |m| format!("{} MiB", m >> 20)),
        );
        match &self.level {
            Level::Full => {
                v.push("Sandbox: full (namespaces, Landlock, seccomp).".into());
                v.push(
                    "Files: system read-only; writable: the project, a private /tmp and home, \
                     allow_write folders; your home's secrets hidden."
                        .into(),
                );
                v.push(format!("Read-only in the project: {protected}."));
                v.push(format!(
                    "Network: {net}; loopback inside is the sandbox's own, abstract sockets \
                     and other machines unreachable."
                ));
                v.push(
                    "Processes: own PID namespace, no capabilities, no new privileges, no \
                     terminal (TIOCSTI refused), no mount, namespaces, keyrings, bpf or io_uring."
                        .into(),
                );
                v.push(format!("Limits: {limits}."));
                v.push(landlock_line(true));
                v.push(match &self.overlay {
                    OverlayState::On => {
                        "Overlay rewind: on (commands' changes captured exactly).".to_string()
                    }
                    OverlayState::Off => {
                        "Overlay rewind: off (`[sandbox] overlay = true` to capture commands' \
                         changes exactly)."
                            .to_string()
                    }
                    OverlayState::Unavailable(why) => {
                        format!("Overlay rewind: asked for, but not available here ({why}).")
                    }
                });
                if let Some(g) = &p.shared_git {
                    v.push(format!(
                        "A worktree: its shared git folder {} is writable, its hooks and settings \
                         read-only.",
                        g.display()
                    ));
                }
            }
            Level::Restricted(why) => {
                v.push(format!("Sandbox: restricted, no namespaces ({why})."));
                v.push(
                    "Files: writes only to the project, /tmp and allow_write folders; \
                     everything else can be read, your secrets too; git hooks not protected."
                        .into(),
                );
                v.push(if linux_net_restricted() {
                    format!("Network: TCP {net}; no UDP.")
                } else {
                    format!(
                        "Network: NOT enforced (Landlock 4+ needed): asked to use {net}; no UDP."
                    )
                });
                v.push(
                    "Processes: yours are visible; no capabilities, no new privileges, TIOCSTI, \
                     mount, namespaces, keyrings, bpf and io_uring refused."
                        .into(),
                );
                v.push(format!("Limits: {limits}."));
                v.push(landlock_line(false));
            }
            Level::MacProfile => {
                v.push("Sandbox: macOS profile (deny by default).".into());
                v.push(format!(
                    "Files: everything readable but your home's secrets; writable: the \
                     project, temporary folders, allow_write folders; read-only: {protected}."
                ));
                v.push(format!("Network: {net}; no other sockets."));
                v.push(
                    "Processes: signals only within the sandbox; no Apple events, pasteboard, \
                     keychain or window server; no resource limits."
                        .into(),
                );
            }
            Level::Job => {
                v.push("Sandbox: Windows job object only.".into());
                v.push("Files: NOT isolated: commands can change any of your files.".into());
                v.push(format!(
                    "Network: NOT enforced: commands are asked to use {net} (HTTP_PROXY), \
                     but can connect directly."
                ));
                v.push(format!(
                    "Processes: stopped together, no desktop, clipboard or other windows; \
                     limits: {limits} (memory for the whole job)."
                ));
            }
            Level::Off(_) => return vec![self.describe()],
        }
        let note = self.unenforced_note();
        if !note.is_empty() {
            v.push(note.trim().to_string());
        }
        v
    }

    /// The command that runs `script` in the sandbox, in `cwd`, with these
    /// extra environment variables.
    pub fn command(
        &self,
        script: &str,
        cwd: &Path,
        env: &[(String, String)],
    ) -> Result<tokio::process::Command, String> {
        let (sh, flag) = shell();
        self.command_argv(&[sh, flag.to_string(), script.to_string()], cwd, env)
    }

    /// The command that runs a program (`argv`) in the sandbox.
    pub fn command_argv(
        &self,
        argv: &[String],
        cwd: &Path,
        env: &[(String, String)],
    ) -> Result<tokio::process::Command, String> {
        self.command_argv_with(argv, cwd, env, &[])
    }

    /// [`Sandbox::command_argv`], with `extra` devices for this command
    /// alone.
    pub fn command_argv_with(
        &self,
        argv: &[String],
        cwd: &Path,
        env: &[(String, String)],
        extra: &[devices::Allow],
    ) -> Result<tokio::process::Command, String> {
        // Never in the clear automatically: where the network can't be
        // kept to the proxy, only the system VPN or your opt-in lets a
        // command start.
        if let Some(why) = self.refusal() {
            return Err(why.to_string());
        }
        let Some(policy) = &self.policy else {
            let mut cmd = tokio::process::Command::new(&argv[0]);
            cmd.args(&argv[1..]).current_dir(cwd);
            for key in cloak_reqwest::envfile::loaded() {
                cmd.env_remove(key);
            }
            cmd.envs(env.iter().map(|(k, v)| (k, v)));
            return Ok(cmd);
        };
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        let policy = &self.policy_for(policy, extra);
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        let _ = extra;
        match &self.level {
            #[cfg(target_os = "linux")]
            Level::Full | Level::Restricted(_) => {
                linux::command(&self.exe, policy, &self.level, argv, cwd, env)
            }
            #[cfg(target_os = "macos")]
            Level::MacProfile => Ok(macos::command(policy, argv, cwd, env)),
            // No sandbox: as your terminal runs it.
            Level::Off(_) => {
                let mut cmd = tokio::process::Command::new(&argv[0]);
                cmd.args(&argv[1..]).current_dir(cwd).env_clear();
                cmd.envs(policy.env_unsandboxed(env));
                Ok(cmd)
            }
            _ => {
                let mut cmd = tokio::process::Command::new(&argv[0]);
                cmd.args(&argv[1..]).current_dir(cwd).env_clear();
                cmd.envs(policy.env(env));
                // Started suspended, so nothing runs before it's in its job:
                // `adopt` puts it there and lets it go.
                #[cfg(windows)]
                if self.level == Level::Job {
                    cmd.creation_flags(windows::CREATE_SUSPENDED);
                }
                Ok(cmd)
            }
        }
    }

    /// Call right after spawning a command from [`Sandbox::command`] or
    /// [`Sandbox::command_argv`]. On Windows it starts suspended: this puts
    /// it in a job object and resumes it (or stops it, if the job can't be
    /// made: never unconfined). Elsewhere it does nothing.
    pub fn adopt(&self, _child: &tokio::process::Child) {
        #[cfg(windows)]
        if self.level == Level::Job
            && let Some(h) = _child.raw_handle()
            && let Some(pid) = _child.id()
        {
            let limits = self
                .policy
                .as_ref()
                .map(|p| p.limits.clone())
                .unwrap_or_default();
            match windows::Job::for_process(h, &limits) {
                Ok(job) => {
                    self.jobs.lock().unwrap().push(job);
                    if let Err(e) = windows::resume(pid) {
                        tracing::error!("couldn't resume the sandboxed command: {e}");
                        windows::terminate(h);
                    }
                }
                Err(e) => {
                    tracing::error!("couldn't put the command in a job object, stopped it: {e}");
                    windows::terminate(h);
                }
            }
        }
    }

    /// Spawns a command from [`Sandbox::command`] and adopts it.
    pub fn spawn(
        &self,
        cmd: &mut tokio::process::Command,
    ) -> std::io::Result<tokio::process::Child> {
        let child = cmd.spawn()?;
        self.adopt(&child);
        Ok(child)
    }

    /// The policy, if sandboxed.
    pub fn policy(&self) -> Option<&Policy> {
        self.policy.as_ref()
    }
}

/// [`Sandbox::devices_note`] for a level: `None` where allowing devices
/// is what decides (the full Linux sandbox), else what holds.
pub fn devices_note_at(level: &Level) -> Option<String> {
    match level {
        Level::Full => None,
        Level::MacProfile => Some(
            "macOS: the gpu (Metal), audio, serial and usb groups and /dev paths open what \
             the profile can; camera, display and kvm aren't available; commands can read \
             the Mac's serial number through system tools"
                .into(),
        ),
        Level::Restricted(_) => Some(
            "this restricted sandbox (no namespaces) can't hide devices or hardware details: \
             commands can open every device your user can and read /sys (serial numbers, MAC \
             addresses) whatever is allowed; an allowed group adds only its sockets"
                .into(),
        ),
        Level::Job => Some(
            "Windows: devices aren't filtered (a job object can't): commands can use whatever \
             your user can, whatever is allowed"
                .into(),
        ),
        Level::Off(_) => Some(
            "no sandbox: commands can use every device your user can, whatever is allowed".into(),
        ),
    }
}

/// Whether Landlock can limit TCP connections here (ABI 4+): then even
/// the restricted sandbox keeps the network to the proxy.
pub fn landlock_net() -> bool {
    linux_net_restricted()
}

/// The Landlock ABI version here (0: none, or not Linux).
pub fn landlock_abi() -> i64 {
    #[cfg(target_os = "linux")]
    {
        linux::landlock_abi()
    }
    #[cfg(not(target_os = "linux"))]
    {
        0
    }
}

/// ", Landlock N" for a sentence, or nothing off Linux.
fn landlock_note() -> String {
    match landlock_abi() {
        0 if cfg!(target_os = "linux") => ", no Landlock in this kernel".into(),
        0 => String::new(),
        n => format!(", Landlock {n}"),
    }
}

/// What Landlock adds at this kernel's version.
fn landlock_line(full: bool) -> String {
    let abi = landlock_abi();
    if abi < 1 {
        return "Landlock: not in this kernel.".into();
    }
    let mut have = vec!["writes"];
    let mut missing = Vec::new();
    if full {
        // Namespaces cover the network, abstract sockets and signals.
    } else if abi >= 4 {
        have.push("TCP to the proxy only");
    } else {
        missing.push("TCP (4)");
    }
    if abi >= 5 {
        have.push("device ioctls");
    }
    if abi >= 6 {
        have.push("signals and abstract sockets");
    } else if !full {
        missing.push("signals and abstract sockets (6)");
    }
    if abi >= 9 {
        have.push("outside Unix sockets");
    } else {
        missing.push("outside Unix sockets (9)");
    }
    let mut s = format!("Landlock {abi}: {}", have.join(", "));
    if !missing.is_empty() {
        s.push_str(&format!("; not limited here: {}", missing.join(", ")));
        if !full && abi < 9 {
            s.push_str(" (Unix sockets refused by seccomp instead)");
        }
    }
    s.push('.');
    s
}

fn linux_net_restricted() -> bool {
    #[cfg(target_os = "linux")]
    {
        linux::landlock_abi() >= 4
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

/// One thing the sandbox does for commands, or doesn't here, and how to
/// get it when it doesn't (for `/sandbox`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Guarantee {
    /// Whether it holds now.
    pub held: bool,
    /// What it is, in a few words.
    pub what: String,
    /// How to get it, when it doesn't hold.
    pub fix: Option<String>,
}

impl Guarantee {
    fn yes(what: impl Into<String>) -> Guarantee {
        Guarantee {
            held: true,
            what: what.into(),
            fix: None,
        }
    }

    fn no(what: impl Into<String>, fix: Option<String>) -> Guarantee {
        Guarantee {
            held: false,
            what: what.into(),
            fix,
        }
    }
}

impl Sandbox {
    /// What's enforced now, a line each (held or not), with how to get
    /// what's missing.
    pub fn guarantees(&self) -> Vec<Guarantee> {
        guarantees_at(&self.level, self.policy.as_ref(), landlock_abi())
    }

    /// The level in a few words, with what it's made of: "full (Linux
    /// namespaces, Landlock 5, seccomp)".
    pub fn headline(&self) -> String {
        headline_at(&self.level, landlock_abi())
    }
}

/// [`Sandbox::headline`] for a level and Landlock version.
pub fn headline_at(level: &Level, abi: i64) -> String {
    let ll = if abi > 0 {
        format!("Landlock {abi}")
    } else {
        "no Landlock".into()
    };
    match level {
        Level::Full => format!("full (Linux namespaces, {ll}, seccomp)"),
        Level::Restricted(_) => format!("restricted ({ll}, seccomp; no namespaces)"),
        Level::MacProfile => "macOS profile (deny by default)".into(),
        Level::Job => "Windows job object only".into(),
        Level::Off(why) => format!("off ({why})"),
    }
}

/// How to turn unprivileged user namespaces on, for the reason the probe
/// gave (the full sandbox needs them).
pub fn userns_fix(why: &str) -> String {
    if why.contains("unprivileged_userns_clone") {
        "sudo sysctl kernel.unprivileged_userns_clone=1".into()
    } else if why.contains("apparmor_restrict_unprivileged_userns") {
        "sudo sysctl kernel.apparmor_restrict_unprivileged_userns=0 (or an AppArmor profile \
         for cloak-code)"
            .into()
    } else if why.contains("max_user_namespaces") {
        "sudo sysctl user.max_user_namespaces=15000".into()
    } else {
        "allow unprivileged user namespaces (in a container: a seccomp profile that allows \
         creating them)"
            .into()
    }
}

/// [`Sandbox::guarantees`] for a level, a policy and a Landlock version.
pub fn guarantees_at(level: &Level, policy: Option<&Policy>, abi: i64) -> Vec<Guarantee> {
    let Some(p) = policy else {
        let fix = match level {
            Level::Off(why) if why.contains("--no-sandbox") => "start without --no-sandbox",
            Level::Off(why) if why.contains("code.toml") => {
                "set `enabled = true` under [sandbox] in code.toml"
            }
            _ => "a sandbox needs Linux, macOS or Windows",
        };
        return vec![
            Guarantee::no(
                "files isolated: commands can change any of your files",
                Some(fix.to_string()),
            ),
            Guarantee::no(
                "network limited: commands can connect anywhere, directly",
                Some(fix.to_string()),
            ),
        ];
    };
    let workspace = p.workspace.display();
    let net = match &p.net {
        Net::None => "network: none".to_string(),
        Net::Proxy { .. } => "network: only through cloak's proxy".to_string(),
    };
    let toolchains = if p.home_readable.is_empty() {
        String::new()
    } else {
        let names: Vec<String> = p
            .home_readable
            .iter()
            .map(|d| {
                d.strip_prefix(&p.home)
                    .map(|r| format!("~/{}", r.display()))
                    .unwrap_or_else(|_| d.display().to_string())
            })
            .collect();
        format!(" (read-only: {})", names.join(", "))
    };
    let mut v = Vec::new();
    match level {
        Level::Full => {
            v.push(Guarantee::yes(format!("project writable: {workspace}")));
            v.push(Guarantee::yes("system read-only"));
            v.push(Guarantee::yes(format!("home hidden{toolchains}")));
            if !p.protected.is_empty() {
                v.push(Guarantee::yes(
                    "git hooks and settings read-only in the project",
                ));
            }
            v.push(Guarantee::yes(net));
            v.push(Guarantee::yes("other processes hidden (own PID namespace)"));
            v.push(Guarantee::yes(
                "no new privileges · no mounts, bpf, io_uring, keyrings",
            ));
            if abi >= 9 {
                v.push(Guarantee::yes("outside Unix sockets refused"));
            }
        }
        Level::Restricted(why) => {
            let fix = Some(userns_fix(why));
            v.push(Guarantee::yes(format!(
                "writes only to the project ({workspace}), /tmp, allow_write"
            )));
            v.push(Guarantee::no(
                "home hidden: commands can read your files (secrets too)",
                fix.clone(),
            ));
            v.push(Guarantee::no(
                "git hooks and settings protected",
                fix.clone(),
            ));
            if abi >= 4 {
                v.push(Guarantee::yes(format!("{net} (Landlock {abi})")));
            } else {
                v.push(Guarantee::no(
                    format!("{net}: NOT enforced, only asked for (Landlock 4+ needed)"),
                    Some(format!(
                        "a Linux kernel 6.7 or newer (Landlock 4), or {}",
                        userns_fix(why)
                    )),
                ));
            }
            v.push(Guarantee::no("other processes hidden", fix));
            v.push(Guarantee::yes(
                "no new privileges · no mounts, bpf, io_uring, keyrings",
            ));
        }
        Level::MacProfile => {
            v.push(Guarantee::yes(format!(
                "writes only to the project ({workspace}) and temporary folders"
            )));
            v.push(Guarantee::yes("git hooks and settings read-only"));
            v.push(Guarantee::no(
                "home hidden: your files can be read (secrets are hidden)",
                None,
            ));
            v.push(Guarantee::yes(net));
            v.push(Guarantee::yes(
                "no Apple events, pasteboard, keychain or window server",
            ));
            v.push(Guarantee::no("resource limits", None));
        }
        Level::Job => {
            let wsl = Some("run cloak-code in WSL 2 for the full Linux sandbox".to_string());
            v.push(Guarantee::no(
                "files isolated: commands can change any of your files",
                wsl.clone(),
            ));
            v.push(Guarantee::no(
                format!("{net}: NOT enforced, only asked for (HTTP_PROXY)"),
                wsl,
            ));
            v.push(Guarantee::yes(
                "stopped together · no desktop, clipboard or other windows",
            ));
            v.push(Guarantee::yes("process and memory limits"));
        }
        Level::Off(_) => {}
    }
    v
}

#[cfg(test)]
mod guarantee_tests {
    use super::*;

    fn policy() -> Policy {
        let mut p = Policy::new(Path::new("/p"), Vec::new(), Net::None);
        p.home = "/home/u".into();
        p.home_readable = vec!["/home/u/.cargo".into()];
        p
    }

    #[test]
    fn full_holds_everything() {
        let g = guarantees_at(&Level::Full, Some(&policy()), 5);
        assert!(g.iter().all(|g| g.held), "{g:?}");
        assert!(
            g.iter()
                .any(|g| g.what == "home hidden (read-only: ~/.cargo)")
        );
        assert!(g.iter().any(|g| g.what == "network: none"));
        assert_eq!(
            headline_at(&Level::Full, 5),
            "full (Linux namespaces, Landlock 5, seccomp)"
        );
    }

    #[test]
    fn weaker_levels_say_how_to_fix() {
        let why = "unprivileged user namespaces are turned off: kernel.unprivileged_userns_clone=0";
        let g = guarantees_at(&Level::Restricted(why.into()), Some(&policy()), 3);
        let missing: Vec<_> = g.iter().filter(|g| !g.held).collect();
        assert!(missing.len() >= 3);
        assert!(missing.iter().all(|g| g.fix.is_some()));
        assert!(
            missing[0]
                .fix
                .as_deref()
                .unwrap()
                .contains("kernel.unprivileged_userns_clone=1")
        );
        assert!(g.iter().any(|g| !g.held && g.what.contains("NOT enforced")));
        // Landlock 4 keeps the network to the proxy.
        let g = guarantees_at(&Level::Restricted(why.into()), Some(&policy()), 4);
        assert!(g.iter().any(|g| g.held && g.what.starts_with("network")));
        let off = guarantees_at(&Level::Off("--no-sandbox".into()), None, 0);
        assert!(off.iter().all(|g| !g.held));
        assert_eq!(off[0].fix.as_deref(), Some("start without --no-sandbox"));
        let job = guarantees_at(&Level::Job, Some(&policy()), 0);
        assert!(
            job.iter()
                .any(|g| !g.held && g.fix.as_deref().unwrap().contains("WSL"))
        );
    }
}

#[cfg(test)]
mod unsandboxed_env_tests {
    use super::*;

    fn policy() -> Policy {
        let net = Net::Proxy {
            port: 4242,
            socket: None,
            auth: "a:b".into(),
        };
        Policy::new(Path::new("/p"), Vec::new(), net)
    }

    fn get<'a>(env: &'a [(String, String)], k: &str) -> Option<&'a str> {
        env.iter()
            .rev()
            .find(|(n, _)| n == k)
            .map(|(_, v)| v.as_str())
    }

    /// No sandbox: the clean environment and the proxy, with your session
    /// and loopback outside the proxy.
    #[test]
    fn session_and_loopback_but_nothing_else_of_yours() {
        let env = policy().env_unsandboxed(&[("CLOAK_SECRET_X".into(), "v".into())]);
        for k in SESSION {
            assert_eq!(get(&env, k), std::env::var(k).ok().as_deref(), "{k}");
        }
        assert_eq!(get(&env, "HTTPS_PROXY"), Some("http://a:b@127.0.0.1:4242"));
        assert_eq!(get(&env, "NO_PROXY"), Some(LOOPBACK));
        assert_eq!(get(&env, "no_proxy"), Some(LOOPBACK));
        assert_eq!(env.iter().filter(|(k, _)| k == "NO_PROXY").count(), 1);
        // Windows names you in USERNAME (kept, as the persona's), elsewhere USER.
        let user = if cfg!(windows) { "USERNAME" } else { "USER" };
        if !cfg!(windows) || std::env::var(user).is_ok() {
            assert_eq!(get(&env, user), Some(NEUTRAL_USER));
        }
        assert_eq!(get(&env, "CLOAK_SECRET_X"), Some("v"));
        let names: Vec<&str> = env.iter().map(|(k, _)| k.as_str()).collect();
        for (k, _) in std::env::vars() {
            let secretish = ["TOKEN", "KEY", "SECRET", "PASSWORD"]
                .iter()
                .any(|w| k.contains(w));
            assert!(!(secretish && names.contains(&k.as_str())), "{k} passed on");
        }
    }

    /// Direct connections allowed (`--direct`): no proxy at all, so a
    /// server restarted from here connects as from your terminal.
    #[test]
    fn direct_means_no_proxy() {
        let mut p = policy();
        p.unenforced = Some(Unenforced::Allowed);
        let env = p.env_unsandboxed(&[]);
        for k in PROXY_VARS {
            assert_eq!(get(&env, k), None, "{k}");
        }
        for k in SESSION {
            assert_eq!(get(&env, k), std::env::var(k).ok().as_deref(), "{k}");
        }
        // Covered by the system VPN instead: the proxy stays.
        p.unenforced = Some(Unenforced::SystemVpn);
        let env = p.env_unsandboxed(&[]);
        assert_eq!(get(&env, "HTTPS_PROXY"), Some("http://a:b@127.0.0.1:4242"));
    }

    /// The command really gets it.
    #[cfg(unix)]
    #[tokio::test]
    async fn an_unsandboxed_command_sees_it() {
        let sb = Sandbox::with_level(policy(), PathBuf::new(), Level::Off("test".into()));
        let argv = [
            "/bin/sh".to_string(),
            "-c".into(),
            "echo \"$NO_PROXY\"".into(),
        ];
        let out = sb
            .command_argv_with(&argv, Path::new("/"), &[], &[])
            .unwrap()
            .output()
            .await
            .unwrap();
        assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), LOOPBACK);
    }
}
