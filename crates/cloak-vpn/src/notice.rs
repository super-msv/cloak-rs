//! The warning every `cloak` command prints first while the kill switch
//! blocks the internet without a working VPN: whoever's network seems
//! broken sees why, and the commands that fix it, right away.
//!
//! Checking is quick and needs no rights: with no kill switch, it looks
//! for one file; with one, it asks the daemon for its status (briefly).

use std::ffi::OsString;
use std::io::{self, IsTerminal};
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::control::{self, Request};
use crate::rescue::{self, Os};

/// What the kill switch is doing to the network.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Notice {
    /// It's on and cloak-vpn isn't running (or is still starting): nothing
    /// gets out.
    Held,
    /// cloak-vpn is running with it on, but the VPN isn't connected:
    /// nothing gets out. `why` is the VPN's error.
    NotConnected {
        /// Why the VPN isn't connected.
        why: String,
    },
    /// It's on and the VPN works: nothing is wrong.
    On,
}

/// The daemon's process id file, in the runtime directory: whether a
/// leftover socket has a daemon behind it, for those who can't connect.
pub const PID_FILE: &str = "pid";

impl Notice {
    /// Whether the internet is blocked.
    pub fn blocking(&self) -> bool {
        !matches!(self, Notice::On)
    }

    /// The text, a line each, for this system.
    pub fn lines(&self) -> Vec<String> {
        self.lines_for(Os::this())
    }

    /// The text for `os`.
    pub fn lines_for(&self, os: Os) -> Vec<String> {
        let down = os.admin("down");
        let mut lines = match self {
            Notice::On => {
                return vec![format!(
                    "The cloak kill switch is on (the VPN is up): `{down}` turns both off."
                )];
            }
            Notice::Held => vec![
                "The cloak kill switch is on, and the VPN isn't running: nothing can reach".into(),
                "the internet. If your network seems broken, this is why. To fix it:".into(),
                format!("  Start the VPN:                 {}", os.admin("up")),
            ],
            Notice::NotConnected { why } => {
                let mut why = why.lines().next().unwrap_or("").trim().to_string();
                if why.chars().count() > 160 {
                    why = why.chars().take(157).collect::<String>() + "...";
                }
                vec![
                    "The cloak kill switch is on, and the VPN can't connect: nothing can reach"
                        .into(),
                    "the internet. If your network seems broken, this is why. To fix it:".into(),
                    format!("  Why it can't connect:          {why}"),
                    "  What it's doing:               cloak status".into(),
                ]
            }
        };
        lines.push(format!(
            "  Or turn the kill switch off:   {down}   (traffic then goes out directly)"
        ));
        if os == Os::Windows {
            lines.push("  (Run these in an Administrator terminal.)".into());
        }
        lines.push(format!(
            "  Everything about it, offline:  cloak help kill-switch   (or {})",
            os.help_file()
        ));
        let last = rescue::last_resort(os);
        lines.push(format!(
            "  If the cloak command itself doesn't work: {}",
            last[0].split("    (").next().unwrap_or(&last[0])
        ));
        lines
    }

    /// The text as printed: each line marked, coloured when `colour`.
    pub fn render(&self, colour: bool) -> String {
        let lines = self.lines();
        let mut out = String::new();
        for (i, line) in lines.iter().enumerate() {
            let headline = i < 2 && self.blocking();
            match (colour, headline) {
                (true, true) => out += &format!("\x1b[1;33m! {line}\x1b[0m\n"),
                (true, false) => out += &format!("\x1b[33m! {line}\x1b[0m\n"),
                (false, _) => out += &format!("! {line}\n"),
            }
        }
        out
    }
}

/// What the kill switch is doing, for the configuration in use
/// (`CLOAK_VPN_CONFIG`, or the default file); `None` when it's off, or
/// when this user can't tell. Quick: never waits more than a moment.
pub fn kill_switch_notice() -> Option<Notice> {
    notice_for(&config_path(None))
}

fn notice_for(config: &Path) -> Option<Notice> {
    let dir = runtime_dir(config);
    // The quick answer, without starting anything.
    if present(&crate::system::state_path(&dir)) != Some(true) {
        return None;
    }
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .ok()?;
    runtime.block_on(detect(&dir))
}

/// The configuration file: `--config FILE` among `args`, else
/// `CLOAK_VPN_CONFIG`, else the default.
fn config_path(args: Option<&[OsString]>) -> PathBuf {
    let mut given = None;
    if let Some(args) = args {
        let mut it = args.iter();
        while let Some(a) = it.next() {
            let Some(s) = a.to_str() else { continue };
            if s == "--" {
                break;
            }
            if s == "--config" {
                given = it.next().map(PathBuf::from);
            } else if let Some(v) = s.strip_prefix("--config=") {
                given = Some(v.into());
            }
        }
    }
    given
        .or_else(|| std::env::var_os("CLOAK_VPN_CONFIG").map(PathBuf::from))
        .unwrap_or_else(crate::config::default_path)
}

fn runtime_dir(config: &Path) -> PathBuf {
    crate::config::Config::load(config)
        .map(|c| c.network.runtime_dir)
        .unwrap_or_else(|_| crate::config::default_runtime_dir())
}

/// Prints the notice to stderr, first thing: for a command line (`args`
/// as the program got them, to find `--config`). With `healthy_too` it
/// also says when the kill switch is on and all is well (for help and
/// `status`).
pub fn print_notice(args: &[OsString], healthy_too: bool) {
    let Some(notice) = notice_for(&config_path(Some(args))) else {
        return;
    };
    if notice.blocking() || healthy_too {
        let colour = io::stderr().is_terminal() && std::env::var_os("NO_COLOR").is_none();
        eprint!("{}", notice.render(colour));
    }
}

/// Whether `path` exists: `None` if this user can't tell. Where its folder
/// can't be looked in (Windows' runtime folder), a name that isn't there
/// says "not found" all the same, and one that is, "denied".
fn present(path: &Path) -> Option<bool> {
    match std::fs::symlink_metadata(path) {
        Ok(_) => Some(true),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Some(false),
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
            let probe = path.with_file_name(".cloak-no-such-file");
            match std::fs::symlink_metadata(probe) {
                Err(e) if e.kind() == io::ErrorKind::NotFound => Some(true),
                _ => None,
            }
        }
        Err(_) => None,
    }
}

/// What the daemon said, or why it didn't.
#[derive(Debug)]
enum Daemon {
    /// Nothing listens: not running.
    Absent,
    /// Running, perhaps (a socket this user may not use).
    Denied,
    /// No answer in time, or a strange one.
    Unknown,
    /// Its `status --json`.
    Status(serde_json::Value),
}

/// What the kill switch of the cloak-vpn using `runtime_dir` is doing.
pub async fn detect(runtime_dir: &Path) -> Option<Notice> {
    if present(&crate::system::state_path(runtime_dir)) != Some(true) {
        return None;
    }
    // Root may read the record: a run without the kill switch leaves one
    // too (routes only), which blocks nothing once cloak is gone.
    if let Some(state) = crate::system::leftover(runtime_dir)
        && !holds_kill_switch(&state)
    {
        return None;
    }
    let daemon = match tokio::time::timeout(Duration::from_millis(300), ask(runtime_dir)).await {
        Ok(d) => d,
        Err(_) => Daemon::Unknown,
    };
    decide(daemon, alive(runtime_dir))
}

async fn ask(runtime_dir: &Path) -> Daemon {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    let stream = match control::connect(runtime_dir).await {
        Ok(s) => s,
        Err(e) => {
            return match e.kind() {
                io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused => Daemon::Absent,
                io::ErrorKind::PermissionDenied => Daemon::Denied,
                // Say, a path too long for a socket: is there one at all?
                _ if cfg!(unix)
                    && present(Path::new(&crate::ipc::endpoint(runtime_dir))) == Some(false) =>
                {
                    Daemon::Absent
                }
                _ => Daemon::Unknown,
            };
        }
    };
    let (read, mut write) = tokio::io::split(stream);
    let mut line = serde_json::to_string(&Request::Status).expect("serializable");
    line.push('\n');
    if write.write_all(line.as_bytes()).await.is_err() {
        return Daemon::Unknown;
    }
    let mut reply = String::new();
    if BufReader::new(read).read_line(&mut reply).await.is_err() {
        return Daemon::Unknown;
    }
    match serde_json::from_str::<control::Response>(&reply) {
        Ok(r) if r.ok => Daemon::Status(r.data),
        _ => Daemon::Unknown,
    }
}

#[cfg(target_os = "linux")]
fn holds_kill_switch(state: &crate::system::State) -> bool {
    state.holds_kill_switch()
}
#[cfg(target_os = "macos")]
fn holds_kill_switch(state: &crate::system::State) -> bool {
    state.pf
}
#[cfg(windows)]
fn holds_kill_switch(_: &crate::system::State) -> bool {
    true
}

/// Whether the daemon whose id is recorded runs: `None` if unknown.
#[cfg(unix)]
fn alive(runtime_dir: &Path) -> Option<bool> {
    let text = std::fs::read_to_string(runtime_dir.join(PID_FILE)).ok()?;
    let pid: libc::pid_t = text.trim().parse().ok().filter(|p| *p > 0)?;
    // SAFETY: signal 0 only checks the process is there.
    if unsafe { libc::kill(pid, 0) } == 0 {
        return Some(true);
    }
    match io::Error::last_os_error().raw_os_error() {
        Some(libc::ESRCH) => Some(false),
        Some(libc::EPERM) => Some(true),
        _ => None,
    }
}

/// Windows' pipe goes with its daemon: no id is needed.
#[cfg(windows)]
fn alive(_: &Path) -> Option<bool> {
    None
}

/// The notice for what the daemon said (`alive`: whether its recorded
/// process runs), the kill switch's record being there.
fn decide(daemon: Daemon, alive: Option<bool>) -> Option<Notice> {
    match daemon {
        Daemon::Absent => Some(Notice::Held),
        // A socket left by a daemon that's gone.
        Daemon::Denied if alive == Some(false) => Some(Notice::Held),
        Daemon::Denied | Daemon::Unknown => None,
        Daemon::Status(data) => from_status(&data),
    }
}

/// Whether the system-wide VPN of the default configuration keeps every
/// connection on this machine in the VPN: its kill switch on, not
/// paused, the default route a VPN profile that's connected, and no rule
/// sending anything directly. What cloak-code relies on where its sandbox
/// can't hold a command's network. Any doubt (no answer, a socket this
/// user can't use, an older daemon that doesn't say) is a no.
pub fn system_vpn_covers() -> bool {
    let dir = runtime_dir(&config_path(None));
    if present(&crate::system::state_path(&dir)) != Some(true) {
        return false;
    }
    let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    else {
        return false;
    };
    runtime.block_on(async {
        match tokio::time::timeout(Duration::from_millis(300), ask(&dir)).await {
            Ok(Daemon::Status(data)) => covers(&data),
            _ => false,
        }
    })
}

/// Whether a daemon's `status --json` says every connection stays in the
/// VPN: see [`system_vpn_covers`].
///
/// ```
/// use cloak_vpn::notice::covers;
/// use serde_json::json;
/// let up = json!({"kill_switch": true, "vpn_paused": null, "default": "vpn",
///     "direct_rules": 0, "profiles": [{"name": "vpn", "error": null}]});
/// assert!(covers(&up));
/// let mut direct = up.clone();
/// direct["default"] = json!("direct");
/// assert!(!covers(&direct));
/// let mut rule = up.clone();
/// rule["direct_rules"] = json!(1);
/// assert!(!covers(&rule));
/// ```
pub fn covers(data: &serde_json::Value) -> bool {
    if data["kill_switch"].as_bool() != Some(true) || !data["vpn_paused"].is_null() {
        return false;
    }
    if data["direct_rules"].as_u64() != Some(0) {
        return false;
    }
    let default = data["default"].as_str().unwrap_or("");
    if default.is_empty() || default == "direct" || default == "block" {
        return false;
    }
    data["profiles"]
        .as_array()
        .into_iter()
        .flatten()
        .any(|p| p["name"].as_str() == Some(default) && p["error"].is_null())
}

/// From the daemon's `status --json`.
fn from_status(data: &serde_json::Value) -> Option<Notice> {
    if data["kill_switch"].as_bool() != Some(true) {
        return None;
    }
    // Paused: traffic goes out directly.
    if !data["vpn_paused"].is_null() {
        return None;
    }
    let default = data["default"].as_str().unwrap_or("");
    let profile = data["profiles"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|p| p["name"].as_str() == Some(default));
    match profile.and_then(|p| p["error"].as_str()) {
        Some(why) => Some(Notice::NotConnected { why: why.into() }),
        None => Some(Notice::On),
    }
}

/// Writes the daemon's process id (readable by everyone) next to its
/// socket.
pub fn record_pid(runtime_dir: &Path) {
    let path = runtime_dir.join(PID_FILE);
    let _ = std::fs::remove_file(&path);
    if std::fs::write(&path, std::process::id().to_string()).is_ok() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn status(kill_switch: bool, error: Option<&str>) -> serde_json::Value {
        json!({
            "kill_switch": kill_switch,
            "default": "vpn",
            "vpn_paused": null,
            "profiles": [{"name": "vpn", "error": error}],
        })
    }

    #[test]
    fn held_without_a_daemon() {
        assert_eq!(decide(Daemon::Absent, None), Some(Notice::Held));
        // A socket left behind by a crash: the process is gone.
        assert_eq!(decide(Daemon::Denied, Some(false)), Some(Notice::Held));
    }

    #[test]
    fn a_daemon_it_may_not_ask_is_left_alone() {
        assert_eq!(decide(Daemon::Denied, Some(true)), None);
        assert_eq!(decide(Daemon::Denied, None), None);
        assert_eq!(decide(Daemon::Unknown, None), None);
    }

    #[test]
    fn a_healthy_daemon_blocks_nothing() {
        let n = decide(Daemon::Status(status(true, None)), Some(true)).unwrap();
        assert_eq!(n, Notice::On);
        assert!(!n.blocking());
        assert_eq!(decide(Daemon::Status(status(false, None)), None), None);
    }

    #[test]
    fn a_daemon_that_cant_connect_blocks() {
        let n = decide(Daemon::Status(status(true, Some("no servers"))), None).unwrap();
        assert_eq!(
            n,
            Notice::NotConnected {
                why: "no servers".into()
            }
        );
        // Paused, or going direct: traffic gets out.
        let mut paused = status(true, Some("no servers"));
        paused["vpn_paused"] = json!("5m");
        assert_eq!(from_status(&paused), None);
        let mut direct = status(true, Some("no servers"));
        direct["default"] = json!("direct");
        assert_eq!(from_status(&direct), Some(Notice::On));
    }

    #[test]
    fn the_text_says_how_to_get_out_on_each_system() {
        let t = Notice::Held.lines_for(Os::Linux).join("\n");
        assert!(
            t.contains("sudo cloak up") && t.contains("sudo cloak down"),
            "{t}"
        );
        assert!(t.contains("goes out directly") && t.contains("cloak help kill-switch"));
        assert!(t.contains("/etc/cloak/KILL-SWITCH-HELP.txt"));
        assert!(t.contains("sudo nft delete table inet cloak_vpn"), "{t}");
        let t = Notice::Held.lines_for(Os::Windows).join("\n");
        assert!(
            !t.contains("sudo") && t.contains("Administrator terminal"),
            "{t}"
        );
        assert!(t.contains("cloak-vpn-unblock.ps1"), "{t}");
        let t = Notice::NotConnected {
            why: "no servers\nmore".into(),
        }
        .lines_for(Os::MacOs)
        .join("\n");
        assert!(
            t.contains("can't connect") && t.contains("no servers"),
            "{t}"
        );
        assert!(!t.contains("more") && t.contains("cloak status"), "{t}");
        assert!(t.contains("pfctl -a com.apple/cloak-vpn -F all"), "{t}");
        assert_eq!(Notice::On.lines_for(Os::Linux).len(), 1);
        let plain = Notice::Held.render(false);
        assert!(plain.lines().all(|l| l.starts_with("! ")), "{plain}");
        assert!(!plain.contains('\x1b'));
        assert!(Notice::Held.render(true).contains("\x1b[1;33m"));
    }

    #[test]
    fn finds_the_config_on_the_command_line() {
        let args = |a: &[&str]| a.iter().map(OsString::from).collect::<Vec<_>>();
        assert_eq!(
            config_path(Some(&args(&["cloak", "status", "--config", "/x.toml"]))),
            PathBuf::from("/x.toml")
        );
        assert_eq!(
            config_path(Some(&args(&["cloak", "--config=/y.toml", "up"]))),
            PathBuf::from("/y.toml")
        );
    }

    /// A real daemon's socket, answering as a fake one would.
    #[cfg(unix)]
    #[tokio::test]
    async fn asks_the_daemon() {
        let dir = std::env::temp_dir().join(format!("cloak-notice-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(crate::system::state_path(&dir), "not json").unwrap();
        assert_eq!(present(&crate::system::state_path(&dir)), Some(true));
        assert_eq!(present(&dir.join("nothing")), Some(false));
        // Nothing listening.
        assert_eq!(detect(&dir).await, Some(Notice::Held));
        // A socket left behind, its process gone.
        let sock = PathBuf::from(crate::ipc::endpoint(&dir));
        drop(std::os::unix::net::UnixListener::bind(&sock).unwrap());
        assert_eq!(detect(&dir).await, Some(Notice::Held));
        for (answer, expected) in [
            (status(true, None), Some(Notice::On)),
            (
                status(true, Some("handshake failed")),
                Some(Notice::NotConnected {
                    why: "handshake failed".into(),
                }),
            ),
        ] {
            let _ = std::fs::remove_file(&sock);
            let listener = tokio::net::UnixListener::bind(&sock).unwrap();
            let server = tokio::spawn(async move {
                use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
                let (s, _) = listener.accept().await.unwrap();
                let (r, mut w) = tokio::io::split(s);
                let mut line = String::new();
                BufReader::new(r).read_line(&mut line).await.unwrap();
                assert!(line.contains("status"));
                let reply = control::Response {
                    ok: true,
                    text: String::new(),
                    data: answer,
                };
                let mut out = serde_json::to_string(&reply).unwrap();
                out.push('\n');
                w.write_all(out.as_bytes()).await.unwrap();
            });
            assert_eq!(detect(&dir).await, expected);
            server.await.unwrap();
        }
        // One that never answers: given up on quickly.
        let _ = std::fs::remove_file(&sock);
        let _listener = tokio::net::UnixListener::bind(&sock).unwrap();
        let start = std::time::Instant::now();
        assert_eq!(detect(&dir).await, None);
        assert!(start.elapsed() < Duration::from_secs(2));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// With no kill switch, the check is a look for one file.
    #[test]
    fn quick_without_a_kill_switch() {
        let dir = std::env::temp_dir().join(format!("cloak-notice-q-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let config = dir.join("vpn.toml");
        std::fs::write(
            &config,
            format!("[network]\nruntime_dir = {:?}\n", dir.join("run")),
        )
        .unwrap();
        let start = std::time::Instant::now();
        assert_eq!(notice_for(&config), None);
        assert!(start.elapsed() < Duration::from_millis(50));
        std::fs::create_dir_all(dir.join("run")).unwrap();
        std::fs::write(dir.join("run").join("state.json"), "{}").unwrap();
        assert_eq!(notice_for(&config), Some(Notice::Held));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
