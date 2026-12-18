//! Putting the system's traffic through cloak, and back: the TUN device's
//! address and routes, DNS, and the kill switch (Linux, macOS, Windows).
//!
//! Everything done is recorded in a state file first, so `down` can undo it
//! even after a crash.

use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::config::Config;

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
pub use linux::*;

#[cfg(target_os = "macos")]
mod macos;
#[cfg(target_os = "macos")]
pub use macos::*;

#[cfg(windows)]
mod wfp;
#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub use windows::*;

/// The placeholder addresses cloak's DNS hands out (cloak-netstack's
/// fake DNS).
#[cfg_attr(target_os = "linux", allow(dead_code))]
const FAKE_RANGE: &str = "198.18.0.0/15";

pub fn state_path(runtime_dir: &Path) -> PathBuf {
    runtime_dir.join("state.json")
}

/// The state left by a previous `up`, if any.
pub fn leftover(runtime_dir: &Path) -> Option<State> {
    let text = std::fs::read(state_path(runtime_dir)).ok()?;
    serde_json::from_slice(&text).ok()
}

/// Records what `up` is about to change.
fn save(runtime_dir: &Path, state: &State) -> io::Result<()> {
    std::fs::create_dir_all(runtime_dir)?;
    std::fs::write(
        state_path(runtime_dir),
        serde_json::to_vec_pretty(state).expect("serializable"),
    )
}

/// The servers direct connections' names are resolved with: the
/// configured ones, else the system's own, else public ones.
pub fn direct_dns_servers(config: &Config) -> Vec<String> {
    if !config.dns.direct_servers.is_empty() {
        return config.dns.direct_servers.clone();
    }
    let ours = config.network.gateway().to_string();
    let found: Vec<String> = system_dns_servers(config)
        .into_iter()
        .filter(|s| *s != ours)
        .collect();
    if !found.is_empty() {
        return found;
    }
    vec!["9.9.9.9".into(), "1.1.1.1".into()]
}

/// Nameservers from a resolv.conf, minus loopback ones (local stubs).
pub fn nameservers(text: &str) -> Vec<String> {
    text.lines()
        .filter_map(|l| l.trim().strip_prefix("nameserver"))
        .map(|s| s.trim().to_string())
        .filter(|s| {
            s.parse::<std::net::IpAddr>()
                .is_ok_and(|ip| !ip.is_loopback() && ip.is_ipv4())
        })
        .collect()
}

/// A system program, run as root with a clean environment: nothing the
/// daemon inherited or loaded (credentials, or `LD_PRELOAD` and the like
/// from a user's files) reaches it, and it's found on the system's own
/// path.
#[allow(dead_code)]
pub(crate) fn command(program: &str) -> Command {
    let mut cmd = Command::new(program);
    cmd.env_clear();
    #[cfg(unix)]
    cmd.env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .env("LC_ALL", "C");
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
        let root = std::env::var_os("SystemRoot").unwrap_or_else(|| r"C:\Windows".into());
        let mut path = std::path::PathBuf::from(&root)
            .join("System32")
            .into_os_string();
        path.push(";");
        path.push(std::path::PathBuf::from(&root).join(r"System32\WindowsPowerShell\v1.0"));
        cmd.env("SystemRoot", &root)
            .env("windir", &root)
            .env("PATH", path)
            .env("PATHEXT", ".COM;.EXE;.BAT;.CMD");
    }
    cmd
}

/// Runs a program; its error output becomes the error.
#[allow(dead_code)]
fn run(program: &str, args: &[&str]) -> io::Result<()> {
    output(program, args).map(|_| ())
}

/// Runs a program and returns what it printed.
#[allow(dead_code)]
fn output(program: &str, args: &[&str]) -> io::Result<String> {
    let out = command(program)
        .args(args)
        .output()
        .map_err(|e| io::Error::new(e.kind(), format!("running {program}: {e}")))?;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    } else {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let stdout = String::from_utf8_lossy(&out.stdout);
        Err(io::Error::other(format!(
            "{program} {}: {}",
            args.join(" "),
            if stderr.trim().is_empty() {
                stdout.trim()
            } else {
                stderr.trim()
            }
        )))
    }
}

/// Runs a program with `input` on its standard input.
#[allow(dead_code)]
fn run_stdin(program: &str, args: &[&str], input: &str) -> io::Result<String> {
    use std::io::Write;
    let mut child = command(program)
        .args(args)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .map_err(|e| io::Error::new(e.kind(), format!("running {program}: {e}")))?;
    child
        .stdin
        .take()
        .expect("piped")
        .write_all(input.as_bytes())?;
    let out = child.wait_with_output()?;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).into_owned()
            + &String::from_utf8_lossy(&out.stderr))
    } else {
        Err(io::Error::other(format!(
            "{program}: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nameservers_skip_loopback() {
        let t = "# x\nnameserver 127.0.0.53\nnameserver 192.168.1.1\nnameserver ::1\nnameserver 9.9.9.9\nsearch lan\n";
        assert_eq!(nameservers(t), ["192.168.1.1", "9.9.9.9"]);
    }
}
