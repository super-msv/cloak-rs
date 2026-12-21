//! `cloak desktop`: opens the desktop app, wherever it was installed.

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};

const HELP: &str = "\
cloak desktop: open the desktop app

Usage: cloak desktop [ARGS]...

Looks for it in CLOAK_DESKTOP (a path), next to this program, on your PATH,
then where its installers put it. ARGS are handed to it. The app runs on its
own: closing this terminal doesn't close it.
";

/// The program's name.
const NAME: &str = if cfg!(windows) {
    "cloak-desktop.exe"
} else {
    "cloak-desktop"
};

pub fn main(args: Vec<OsString>) -> ExitCode {
    let args = &args[1..];
    if matches!(
        args.first().and_then(|a| a.to_str()),
        Some("-h" | "--help" | "help")
    ) {
        print!("{HELP}");
        return ExitCode::SUCCESS;
    }
    let Some(app) = find() else {
        eprintln!(
            "cloak desktop: the desktop app isn't installed (no {NAME} next to cloak, on your \
             PATH or where its installers put it). Get it from \
             https://github.com/super-msv/cloak-rs/releases, or build it from the source: \
             `cd desktop && cargo tauri build`. If it's somewhere else, set CLOAK_DESKTOP to \
             its path"
        );
        return ExitCode::FAILURE;
    };
    match launch(&app, args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("cloak desktop: couldn't open {}: {e}", app.display());
            ExitCode::FAILURE
        }
    }
}

/// The app: CLOAK_DESKTOP, next to this program, on PATH, then where the
/// installers put it.
fn find() -> Option<PathBuf> {
    if let Some(p) = std::env::var_os("CLOAK_DESKTOP").filter(|p| !p.is_empty()) {
        return Some(PathBuf::from(p));
    }
    let here = std::env::current_exe()
        .ok()
        .and_then(|e| e.parent().map(|d| d.join(NAME)));
    let path: Vec<PathBuf> = std::env::var_os("PATH")
        .map(|p| std::env::split_paths(&p).map(|d| d.join(NAME)).collect())
        .unwrap_or_default();
    here.into_iter()
        .chain(path)
        .chain(installed())
        .find(|p| p.exists())
}

/// Where the installers put it.
fn installed() -> Vec<PathBuf> {
    let mut out = Vec::new();
    if cfg!(target_os = "macos") {
        out.push(PathBuf::from("/Applications/cloak.app"));
        if let Some(home) = std::env::var_os("HOME") {
            out.push(Path::new(&home).join("Applications/cloak.app"));
        }
    } else if cfg!(windows) {
        for var in ["LOCALAPPDATA", "ProgramFiles"] {
            if let Some(d) = std::env::var_os(var) {
                out.push(Path::new(&d).join("cloak").join(NAME));
            }
        }
    } else {
        out.push(PathBuf::from("/usr/bin").join(NAME));
    }
    out
}

/// Starts the app on its own: no terminal, its own process group.
fn launch(app: &Path, args: &[OsString]) -> std::io::Result<()> {
    let mut cmd = if app.extension().is_some_and(|e| e == "app") {
        let mut c = Command::new("open");
        c.arg("-a").arg(app);
        if !args.is_empty() {
            c.arg("--args").args(args);
        }
        c
    } else {
        let mut c = Command::new(app);
        c.args(args);
        c
    };
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    #[cfg(unix)]
    std::os::unix::process::CommandExt::process_group(&mut cmd, 0);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const DETACHED_PROCESS: u32 = 0x0000_0008;
        const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
        cmd.creation_flags(DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP);
    }
    cmd.spawn().map(drop)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cloak_desktop_wins() {
        // SAFETY: tests in this binary don't read CLOAK_DESKTOP elsewhere.
        unsafe { std::env::set_var("CLOAK_DESKTOP", "/somewhere/cloak-desktop") };
        assert_eq!(find(), Some(PathBuf::from("/somewhere/cloak-desktop")));
        unsafe { std::env::remove_var("CLOAK_DESKTOP") };
    }
}
