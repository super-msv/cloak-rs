//! `cloak wipe --now`: destroys the vault's key and what it encrypted.

use std::ffi::OsString;
use std::io::{BufRead, IsTerminal, Write};
use std::path::Path;
use std::process::ExitCode;

use cloak_reqwest::vault;

const HELP: &str = "\
cloak wipe: destroy your encrypted settings, at once

Usage: cloak wipe --now [--yes] [--vpn-down]

Destroys the key to your settings wherever it's kept (your system's keychain,
vault.key, vault.lock) and every file it encrypted: your identity, contacts,
groups, VPN credentials, message history, cloak-code's keys, agents'
credentials and memory. They can't be decrypted again: only a backup you
made (`cloak backup`) brings your identity and contacts back. Your settings
(code.toml, keybindings, the desktop app's choices) are encrypted too, and go
with them. What stays: the system VPN's own settings (/etc/cloak, so `sudo
cloak down` always works), instructions and plugins you wrote or installed
yourself, and Tor's public directory cache (`cloak vault status` lists them).

It asks you to type \"wipe\" first, unless --yes.

Files are overwritten before they're removed, but an SSD or a journaling
file system may keep old copies of them: what makes them unreadable is that
the key is gone. A copy made before (a backup, a disk image) isn't touched.

The system VPN: if it's running, it goes on (it keeps its key in memory).
Once it stops it can't start again without the credentials, and its kill
switch (if on) then blocks the internet until `sudo cloak down` (in an
Administrator terminal on Windows: `cloak down`) lifts it, which needs
nothing that was wiped; every cloak command says so while it does.
--vpn-down stops it now: your traffic then goes out directly.

To be asked for a passphrase that wipes everything instead of typing this,
see `cloak vault duress`.
";

pub fn main(args: Vec<OsString>) -> ExitCode {
    let args: Vec<String> = args
        .into_iter()
        .skip(1)
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    if args
        .iter()
        .any(|a| matches!(a.as_str(), "-h" | "--help" | "help"))
    {
        print!("{HELP}");
        return ExitCode::SUCCESS;
    }
    let (mut now, mut yes, mut vpn_down) = (false, false, false);
    for a in &args {
        match a.as_str() {
            "--now" => now = true,
            "--yes" | "-y" => yes = true,
            "--vpn-down" => vpn_down = true,
            other => {
                eprint!("cloak wipe: unknown argument `{other}`\n\n{HELP}");
                return ExitCode::from(2);
            }
        }
    }
    if !now {
        eprint!("cloak wipe: it takes --now, so it's never run by accident\n\n{HELP}");
        return ExitCode::from(2);
    }
    let Some(dir) = cloak_reqwest::envfile::config_dir() else {
        eprintln!("cloak wipe: can't tell where your settings folder is");
        return ExitCode::from(1);
    };
    if !yes {
        match confirm(&dir) {
            Ok(true) => {}
            Ok(false) => {
                eprintln!("Nothing was wiped.");
                return ExitCode::from(1);
            }
            Err(e) => {
                eprintln!("cloak wipe: {e}");
                return ExitCode::from(2);
            }
        }
    }
    let wiped = vault::lock::wipe(&dir);
    println!(
        "Wiped: {} file{} destroyed{}, in {}.",
        wiped.files.len(),
        if wiped.files.len() == 1 { "" } else { "s" },
        if wiped.keychain {
            ", and the key in your system's keychain"
        } else {
            ""
        },
        dir.display()
    );
    for p in &wiped.problems {
        eprintln!("cloak wipe: couldn't remove {p}");
    }
    let mut code = if wiped.problems.is_empty() {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    };
    if vpn_down {
        if cloak_vpn::main_from(["cloak", "down"].map(OsString::from).to_vec(), &["vpn"])
            != ExitCode::SUCCESS
        {
            code = ExitCode::from(1);
        }
    } else if let Some(notice) = cloak_vpn::kill_switch_notice() {
        let down = cloak_vpn::rescue::Os::this().admin("down");
        println!(
            "The system VPN's kill switch is on ({}). The VPN goes on while it runs; once it \
             stops it can't start again without the credentials, and then nothing reaches the \
             internet until `{down}` lifts the kill switch (it needs nothing that was wiped).",
            if notice.blocking() {
                "and blocking the internet now"
            } else {
                "the VPN is up"
            }
        );
    }
    code
}

/// Asks to type "wipe".
fn confirm(dir: &Path) -> Result<bool, String> {
    if !std::io::stdin().is_terminal() {
        return Err(
            "add --yes to wipe without being asked (standard input isn't a terminal)".into(),
        );
    }
    eprint!(
        "This destroys your identity, contacts, VPN credentials and everything else encrypted \
         in {}, for good.\nType \"wipe\" to go ahead: ",
        dir.display()
    );
    let _ = std::io::stderr().flush();
    let mut line = String::new();
    std::io::stdin()
        .lock()
        .read_line(&mut line)
        .map_err(|e| e.to_string())?;
    Ok(line.trim() == "wipe")
}
