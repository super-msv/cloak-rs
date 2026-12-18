//! `cloak vault`: the encrypted settings folder, by hand.

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use cloak_reqwest::vault;

const HELP: &str = "\
cloak vault: the encrypted files in your settings folder

Credentials, WireGuard configs, your identity and contacts are encrypted on
disk, with a key kept in your system's keychain (or, where there is none, in
a file next to them that only you can read; CLOAK_KEYCHAIN=off asks for
that too). Plaintext files you put there by hand are encrypted the next
time cloak runs.

Usage:
  cloak vault                 Where the key is, and which files are encrypted
  cloak vault edit FILE       Change a file in your editor ($VISUAL, $EDITOR)
  cloak vault show FILE       Print a file
  cloak vault seal            Encrypt any plaintext files now

FILE is a name in the settings folder (ivpn.env) or a path.
";

pub fn main(args: Vec<OsString>) -> ExitCode {
    let args: Vec<String> = args
        .into_iter()
        .skip(1)
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    let Some(dir) = cloak_reqwest::envfile::config_dir() else {
        eprintln!("cloak vault: can't tell where your settings folder is");
        return ExitCode::from(1);
    };
    let result = match args.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        [] | ["status"] => status(&dir),
        ["seal"] => {
            let problems = vault::seal_existing(&dir);
            for p in &problems {
                eprintln!("cloak vault: {p}");
            }
            if problems.is_empty() {
                status(&dir)
            } else {
                Err("some files weren't encrypted".into())
            }
        }
        ["show", file] => vault::read(&path_in(&dir, file))
            .map(|b| {
                use std::io::Write;
                let _ = std::io::stdout().write_all(&b);
            })
            .map_err(|e| e.to_string()),
        ["edit", file] => edit(&path_in(&dir, file)),
        ["-h" | "--help" | "help"] => {
            print!("{HELP}");
            Ok(())
        }
        _ => {
            eprint!("{HELP}");
            return ExitCode::from(2);
        }
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("cloak vault: {e}");
            ExitCode::from(1)
        }
    }
}

fn path_in(dir: &Path, file: &str) -> PathBuf {
    let p = Path::new(file);
    if p.components().count() == 1 && !p.exists() {
        dir.join(p)
    } else {
        p.to_path_buf()
    }
}

fn status(dir: &Path) -> Result<(), String> {
    println!("settings folder: {}", dir.display());
    println!(
        "key: {}",
        match vault::keeper(dir) {
            Some("keychain") => "in your system's keychain",
            Some(_) => "in vault.key, next to the files (no keychain here)",
            None => "none yet (nothing encrypted)",
        }
    );
    let mut files = Vec::new();
    collect(dir, dir, &mut files);
    files.sort();
    for f in files {
        let sealed = std::fs::read(&f)
            .map(|b| vault::is_sealed(&b))
            .unwrap_or(false);
        println!(
            "  {:<10} {}",
            if sealed { "encrypted" } else { "PLAINTEXT" },
            f.strip_prefix(dir).unwrap_or(&f).display()
        );
    }
    Ok(())
}

/// The files the vault looks after (see `vault::seal_existing`).
pub(crate) fn collect(root: &Path, dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for e in entries.flatten() {
        let p = e.path();
        let rel = p.strip_prefix(root).unwrap_or(&p).to_path_buf();
        let top = rel
            .components()
            .next()
            .map(|c| c.as_os_str().to_string_lossy().into_owned());
        if p.is_dir() {
            if matches!(top.as_deref(), Some("wireguard" | "send")) {
                collect(root, &p, out);
            }
            continue;
        }
        let ext = p.extension().and_then(|x| x.to_str()).unwrap_or("");
        let name = p.file_name().and_then(|x| x.to_str()).unwrap_or("");
        let wanted = match top.as_deref() {
            Some("send") => matches!(
                name,
                "identity.json"
                    | "contacts.json"
                    | "groups.json"
                    | "seen.json"
                    | "sent.json"
                    | "prekeys.json"
                    | "timers.json"
            ),
            Some("wireguard") => ext == "conf",
            _ => ext == "env",
        };
        if wanted {
            out.push(p);
        }
    }
}

/// Decrypts into a private temporary folder (in memory where the system
/// has one), opens the editor, then encrypts what was saved.
fn edit(path: &Path) -> Result<(), String> {
    let plain = match vault::read(path) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(e) => return Err(format!("{}: {e}", path.display())),
    };
    let base = std::env::var_os("XDG_RUNTIME_DIR")
        .map(PathBuf::from)
        .filter(|d| d.is_dir())
        .unwrap_or_else(std::env::temp_dir);
    let tmp_dir = base.join(format!("cloak-vault-{}", std::process::id()));
    #[cfg_attr(not(unix), allow(unused_mut))]
    let mut builder = std::fs::DirBuilder::new();
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder
        .create(&tmp_dir)
        .map_err(|e| format!("{}: {e}", tmp_dir.display()))?;
    let tmp = tmp_dir.join(path.file_name().unwrap_or_default());
    let result = (|| {
        vault::write_private(&tmp, &plain).map_err(|e| e.to_string())?;
        let editor = std::env::var("VISUAL")
            .or_else(|_| std::env::var("EDITOR"))
            .unwrap_or_else(|_| {
                if cfg!(windows) {
                    "notepad".into()
                } else {
                    "vi".into()
                }
            });
        // The editor may come with arguments (`code --wait`).
        let mut parts = editor.split_whitespace();
        let status = cloak_reqwest::envfile::scrub(&mut std::process::Command::new(
            parts.next().unwrap_or("vi"),
        ))
        .args(parts)
        .arg(&tmp)
        .status()
        .map_err(|e| format!("starting {editor}: {e}"))?;
        if !status.success() {
            return Err(format!("{editor} failed; nothing changed"));
        }
        let new = std::fs::read(&tmp).map_err(|e| e.to_string())?;
        if new == plain {
            eprintln!("cloak vault: no changes");
            return Ok(());
        }
        vault::write(path, &new).map_err(|e| format!("{}: {e}", path.display()))?;
        eprintln!("cloak vault: saved {}, encrypted", path.display());
        Ok(())
    })();
    // Overwrite before removing: the plaintext shouldn't linger.
    if let Ok(len) = std::fs::metadata(&tmp).map(|m| m.len()) {
        let _ = std::fs::write(&tmp, vec![0u8; len as usize]);
    }
    let _ = std::fs::remove_dir_all(&tmp_dir);
    result
}
