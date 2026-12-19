//! `cloak vault`: the encrypted settings folder, by hand.

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use cloak_reqwest::vault;

const HELP: &str = "\
cloak vault: the encrypted files in your settings folder

Everything cloak keeps in your settings folder is encrypted on disk:
credentials, WireGuard configs, your identity and contacts, message history,
cloak-code's sessions, keys and settings (code.toml, keybindings.json), the
desktop app's choices. The key is kept in your system's keychain (or, where
there is none, in a file next to them that only you can read;
CLOAK_KEYCHAIN=off asks for that too). A settings file you save there in
plaintext is encrypted the next time it's read; any other plaintext file
isn't used until you encrypt it with `cloak vault seal`.

Usage:
  cloak vault status          Locked or not, and what isn't encrypted, and why
                              (--json; --unlock asks for the passphrase, to
                              say whether a duress passphrase is set; --all
                              lists the encrypted files too)
  cloak vault edit FILE       Change a file in your editor ($VISUAL, $EDITOR)
  cloak vault show FILE       Print a file
  cloak vault seal            Encrypt the plaintext files you put there
  cloak vault lock            Lock the key with a passphrase instead (asked for
                              by every command that needs it; --off undoes it)
  cloak vault passphrase      Change the passphrase
  cloak vault duress          Set a duress passphrase (--off takes it away)

FILE is a name in the settings folder (ivpn.env) or a path.

A locked vault asks for its passphrase on the terminal; scripts can set
CLOAK_VAULT_PASSPHRASE. Passphrases are read from standard input when it
isn't a terminal, one per line.

The duress passphrase: entered instead of the real one, anywhere it's asked
for, it opens a new, empty vault, after destroying the real key and every
file encrypted with it. Nothing tells the difference on screen, and the lock
file looks the same with or without one. It must be quite unlike the real
passphrase, so that a typo never wipes anything. It can't hide that cloak is
installed, or bring back what a copy made earlier holds. `cloak wipe --now`
destroys everything at once.
";

pub fn main(args: Vec<OsString>) -> ExitCode {
    let args: Vec<String> = args
        .into_iter()
        .skip(1)
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    // `cloak vault edit --help` too: help, not a file called "--help".
    if matches!(&args[..], [a] if a == "help")
        || args.iter().any(|a| matches!(a.as_str(), "-h" | "--help"))
    {
        print!("{HELP}");
        return ExitCode::SUCCESS;
    }
    let Some(dir) = cloak_reqwest::envfile::config_dir() else {
        eprintln!("cloak vault: can't tell where your settings folder is");
        return ExitCode::from(1);
    };
    let result = match args.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        [] => status(&dir, &[]),
        ["status", ref flags @ ..]
            if flags
                .iter()
                .all(|f| matches!(*f, "--json" | "--unlock" | "--all")) =>
        {
            status(&dir, flags)
        }
        ["seal"] => {
            let mut problems = vault::seal_plaintext(&dir);
            problems.extend(vault::seal_settings(&dir));
            for p in &problems {
                eprintln!("cloak vault: {p}");
            }
            if problems.is_empty() {
                status(&dir, &[])
            } else {
                Err("some files weren't encrypted".into())
            }
        }
        ["show", file] => read_file(&path_in(&dir, file))
            .map(|b| {
                use std::io::Write;
                let _ = std::io::stdout().write_all(&b);
            })
            .map_err(|e| e.to_string()),
        ["edit", file] => edit(&path_in(&dir, file)),
        ["lock"] => lock(&dir),
        ["lock", "--off"] => lock_off(&dir),
        ["passphrase"] => change(&dir),
        ["duress"] => duress(&dir),
        ["duress", "--off"] => duress_off(&dir),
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

fn ask(prompt: &str) -> Result<vault::Zeroizing<String>, String> {
    vault::lock::ask(prompt).ok_or_else(|| "no passphrase given".to_string())
}

/// Below this many bits a new vault passphrase gets a warning.
const STRONG_BITS: f64 = 60.0;

/// A new passphrase, twice.
fn new_passphrase(prompt: &str) -> Result<vault::Zeroizing<String>, String> {
    let p = ask(prompt)?;
    if p.chars().count() < vault::lock::MIN_LEN {
        return Err(format!(
            "a passphrase needs at least {} characters (several words are best)",
            vault::lock::MIN_LEN
        ));
    }
    // Anyone with a copy of vault.lock can try passphrases offline.
    let bits = cloak_send::backup::passphrase_bits(&p);
    if bits < STRONG_BITS {
        eprintln!(
            "Careful: this passphrase is easy to guess (about {bits:.0} bits) for anyone who \
             gets a copy of vault.lock. Five or six random words are much stronger."
        );
    }
    if *ask("Again: ")? != *p {
        return Err("the two don't match".into());
    }
    Ok(p)
}

fn where_key(dir: &Path) -> &'static str {
    match vault::keeper(dir) {
        Some("passphrase") => "it opens with your passphrase",
        Some("keychain") => "the key is in your system's keychain",
        Some(_) => "the key is in vault.key, next to the files",
        None => "nothing is encrypted yet",
    }
}

fn lock(dir: &Path) -> Result<(), String> {
    if vault::lock::is_locked(dir) {
        return Err(
            "the vault is locked already (`cloak vault passphrase` changes the passphrase)".into(),
        );
    }
    eprintln!(
        "Every cloak command that needs your settings will ask for this passphrase (scripts:\n\
         CLOAK_VAULT_PASSPHRASE). Without it they can't be opened: there's no way back."
    );
    let p = new_passphrase("New passphrase: ")?;
    vault::lock::lock(dir, &p).map_err(|e| e.to_string())?;
    println!(
        "Locked: the key is out of the keychain and the key file, and opens with your passphrase."
    );
    Ok(())
}

fn lock_off(dir: &Path) -> Result<(), String> {
    let p = ask("Passphrase: ")?;
    vault::lock::unlock_for_good(dir, &p).map_err(|e| e.to_string())?;
    println!("The vault isn't locked any more: {}.", where_key(dir));
    Ok(())
}

fn change(dir: &Path) -> Result<(), String> {
    let old = ask("Current passphrase: ")?;
    let new = new_passphrase("New passphrase: ")?;
    vault::lock::change(dir, &old, &new).map_err(|e| e.to_string())?;
    println!("Passphrase changed.");
    Ok(())
}

fn duress_off(dir: &Path) -> Result<(), String> {
    let p = ask("Passphrase (the real one): ")?;
    vault::lock::set_duress(dir, &p, None).map_err(|e| e.to_string())?;
    println!("No duress passphrase now.");
    Ok(())
}

fn duress(dir: &Path) -> Result<(), String> {
    if !vault::lock::is_locked(dir) {
        return Err(
            "the vault isn't locked with a passphrase: `cloak vault lock` first, then this".into(),
        );
    }
    eprintln!(
        "A duress passphrase opens an empty vault after destroying everything in this one, for\n\
         good: your identity, contacts, VPN credentials, history. Use it only when made to\n\
         unlock. It must be quite unlike the real one. The system VPN, if running, goes on;\n\
         when it stops it can't start again (`sudo cloak down` lifts its kill switch)."
    );
    let real = ask("Passphrase (the real one): ")?;
    let d = new_passphrase("Duress passphrase: ")?;
    vault::lock::set_duress(dir, &real, Some(&d)).map_err(|e| e.to_string())?;
    println!("Duress passphrase set.");
    Ok(())
}

fn path_in(dir: &Path, file: &str) -> PathBuf {
    let p = Path::new(file);
    if p.components().count() == 1 && !p.exists() {
        dir.join(p)
    } else {
        p.to_path_buf()
    }
}

fn status(dir: &Path, flags: &[&str]) -> Result<(), String> {
    let has = |f: &str| flags.contains(&f);
    // Opened only when asked (or given CLOAK_VAULT_PASSPHRASE): whether a
    // duress passphrase is set is for whoever has the real one.
    if std::env::var_os(vault::lock::PASSPHRASE_ENV).is_some() {
        vault::lock::open(dir).map_err(|e| e.to_string())?;
    } else if has("--unlock") && vault::lock::needs_unlock(dir) {
        let p = ask("Passphrase: ")?;
        vault::lock::unlock(dir, &p).map_err(|e| e.to_string())?;
    }
    let s = vault::status(dir);
    if has("--json") {
        let list = |v: &[vault::Unencrypted]| -> Vec<serde_json::Value> {
            v.iter()
                .map(|f| {
                    serde_json::json!({
                        "path": f.path.display().to_string(),
                        "name": f.name,
                        "why": f.why,
                        "expected": f.why.is_some(),
                    })
                })
                .collect()
        };
        let v = serde_json::json!({
            "dir": dir.display().to_string(),
            "keeper": s.keeper,
            "locked": s.locked,
            "open": s.open,
            "duress": s.duress,
            "encrypted": s.encrypted,
            "unencrypted": list(&s.unencrypted),
            "cache_dir": s.cache_dir.as_ref().map(|d| d.display().to_string()),
            "cache": list(&s.cache),
            "unexpected": s.unexpected().count(),
        });
        println!("{}", serde_json::to_string_pretty(&v).expect("json"));
        return Ok(());
    }
    println!("settings folder: {}", dir.display());
    println!(
        "key: {}",
        match (s.keeper, s.open) {
            (Some("passphrase"), true) => "locked with your passphrase (vault.lock), open now",
            (Some("passphrase"), false) => {
                "locked with your passphrase (vault.lock); every command that needs it asks"
            }
            (Some("keychain"), _) => "in your system's keychain (not locked with a passphrase)",
            (Some(_), _) => "in vault.key, next to the files (no keychain here; not locked)",
            (None, _) => "none yet (nothing encrypted)",
        }
    );
    if s.locked {
        println!(
            "duress passphrase: {}",
            match s.duress {
                Some(true) => "set",
                Some(false) => "not set",
                None => "only shown once you unlock (`cloak vault status --unlock`)",
            }
        );
    }
    println!(
        "encrypted: {} file{}",
        s.encrypted,
        if s.encrypted == 1 { "" } else { "s" }
    );
    if has("--all") {
        let mut files = vault::lock::encrypted(dir);
        files.sort();
        for f in files {
            println!("  {}", f.strip_prefix(dir).unwrap_or(&f).display());
        }
    }
    fn kept(v: &[vault::Unencrypted]) -> Vec<(&str, String)> {
        let v: Vec<&vault::Unencrypted> = v.iter().filter(|f| f.why.is_some()).collect();
        grouped(&v)
    }
    let mine = kept(&s.unencrypted);
    if !mine.is_empty() {
        println!("unencrypted on purpose:");
        for (why, names) in mine {
            println!("  {names}\n      {why}");
        }
    }
    let cache = kept(&s.cache);
    if !cache.is_empty() {
        println!(
            "in the cache folder ({}), unencrypted on purpose:",
            s.cache_dir
                .as_ref()
                .map(|d| d.display().to_string())
                .unwrap_or_default()
        );
        for (why, names) in cache {
            println!("  {names}\n      {why}");
        }
    }
    let odd: Vec<&vault::Unencrypted> = s.unexpected().collect();
    if odd.is_empty() {
        println!("nothing else of cloak's is unencrypted.");
    } else {
        println!("UNENCRYPTED, and shouldn't be (`cloak vault seal` encrypts them):");
        for f in odd {
            println!("  {}", f.path.display());
        }
    }
    Ok(())
}

/// The files with the same reason together: the reason, and their names
/// (a folder's files as `folder/` and how many).
fn grouped<'a>(files: &[&'a vault::Unencrypted]) -> Vec<(&'a str, String)> {
    let mut out: Vec<(&str, Vec<String>)> = Vec::new();
    for f in files {
        let why = f.why.unwrap_or_default();
        let name = match f.name.split_once('/') {
            Some((top, _)) if !f.name.ends_with(".lock") => format!("{top}/"),
            _ => f.name.clone(),
        };
        match out.iter_mut().find(|(w, _)| *w == why) {
            Some((_, names)) => names.push(name),
            None => out.push((why, vec![name])),
        }
    }
    out.into_iter()
        .map(|(why, names)| {
            let mut counted: Vec<(String, usize)> = Vec::new();
            for n in names {
                match counted.iter_mut().find(|(m, _)| *m == n) {
                    Some((_, c)) => *c += 1,
                    None => counted.push((n, 1)),
                }
            }
            let text = counted
                .into_iter()
                .map(|(n, c)| {
                    if n.ends_with('/') {
                        format!("{n} ({c} file{})", if c == 1 { "" } else { "s" })
                    } else {
                        n
                    }
                })
                .collect::<Vec<_>>()
                .join(", ");
            (why, text)
        })
        .collect()
}

/// A file in the vault: a settings file saved by hand in plaintext is
/// taken in (encrypted) as any reader would; any other plaintext file is
/// refused until `cloak vault seal`.
fn read_file(path: &Path) -> std::io::Result<Vec<u8>> {
    if vault::cover::is_setting(path) {
        return vault::read_settings(path)?.ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!("{}: there's none", path.display()),
            )
        });
    }
    vault::read(path)
}

/// Decrypts into a private temporary folder (in memory where the system
/// has one), opens the editor, then encrypts what was saved.
fn edit(path: &Path) -> Result<(), String> {
    let plain = match read_file(path) {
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
