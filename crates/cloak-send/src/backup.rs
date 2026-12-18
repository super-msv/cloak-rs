//! Backups: the whole contacts folder (your identity, contacts, groups,
//! prekeys, what's been collected, timers) in one file, encrypted with a
//! passphrase (age's scrypt mode, like `cloak seal --passphrase`).
//!
//! - Restoring puts it back in a folder, and refuses to replace an
//!   identity that's there unless told to.
//! - A restored identity *is* you: restoring it on a second computer
//!   while the first is still in use makes the two share keys, including
//!   one device's prekeys, so each may read (and delete) what was left for
//!   the other. To use one identity on two devices, link them instead
//!   (`cloak devices link`): each gets its own prekeys.
//! - The file holds the prekeys' secrets as they were: whoever has it and
//!   the passphrase can read what was sent to those prekeys while they
//!   were in use, as anyone with your device could. Keep it as safe as the
//!   device.
//! - This device's numbering of what it sends (`sent.json`) isn't kept: a
//!   restored device numbers afresh, which recipients take in their
//!   stride.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::path::Path;

use age::secrecy::SecretString;
use serde::{Deserialize, Serialize};

use crate::contacts::{Identity, read_secret, write_secret};

/// The files a backup holds, in the contacts folder.
pub const FILES: &[&str] = &[
    "identity.json",
    "contacts.json",
    "groups.json",
    "prekeys.json",
    "seen.json",
    "timers.json",
];

#[derive(Serialize, Deserialize)]
struct Bundle {
    /// The format.
    cloak_backup: u32,
    /// When it was made (Unix seconds).
    made: u64,
    /// Each file's text, by name.
    files: BTreeMap<String, String>,
}

/// What a backup holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Summary {
    pub contacts: usize,
    pub groups: usize,
    /// The identity is linked to other devices.
    pub linked: bool,
    /// When the backup was made.
    pub made: u64,
}

fn summary(bundle: &Bundle) -> Summary {
    let count = |name: &str| {
        bundle
            .files
            .get(name)
            .and_then(|t| serde_json::from_str::<Vec<serde_json::Value>>(t).ok())
            .map_or(0, |l| l.len())
    };
    Summary {
        contacts: count("contacts.json"),
        groups: count("groups.json"),
        linked: bundle
            .files
            .get("identity.json")
            .and_then(|t| Identity::from_json(t))
            .is_some_and(|id| id.linked()),
        made: bundle.made,
    }
}

/// Writes a backup of the contacts folder `dir` to `out`, encrypted with
/// `passphrase`.
pub fn write(dir: &Path, passphrase: &str, out: &mut dyn Write) -> Result<Summary, String> {
    let mut files = BTreeMap::new();
    for name in FILES {
        let path = dir.join(name);
        match read_secret(&path) {
            Ok(text) => {
                files.insert(name.to_string(), text);
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(format!("{}: {e}", path.display())),
        }
    }
    if !files
        .get("identity.json")
        .is_some_and(|t| Identity::from_json(t).is_some())
    {
        return Err(format!(
            "nothing to back up: no identity in {}",
            dir.display()
        ));
    }
    let bundle = Bundle {
        cloak_backup: 1,
        made: crate::mailbox::now(),
        files,
    };
    let json = serde_json::to_vec(&bundle).expect("json");
    crate::seal::seal_with_passphrase(passphrase, &mut &json[..], out)?;
    Ok(summary(&bundle))
}

/// Restores a backup from `input` into the contacts folder `dir`. Refuses
/// if there's an identity there already, unless `replace`; then the files
/// a backup holds are all replaced (those it doesn't have are removed).
pub fn restore(
    dir: &Path,
    passphrase: &str,
    input: &mut dyn Read,
    replace: bool,
) -> Result<Summary, String> {
    if dir.join("identity.json").exists() && !replace {
        return Err(format!(
            "there's an identity in {} already: restoring replaces it, and everything \
             that goes with it (pass --force to go ahead)",
            dir.display()
        ));
    }
    let bad = || "not a cloak backup".to_string();
    let decryptor = age::Decryptor::new(input).map_err(|_| bad())?;
    if !decryptor.is_scrypt() {
        return Err(bad());
    }
    let id = age::scrypt::Identity::new(SecretString::from(passphrase.to_string()));
    let mut reader = decryptor
        .decrypt(std::iter::once(&id as &dyn age::Identity))
        .map_err(|e| match e {
            age::DecryptError::DecryptionFailed => "wrong passphrase".to_string(),
            e => e.to_string(),
        })?;
    let mut json = Vec::new();
    reader
        .read_to_end(&mut json)
        .map_err(|_| "the backup is damaged".to_string())?;
    let bundle: Bundle = serde_json::from_slice(&json).map_err(|_| bad())?;
    if bundle.cloak_backup != 1 {
        return Err("a backup from a newer version of cloak".into());
    }
    if !bundle
        .files
        .get("identity.json")
        .is_some_and(|t| Identity::from_json(t).is_some())
    {
        return Err(bad());
    }
    std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    // The identity last: a restore cut short leaves none, so it can be
    // tried again without --force.
    let mut names: Vec<&&str> = FILES.iter().filter(|n| **n != "identity.json").collect();
    names.push(&"identity.json");
    for name in names {
        let path = dir.join(name);
        match bundle.files.get(*name) {
            Some(text) => write_secret(&path, text),
            None => match std::fs::remove_file(&path) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
                _ => Ok(()),
            },
        }
        .map_err(|e| format!("{}: {e}", path.display()))?;
    }
    // A fresh numbering of what this device sends.
    let _ = std::fs::remove_file(dir.join("sent.json"));
    Ok(summary(&bundle))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dir(name: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("cloak-backup-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        d
    }

    #[test]
    fn back_up_and_restore() {
        let (from, to) = (dir("from"), dir("to"));
        assert!(write(&from, "pw", &mut Vec::new()).is_err());
        let me = Identity::load_or_create(&from).unwrap();
        let mut contacts = crate::contacts::Contacts::load(&from).unwrap();
        contacts.add(crate::contacts::Contact {
            name: "sam".into(),
            key: [5; 32],
        });
        contacts.save().unwrap();
        crate::timer::set(&from, "c:x", 3600, 1);
        let mut file = Vec::new();
        let made = write(&from, "correct horse", &mut file).unwrap();
        assert_eq!((made.contacts, made.groups, made.linked), (1, 0, false));
        assert!(file.starts_with(b"age-encryption.org/v1\n"));
        assert!(restore(&to, "wrong", &mut &file[..], false).is_err());
        let got = restore(&to, "correct horse", &mut &file[..], false).unwrap();
        assert_eq!(got, made);
        let again = Identity::load_or_create(&to).unwrap();
        assert_eq!(again.public(), me.public());
        assert_eq!(crate::contacts::Contacts::load(&to).unwrap().list.len(), 1);
        assert_eq!(crate::timer::get(&to, "c:x"), 3600);
        // Not over an identity, unless told.
        let e = restore(&to, "correct horse", &mut &file[..], false).unwrap_err();
        assert!(e.contains("--force"), "{e}");
        let other = dir("other");
        Identity::load_or_create(&other).unwrap();
        crate::group::Groups::load(&other).unwrap().save().unwrap();
        restore(&other, "correct horse", &mut &file[..], true).unwrap();
        assert_eq!(
            Identity::load_or_create(&other).unwrap().public(),
            me.public()
        );
        // What the backup didn't have is gone.
        assert!(!other.join("groups.json").exists());
        // Not a backup.
        let mut sealed = Vec::new();
        crate::seal::seal_with_passphrase("pw", &mut &b"{}"[..], &mut sealed).unwrap();
        assert!(restore(&dir("x"), "pw", &mut &sealed[..], false).is_err());
    }
}
