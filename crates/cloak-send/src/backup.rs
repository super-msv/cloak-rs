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
//! - Contacts' one-time prekeys it had taken aren't used after a restore
//!   (they may have been used since the backup, and an item to a used one
//!   couldn't be read): fresh ones are taken.
//! - This device's numbering of what it sends (`sent.json`) isn't kept: a
//!   restored device numbers afresh, which recipients take in their
//!   stride. Its group chains, which would be behind, are replaced: it
//!   makes itself new sender keys in each group, sent to the members
//!   before its next post.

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
    // Key changes (see `crate::rotate`): who wasn't told yet, contacts'
    // old keys.
    "rotations.json",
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
    /// How many contacts.
    pub contacts: usize,
    /// How many groups.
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

/// The strength a backup's passphrase needs, in bits (see
/// [`passphrase_bits`]). Anyone with the file can try passphrases offline
/// as fast as their hardware does scrypt.
pub const MIN_PASSPHRASE_BITS: f64 = 45.0;

/// Common passwords and words in them: each counts as one guess from a
/// short list, not as its letters.
const COMMON: &[&str] = &[
    "password",
    "passw0rd",
    "qwertyuiop",
    "qwerty",
    "azerty",
    "asdfgh",
    "zxcvbn",
    "letmein",
    "welcome",
    "iloveyou",
    "admin",
    "monkey",
    "dragon",
    "sunshine",
    "football",
    "baseball",
    "princess",
    "master",
    "shadow",
    "login",
    "abc123",
    "starwars",
    "trustno1",
    "secret",
    "hello",
    "freedom",
    "whatever",
    "cloak",
    "backup",
    "passphrase",
    "changeme",
    "default",
];

/// About how many bits of guessing a passphrase takes, roughly as zxcvbn
/// counts: each character from the alphabet of the kinds it uses
/// (lowercase, uppercase, digits, others), but a character that repeats
/// the one before or continues a run (`aaa`, `abc`, `321`) a bit each, a
/// common password or word from a short list a few bits, and the whole
/// repeated (`abcabc`) as once plus the count.
pub fn passphrase_bits(p: &str) -> f64 {
    let chars: Vec<char> = p.chars().collect();
    let n = chars.len();
    // A shorter piece over and over.
    for unit in 1..=n / 2 {
        if n.is_multiple_of(unit) && chars.chunks(unit).all(|c| c == &chars[..unit]) {
            let once: String = chars[..unit].iter().collect();
            return passphrase_bits(&once) + ((n / unit) as f64).log2();
        }
    }
    let lower = p.to_lowercase();
    let mut rest = lower.clone();
    let mut words = 0;
    for w in COMMON {
        while let Some(i) = rest.find(w) {
            rest.replace_range(i..i + w.len(), "\u{1}");
            words += 1;
        }
    }
    let kept: Vec<char> = rest.chars().collect();
    let orig: Vec<char> = p.chars().collect();
    // The alphabet: from the characters as typed (case counts).
    let mut pool = 0u32;
    if orig.iter().any(|c| c.is_lowercase()) {
        pool += 26;
    }
    if orig.iter().any(|c| c.is_uppercase()) {
        pool += 26;
    }
    if orig.iter().any(|c| c.is_ascii_digit()) {
        pool += 10;
    }
    if orig.iter().any(|c| !c.is_alphanumeric()) {
        pool += 33;
    }
    let per = f64::from(pool.max(10)).log2();
    let mut bits = f64::from(words) * (COMMON.len() as f64).log2();
    let mut prev: Option<char> = None;
    for &c in &kept {
        if c == '\u{1}' {
            prev = None;
            continue;
        }
        let run = prev.is_some_and(|q| {
            let d = c as i64 - q as i64;
            d.abs() <= 1
        });
        bits += if run { 1.0 } else { per };
        prev = Some(c);
    }
    bits
}

/// Whether `p` is strong enough for a backup ([`MIN_PASSPHRASE_BITS`]);
/// if not, what to do.
pub fn check_passphrase(p: &str) -> Result<(), String> {
    let bits = passphrase_bits(p);
    if bits >= MIN_PASSPHRASE_BITS {
        return Ok(());
    }
    Err(format!(
        "that passphrase is too easy to guess (about {bits:.0} bits; a backup needs \
         {MIN_PASSPHRASE_BITS:.0}): anyone with the file can try passphrases as fast as they \
         like. Use four or more random words, or 12 or more characters mixing letters, digits \
         and symbols"
    ))
}

/// Writes a backup of the contacts folder `dir` to `out`, encrypted with
/// `passphrase` (strong enough: [`check_passphrase`]).
pub fn write(dir: &Path, passphrase: &str, out: &mut dyn Write) -> Result<Summary, String> {
    check_passphrase(passphrase)?;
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
    // Contacts' one-time prekeys taken before the backup may have been
    // used since.
    if bundle.files.contains_key("prekeys.json") {
        crate::prekey::after_restore(dir)?;
    }
    // New group keys: the chains in the backup are behind.
    if bundle.files.contains_key("groups.json") {
        crate::group::renew_all(dir)?;
    }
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

    /// Easy passphrases are refused for a backup, with what to use; random
    /// words or mixed characters pass.
    #[test]
    fn backup_passphrases_need_strength() {
        for weak in [
            "pw",
            "hunter2",
            "password123456",
            "Password1!",
            "aaaaaaaaaaaaaaaaaaaa",
            "abcabcabcabcabcabc",
            "1234567890123",
            "qwertyuiop",
            "letmein letmein",
            "a long passphrase",
        ] {
            let e = check_passphrase(weak).unwrap_err();
            assert!(
                e.contains("too easy") && e.contains("random words"),
                "{weak}: {e}"
            );
        }
        for strong in [
            "correct horse battery staple",
            "Tr0ub4dor&3x",
            "vqkzmrtpwle",
        ] {
            assert!(
                check_passphrase(strong).is_ok(),
                "{strong}: {:.0}",
                passphrase_bits(strong)
            );
        }
        let from = dir("weak");
        Identity::load_or_create(&from).unwrap();
        let e = write(&from, "hunter2", &mut Vec::new()).unwrap_err();
        assert!(e.contains("too easy"), "{e}");
    }

    #[test]
    fn back_up_and_restore() {
        let (from, to) = (dir("from"), dir("to"));
        assert!(write(&from, "correct horse battery", &mut Vec::new()).is_err());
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

    /// A restored device's group chains would be behind (its posts refused
    /// as already read): it makes itself new keys instead.
    #[test]
    fn restore_renews_group_keys() {
        let (from, to) = (dir("groups-from"), dir("groups-to"));
        let me = Identity::load_or_create(&from).unwrap();
        crate::group::save_test_group(&from, &me);
        let before = crate::group::my_senders(&from);
        assert_eq!(before[0].1, 5);
        let mut file = Vec::new();
        write(&from, "correct horse battery", &mut file).unwrap();
        restore(&to, "correct horse battery", &mut &file[..], false).unwrap();
        let after = crate::group::my_senders(&to);
        assert_eq!(after.len(), 1);
        assert_ne!(after[0].0, before[0].0);
        assert_eq!((after[0].1, after[0].2), (0, true));
    }
}
