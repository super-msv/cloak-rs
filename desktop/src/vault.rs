//! The message history, encrypted on disk by the settings vault
//! ([`cloak_reqwest::vault`]) with a key of its own, derived from the
//! folder's key (in the system's keychain: macOS Keychain, Windows
//! Credential Manager, the Secret Service on Linux; in a file only you can
//! read where there is none).
//!
//! It fails closed: when the history can't be opened (a keychain that won't
//! give the key), it's left as it is, nothing is kept until it can be, and
//! the settings say why. It never starts again with a new key.
//!
//! Before 0.8 it had a keychain entry of its own ("cloak-desktop"), or a
//! key file next to it: such a history is moved into the vault once, and
//! the old key removed.

use std::path::{Path, PathBuf};

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use cloak_reqwest::vault::{self, HISTORY_FILE as FILE, MAGIC_HISTORY_V1, Zeroizing};

const OLD_SERVICE: &str = "cloak-desktop";
const OLD_KEY_FILE: &str = "desktop-history.key";
/// Before encryption: read once, then removed.
const OLD_FILE: &str = "desktop-history.json";

pub struct Vault {
    dir: PathBuf,
    /// "keychain" or "file": where the key is.
    pub keeper: &'static str,
    /// Why the history can't be kept, when it can't.
    pub problem: Option<String>,
}

impl Vault {
    pub fn open(dir: &Path) -> Vault {
        let file = dir.join(FILE);
        clear_temporaries(dir);
        let problem = match std::fs::read(&file) {
            Ok(data) if data.starts_with(MAGIC_HISTORY_V1) => migrate(dir, &data).err(),
            Ok(_) => vault::read(&file).err().map(|e| unreadable(&e.to_string())),
            Err(_) => None,
        };
        if let Some(p) = &problem {
            tracing::warn!("{p}");
        }
        Vault {
            dir: dir.to_path_buf(),
            keeper: vault::keeper_of(&file).unwrap_or("file"),
            problem,
        }
    }

    /// The history's JSON: decrypted, or from before encryption (which is
    /// then encrypted and removed). Nothing when it can't be opened.
    pub fn load(&self) -> Option<String> {
        if self.problem.is_some() {
            return None;
        }
        if let Ok(text) = vault::read_to_string(&self.dir.join(FILE)) {
            return Some(text);
        }
        let old = self.dir.join(OLD_FILE);
        let text = std::fs::read_to_string(&old).ok()?;
        if self.save(&text).is_ok() {
            let _ = std::fs::remove_file(&old);
        }
        Some(text)
    }

    /// Replaces the history on disk, all at once: what was taken out of it
    /// (disappearing messages) is in no file left behind.
    pub fn save(&self, json: &str) -> std::io::Result<()> {
        if let Some(p) = &self.problem {
            return Err(std::io::Error::other(p.clone()));
        }
        vault::write(&self.dir.join(FILE), json.as_bytes())
    }

    pub fn remove(&self) {
        let _ = std::fs::remove_file(self.dir.join(FILE));
        let _ = std::fs::remove_file(self.dir.join(OLD_FILE));
        clear_temporaries(&self.dir);
    }
}

fn unreadable(why: &str) -> String {
    format!(
        "Your message history can't be opened ({why}). It's left as it is, and \
         nothing is kept until it can be: unlock your system's keychain and \
         restart cloak, or turn history off to delete it."
    )
}

/// Half-written copies a crash may have left (older messages among them).
fn clear_temporaries(dir: &Path) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for e in entries.flatten() {
        let name = e.file_name();
        let name = name.to_string_lossy();
        if name.starts_with(FILE) && name.ends_with(".tmp") {
            let _ = std::fs::remove_file(e.path());
        }
    }
}

/// Moves a history from before 0.8 into the vault, then removes its key.
fn migrate(dir: &Path, data: &[u8]) -> Result<(), String> {
    // (`CLOAK_KEYCHAIN=off`: never ask the keychain, as the vault does.)
    let off = std::env::var("CLOAK_KEYCHAIN").is_ok_and(|v| {
        matches!(
            v.to_ascii_lowercase().as_str(),
            "off" | "0" | "no" | "false"
        )
    });
    let entry = if off {
        Err(keyring::Error::NoEntry)
    } else {
        keyring::Entry::new(OLD_SERVICE, &format!("history {}", dir.display()))
    };
    let key_file = dir.join(OLD_KEY_FILE);
    let filed = std::fs::read_to_string(&key_file)
        .ok()
        .map(Zeroizing::new)
        .and_then(|t| vault::unhex(&t));
    let from_keychain = match &entry {
        Ok(e) => match e.get_password().map(Zeroizing::new) {
            Ok(p) => Ok(vault::unhex(&p)),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(e) => Err(e.to_string()),
        },
        Err(e) => Err(e.to_string()),
    };
    let key = match (from_keychain, filed) {
        (Ok(Some(k)), _) | (_, Some(k)) => Zeroizing::new(k),
        (Err(e), None) => return Err(unreadable(&e)),
        (Ok(None), None) => return Err(unreadable("its key is gone")),
    };
    let plain =
        Zeroizing::new(open_old(&key, data).ok_or_else(|| unreadable("its key doesn't open it"))?);
    vault::write(&dir.join(FILE), &plain).map_err(|e| unreadable(&e.to_string()))?;
    if let Ok(e) = entry {
        let _ = e.delete_credential();
    }
    let _ = std::fs::remove_file(key_file);
    Ok(())
}

fn open_old(key: &[u8; 32], data: &[u8]) -> Option<Vec<u8>> {
    let rest = data.strip_prefix(MAGIC_HISTORY_V1)?;
    if rest.len() < 24 {
        return None;
    }
    let (nonce, ct) = rest.split_at(24);
    XChaCha20Poly1305::new(key.into())
        .decrypt(
            XNonce::from_slice(nonce),
            Payload {
                msg: ct,
                aad: MAGIC_HISTORY_V1,
            },
        )
        .ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn old_seal(key: &[u8; 32], plain: &[u8]) -> Vec<u8> {
        let nonce = [3u8; 24];
        let ct = XChaCha20Poly1305::new(key.into())
            .encrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: plain,
                    aad: MAGIC_HISTORY_V1,
                },
            )
            .unwrap();
        [MAGIC_HISTORY_V1, &nonce, &ct].concat()
    }

    #[test]
    fn an_old_history_moves_into_the_vault() {
        let d = std::env::temp_dir().join(format!("cloak-hist-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let k = [9u8; 32];
        std::fs::write(d.join(OLD_KEY_FILE), vault::hex(&k)).unwrap();
        std::fs::write(d.join(FILE), old_seal(&k, br#"{"convs":{}}"#)).unwrap();
        std::fs::write(d.join(format!("{FILE}.0123.tmp")), "stale").unwrap();
        let v = Vault::open(&d);
        assert!(v.problem.is_none(), "{:?}", v.problem);
        assert!(!d.join(OLD_KEY_FILE).exists());
        assert!(!d.join(format!("{FILE}.0123.tmp")).exists());
        let raw = std::fs::read(d.join(FILE)).unwrap();
        assert!(raw.starts_with(vault::MAGIC));
        assert_eq!(v.load().as_deref(), Some(r#"{"convs":{}}"#));
        // Damaged: refused, and kept.
        let mut bad = raw.clone();
        *bad.last_mut().unwrap() ^= 1;
        std::fs::write(d.join(FILE), &bad).unwrap();
        let v = Vault::open(&d);
        assert!(v.problem.is_some());
        assert!(v.load().is_none());
        assert!(v.save("{}").is_err());
        assert_eq!(std::fs::read(d.join(FILE)).unwrap(), bad);
        std::fs::remove_dir_all(&d).unwrap();
    }
}
