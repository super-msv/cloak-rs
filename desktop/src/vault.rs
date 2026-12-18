//! The message history, encrypted on disk.
//!
//! A random 256-bit key, kept in the system's keychain (macOS Keychain,
//! Windows Credential Manager, the Secret Service on Linux), seals the
//! history with XChaCha20-Poly1305. Without a keychain the key goes in a
//! file only you can read, next to the history: no better than your
//! identity's own key file, and the settings say so.

use std::path::{Path, PathBuf};

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use cloak_send::contacts::write_private;

const MAGIC: &[u8; 8] = b"CLOAKH1\n";
const SERVICE: &str = "cloak-desktop";
const KEY_FILE: &str = "desktop-history.key";
pub const FILE: &str = "desktop-history.enc";
/// Before encryption: read once, then removed.
const OLD_FILE: &str = "desktop-history.json";

pub struct Vault {
    cipher: XChaCha20Poly1305,
    dir: PathBuf,
    /// "keychain" or "file".
    pub keeper: &'static str,
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex(s: &str) -> Option<[u8; 32]> {
    let s = s.trim();
    if s.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(s.get(i * 2..i * 2 + 2)?, 16).ok()?;
    }
    Some(out)
}

/// One keychain entry per settings folder.
fn entry(dir: &Path) -> Option<keyring::Entry> {
    keyring::Entry::new(SERVICE, &format!("history {}", dir.display())).ok()
}

fn from_keychain(dir: &Path) -> Result<Option<[u8; 32]>, ()> {
    let e = entry(dir).ok_or(())?;
    match e.get_password() {
        Ok(p) => Ok(unhex(&p)),
        Err(keyring::Error::NoEntry) => Ok(None),
        Err(_) => Err(()),
    }
}

fn to_keychain(dir: &Path, key: &[u8; 32]) -> bool {
    let Some(e) = entry(dir) else { return false };
    e.set_password(&hex(key)).is_ok() && from_keychain(dir) == Ok(Some(*key))
}

impl Vault {
    pub fn open(dir: &Path) -> Vault {
        let key_file = dir.join(KEY_FILE);
        let filed = std::fs::read_to_string(&key_file)
            .ok()
            .and_then(|t| unhex(&t));
        let (key, keeper) = match (from_keychain(dir), filed) {
            (Ok(Some(k)), _) => (k, "keychain"),
            // A key from before there was a keychain: move it there.
            (Ok(None), Some(k)) => {
                if to_keychain(dir, &k) {
                    let _ = std::fs::remove_file(&key_file);
                    (k, "keychain")
                } else {
                    (k, "file")
                }
            }
            (Ok(None), None) => {
                let k: [u8; 32] = rand::random();
                if to_keychain(dir, &k) {
                    (k, "keychain")
                } else {
                    let _ = write_private(&key_file, &hex(&k));
                    (k, "file")
                }
            }
            (Err(()), Some(k)) => (k, "file"),
            (Err(()), None) => {
                let k: [u8; 32] = rand::random();
                let _ = write_private(&key_file, &hex(&k));
                (k, "file")
            }
        };
        Vault {
            cipher: XChaCha20Poly1305::new(&key.into()),
            dir: dir.to_path_buf(),
            keeper,
        }
    }

    fn seal(&self, plain: &[u8]) -> Vec<u8> {
        let nonce: [u8; 24] = rand::random();
        let ct = self
            .cipher
            .encrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: plain,
                    aad: MAGIC,
                },
            )
            .expect("encrypting in memory");
        [MAGIC.as_slice(), &nonce, &ct].concat()
    }

    fn unseal(&self, data: &[u8]) -> Option<Vec<u8>> {
        let rest = data.strip_prefix(MAGIC.as_slice())?;
        if rest.len() < 24 {
            return None;
        }
        let (nonce, ct) = rest.split_at(24);
        self.cipher
            .decrypt(
                XNonce::from_slice(nonce),
                Payload {
                    msg: ct,
                    aad: MAGIC,
                },
            )
            .ok()
    }

    /// The history's JSON: decrypted, or from before encryption (which is
    /// then encrypted and removed). A history this key can't open is put
    /// aside, never overwritten.
    pub fn load(&self) -> Option<String> {
        let file = self.dir.join(FILE);
        if let Ok(data) = std::fs::read(&file) {
            match self.unseal(&data) {
                Some(plain) => return String::from_utf8(plain).ok(),
                None => {
                    let aside = self
                        .dir
                        .join(format!("{FILE}.unreadable-{}", crate::core::now()));
                    tracing::warn!(
                        "the history can't be opened with this key; kept as {}",
                        aside.display()
                    );
                    let _ = std::fs::rename(&file, aside);
                }
            }
        }
        let old = self.dir.join(OLD_FILE);
        let text = std::fs::read_to_string(&old).ok()?;
        if self.save(&text).is_ok() {
            let _ = std::fs::remove_file(&old);
        }
        Some(text)
    }

    pub fn save(&self, json: &str) -> std::io::Result<()> {
        let file = self.dir.join(FILE);
        let tmp = self.dir.join(format!("{FILE}.tmp"));
        write_private_bytes(&tmp, &self.seal(json.as_bytes()))?;
        std::fs::rename(tmp, file)
    }

    pub fn remove(&self) {
        let _ = std::fs::remove_file(self.dir.join(FILE));
        let _ = std::fs::remove_file(self.dir.join(OLD_FILE));
    }
}

/// Like `write_private` (which gives it its owner-only permissions, on
/// Windows too), for bytes.
fn write_private_bytes(path: &Path, data: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    write_private(path, "")?;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .truncate(true)
        .open(path)?;
    f.write_all(data)?;
    f.sync_all()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seals_and_refuses_tampering() {
        let v = Vault {
            cipher: XChaCha20Poly1305::new(&[7u8; 32].into()),
            dir: std::env::temp_dir(),
            keeper: "file",
        };
        let mut s = v.seal(b"hello");
        assert_eq!(v.unseal(&s).as_deref(), Some(&b"hello"[..]));
        assert!(!s.windows(5).any(|w| w == b"hello"));
        let n = s.len() - 1;
        s[n] ^= 1;
        assert!(v.unseal(&s).is_none());
        assert_eq!(unhex(&hex(&[9u8; 32])), Some([9u8; 32]));
    }
}
