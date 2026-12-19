//! Sealed files for `/export`: [age](https://age-encryption.org)
//! encryption to your own key (kept in cloak's vault), to an age
//! recipient you name (`age1...`), or with a passphrase. `cloak code
//! export-open FILE` opens one sealed to your key or a passphrase; one
//! with a passphrase or to a recipient opens with the `age` tool as well.
//!
//! Your key is made the first time it's needed and kept encrypted in the
//! vault (`code/export-key`), never in the file: nobody without your
//! vault can open what's sealed to it. It's age's post-quantum hybrid
//! (ML-KEM-768 with X25519, `age1pq1...`). A recipient you name may be
//! either kind: a post-quantum one, or a classic X25519 one (`age1...`),
//! which a future quantum computer could break.
//!
//! ```
//! use cloak_code::sealed::{self, To};
//!
//! let dir = std::env::temp_dir().join(format!("sealed-doc-{}", std::process::id()));
//! let to = To::Passphrase("correct horse battery staple".into());
//! let file = sealed::seal(b"# the conversation", &to, &dir).unwrap();
//! assert!(file.starts_with(b"age-encryption.org/v1"));
//! let open = sealed::open(&file, &dir, Some("correct horse battery staple")).unwrap();
//! assert_eq!(open, b"# the conversation");
//! assert!(sealed::open(&file, &dir, Some("wrong")).is_err());
//! ```

use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use age::secrecy::{ExposeSecret, SecretString};

/// Who can open a sealed file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum To {
    /// You: your key in cloak's vault.
    Own,
    /// The holder of this age recipient (`age1...`).
    Recipient(String),
    /// Whoever knows this passphrase.
    Passphrase(String),
}

/// Where your key is kept, in the settings folder `settings`.
pub fn key_path(settings: &Path) -> PathBuf {
    settings.join("code").join("export-key")
}

/// Your key: read from the vault, or made and kept there the first time
/// (`make`; else none yet is an error).
fn own_identity(settings: &Path, make: bool) -> Result<Box<dyn Own>, String> {
    let p = key_path(settings);
    match cloak_reqwest::vault::read_to_string(&p) {
        Ok(text) => {
            let t = text.trim();
            if let Ok(id) = t.parse::<age::pq::Identity>() {
                return Ok(Box::new(id));
            }
            // A classic key, from before: still opens what it sealed.
            #[allow(deprecated)]
            let classic = t.parse::<age::x25519::Identity>();
            classic
                .map(|id| Box::new(id) as Box<dyn Own>)
                .map_err(|_| format!("{}: not an age key", p.display()))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound && make => {
            let id = age::pq::Identity::generate();
            if let Some(d) = p.parent() {
                std::fs::create_dir_all(d).map_err(|e| format!("{}: {e}", d.display()))?;
            }
            cloak_reqwest::vault::write(&p, id.to_string().expose_secret().as_bytes())
                .map_err(|e| format!("{}: {e}", p.display()))?;
            Ok(Box::new(id))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Err(format!(
            "there's no export key in this settings folder ({}): the file was sealed elsewhere",
            p.display()
        )),
        Err(e) => Err(format!("{}: {e}", p.display())),
    }
}

/// Your key, of either kind: it opens, and says whom to seal to.
trait Own: age::Identity {
    fn recipient(&self) -> Box<dyn age::Recipient + Send>;
    fn public(&self) -> String;
    fn identity(&self) -> &dyn age::Identity;
}

impl Own for age::pq::Identity {
    fn recipient(&self) -> Box<dyn age::Recipient + Send> {
        Box::new(self.to_public())
    }
    fn public(&self) -> String {
        self.to_public().to_string()
    }
    fn identity(&self) -> &dyn age::Identity {
        self
    }
}

#[allow(deprecated)]
impl Own for age::x25519::Identity {
    fn recipient(&self) -> Box<dyn age::Recipient + Send> {
        Box::new(self.to_public())
    }
    fn public(&self) -> String {
        self.to_public().to_string()
    }
    fn identity(&self) -> &dyn age::Identity {
        self
    }
}

/// A recipient you name: post-quantum (`age1pq1...`) or classic
/// (`age1...`).
fn recipient(k: &str) -> Result<Box<dyn age::Recipient + Send>, String> {
    let k = k.trim();
    if let Ok(r) = k.parse::<age::pq::Recipient>() {
        return Ok(Box::new(r));
    }
    #[allow(deprecated)]
    let classic = k.parse::<age::x25519::Recipient>();
    classic
        .map(|r| Box::new(r) as Box<dyn age::Recipient + Send>)
        .map_err(|_| format!("`{k}` isn't an age recipient (age1pq1... or age1...)"))
}

/// Your own recipient (`age1pq1...`), to seal to from elsewhere.
pub fn own_recipient(settings: &Path) -> Result<String, String> {
    Ok(own_identity(settings, true)?.public())
}

/// `plain`, sealed `to` someone (your key in `settings`' vault for
/// [`To::Own`]).
pub fn seal(plain: &[u8], to: &To, settings: &Path) -> Result<Vec<u8>, String> {
    let encryptor = match to {
        To::Own | To::Recipient(_) => {
            let r = match to {
                To::Recipient(k) => recipient(k)?,
                _ => own_identity(settings, true)?.recipient(),
            };
            age::Encryptor::with_recipients(std::iter::once(&*r as &dyn age::Recipient))
                .map_err(|e| e.to_string())?
        }
        To::Passphrase(p) => {
            if p.chars().count() < 8 {
                return Err("a passphrase needs at least 8 characters".into());
            }
            age::Encryptor::with_user_passphrase(SecretString::from(p.clone()))
        }
    };
    let mut out = Vec::new();
    let mut w = encryptor.wrap_output(&mut out).map_err(|e| e.to_string())?;
    w.write_all(plain).map_err(|e| e.to_string())?;
    w.finish().map_err(|e| e.to_string())?;
    Ok(out)
}

/// Whether `bytes` are an age file.
pub fn is_sealed(bytes: &[u8]) -> bool {
    bytes.starts_with(b"age-encryption.org/v1")
}

/// Whether a sealed file asks for a passphrase.
pub fn needs_passphrase(sealed: &[u8]) -> bool {
    age::Decryptor::new(sealed).is_ok_and(|d| d.is_scrypt())
}

/// Opens a sealed file: with `passphrase` if it was sealed with one,
/// else with your key in `settings`' vault.
pub fn open(sealed: &[u8], settings: &Path, passphrase: Option<&str>) -> Result<Vec<u8>, String> {
    let d = age::Decryptor::new(sealed).map_err(|_| "not a sealed file".to_string())?;
    let mut r: Box<dyn Read> = if d.is_scrypt() {
        let p = passphrase.ok_or("it was sealed with a passphrase: give it")?;
        let id = age::scrypt::Identity::new(SecretString::from(p.to_string()));
        Box::new(
            d.decrypt(std::iter::once(&id as &dyn age::Identity))
                .map_err(|e| match e {
                    age::DecryptError::DecryptionFailed => "wrong passphrase".to_string(),
                    e => e.to_string(),
                })?,
        )
    } else {
        let id = own_identity(settings, false)?;
        Box::new(d.decrypt(std::iter::once(id.identity())).map_err(|_| {
            "it wasn't sealed to your key (sealed to someone else's: they open it with \
                     `age -d`)"
                .to_string()
        })?)
    };
    let mut out = Vec::new();
    r.read_to_end(&mut out)
        .map_err(|_| "the file is damaged".to_string())?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn own_key_and_recipients() {
        let d = tempfile::tempdir().unwrap();
        // SAFETY: tests here don't read the variable concurrently.
        unsafe { std::env::set_var("CLOAK_KEYCHAIN", "off") };
        let f = seal(b"hello", &To::Own, d.path()).unwrap();
        assert!(is_sealed(&f) && !needs_passphrase(&f));
        assert!(!f.windows(5).any(|w| w == b"hello"));
        // The key is kept and used again.
        let key = std::fs::read(key_path(d.path())).unwrap();
        let g = seal(b"again", &To::Own, d.path()).unwrap();
        assert_eq!(std::fs::read(key_path(d.path())).unwrap(), key);
        assert_eq!(open(&f, d.path(), None).unwrap(), b"hello");
        assert_eq!(open(&g, d.path(), None).unwrap(), b"again");
        // Another settings folder can't open it.
        let other = tempfile::tempdir().unwrap();
        assert!(open(&f, other.path(), None).is_err());
        // To a recipient: not openable with our key.
        let them = age::pq::Identity::generate();
        let r = them.to_public().to_string();
        let h = seal(b"theirs", &To::Recipient(r), d.path()).unwrap();
        assert!(open(&h, d.path(), None).is_err());
        // A classic X25519 recipient still works.
        #[allow(deprecated)]
        let classic = age::x25519::Identity::generate().to_public().to_string();
        assert!(seal(b"theirs", &To::Recipient(classic), d.path()).is_ok());
        assert!(seal(b"x", &To::Recipient("nope".into()), d.path()).is_err());
        assert!(seal(b"x", &To::Passphrase("short".into()), d.path()).is_err());
        assert!(own_recipient(d.path()).unwrap().starts_with("age1pq1"));
    }
}
