//! Contacts: pair once with a code, then send and chat without one.
//!
//! - Each person has a long-term X25519 identity key ([`Identity`]), made
//!   the first time it's needed and kept in a private file.
//! - Pairing runs over a code session (whose key only the two of them
//!   have), where each side sends its public key: what arrives is the key
//!   of whoever typed the code, nobody else's.
//! - Later, both sides find each other on a relay channel derived from the
//!   two public keys (which only they know), and a Noise `KK` handshake
//!   proves each one has the private key the other saved. Someone else on
//!   that channel can't complete it.
//! - The same identity can be on several devices: it's copied, with the
//!   contacts, over a code session ([`crate::give_device`]). Linked
//!   devices leave mailbox items for each other.

use std::io;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// A public key.
pub type PublicKey = [u8; 32];

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(text: &str) -> Option<[u8; 32]> {
    let text = text.trim();
    if text.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(text.get(i * 2..i * 2 + 2)?, 16).ok()?;
    }
    Some(out)
}

/// Writes a secret file: encrypted, and only this user can read it (see
/// [`cloak_reqwest::vault`]).
pub fn write_secret(path: &Path, text: &str) -> io::Result<()> {
    cloak_reqwest::vault::write(path, text.as_bytes())
}

/// Reads a file [`write_secret`] wrote (or a plaintext one from before).
pub fn read_secret(path: &Path) -> io::Result<String> {
    cloak_reqwest::vault::read_to_string(path)
}

/// Writes a file only this user can read (not encrypted).
pub fn write_private(path: &Path, text: &str) -> io::Result<()> {
    use std::io::Write;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension("tmp");
    let _ = std::fs::remove_file(&tmp);
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file = options.open(&tmp)?;
    file.write_all(text.as_bytes())?;
    file.sync_all()?;
    drop(file);
    std::fs::rename(&tmp, path)
}

/// Where identities and contacts live: `<cloak config>/send/`.
pub fn default_dir() -> Option<PathBuf> {
    cloak_reqwest::envfile::config_dir().map(|d| d.join("send"))
}

/// This person's long-term key.
#[derive(Clone)]
pub struct Identity {
    secret: [u8; 32],
    public: PublicKey,
    linked: bool,
}

#[derive(Serialize, Deserialize)]
struct IdentityFile {
    secret: String,
    public: String,
    /// On more than one device.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    linked: bool,
}

impl Identity {
    pub fn generate() -> Identity {
        let pair = snow::Builder::new(KK.parse().expect("valid Noise name"))
            .generate_keypair()
            .expect("key generation");
        Identity {
            secret: pair.private.try_into().expect("32 bytes"),
            public: pair.public.try_into().expect("32 bytes"),
            linked: false,
        }
    }

    /// The identity in `dir`, made (and saved) the first time.
    pub fn load_or_create(dir: &Path) -> io::Result<Identity> {
        let path = dir.join("identity.json");
        match read_secret(&path) {
            Ok(text) => {
                let bad = || {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("{}: damaged", path.display()),
                    )
                };
                let file: IdentityFile = serde_json::from_str(&text).map_err(|_| bad())?;
                Ok(Identity {
                    secret: unhex(&file.secret).ok_or_else(bad)?,
                    public: unhex(&file.public).ok_or_else(bad)?,
                    linked: file.linked,
                })
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                let id = Identity::generate();
                id.save(dir)?;
                Ok(id)
            }
            Err(e) => Err(e),
        }
    }

    pub fn public(&self) -> &PublicKey {
        &self.public
    }

    /// The same identity, marked as used on more than one device.
    pub fn as_linked(&self) -> Identity {
        Identity::from_secret(self.secret, true)
    }

    pub(crate) fn secret(&self) -> &[u8; 32] {
        &self.secret
    }

    /// Whether this identity is on more than one device.
    pub fn linked(&self) -> bool {
        self.linked
    }

    /// The identity with this secret key (its public key follows), as
    /// linked or not.
    pub fn from_secret(secret: [u8; 32], linked: bool) -> Identity {
        let public = x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(secret));
        Identity {
            secret,
            public: public.to_bytes(),
            linked,
        }
    }

    /// Saves it as the identity in `dir` (replacing any).
    pub fn save(&self, dir: &Path) -> io::Result<()> {
        let file = IdentityFile {
            secret: hex(&self.secret),
            public: hex(&self.public),
            linked: self.linked,
        };
        write_secret(
            &dir.join("identity.json"),
            &serde_json::to_string_pretty(&file).expect("json"),
        )
    }
}

/// Someone you've paired with.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Contact {
    pub name: String,
    #[serde(with = "hex_key")]
    pub key: PublicKey,
}

pub(crate) mod hex_key {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(key: &[u8; 32], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&super::hex(key))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; 32], D::Error> {
        let text = String::deserialize(d)?;
        super::unhex(&text).ok_or_else(|| serde::de::Error::custom("not a 32-byte hex key"))
    }
}

/// The contacts list, kept in `contacts.json`.
pub struct Contacts {
    path: PathBuf,
    pub list: Vec<Contact>,
}

impl Contacts {
    pub fn load(dir: &Path) -> io::Result<Contacts> {
        let path = dir.join("contacts.json");
        let list = match read_secret(&path) {
            Ok(text) => serde_json::from_str(&text).map_err(|e| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("{}: {e}", path.display()),
                )
            })?,
            Err(e) if e.kind() == io::ErrorKind::NotFound => Vec::new(),
            Err(e) => return Err(e),
        };
        Ok(Contacts { path, list })
    }

    pub fn save(&self) -> io::Result<()> {
        write_secret(
            &self.path,
            &serde_json::to_string_pretty(&self.list).expect("json"),
        )
    }

    pub fn get(&self, name: &str) -> Option<&Contact> {
        self.list.iter().find(|c| c.name.eq_ignore_ascii_case(name))
    }

    /// Adds or replaces a contact (by name, and by key: one name per person).
    pub fn add(&mut self, contact: Contact) {
        self.list
            .retain(|c| !c.name.eq_ignore_ascii_case(&contact.name) && c.key != contact.key);
        self.list.push(contact);
        self.list.sort_by_key(|c| c.name.to_lowercase());
    }

    pub fn remove(&mut self, name: &str) -> bool {
        let before = self.list.len();
        self.list.retain(|c| !c.name.eq_ignore_ascii_case(name));
        self.list.len() != before
    }
}

/// Is `name` usable as a contact name (and not mistakable for a code)?
pub fn valid_name(name: &str) -> Result<(), String> {
    let ok = !name.is_empty()
        && name.len() <= 40
        && name
            .chars()
            .all(|c| c.is_alphanumeric() || c == '-' || c == '_' || c == '.')
        && !name.starts_with(|c: char| c.is_ascii_digit() || c == '-' || c == '.');
    if ok {
        Ok(())
    } else {
        Err(format!(
            "`{name}` can't be a contact name: use letters, digits, `-`, `_` or `.`, starting with a letter"
        ))
    }
}

/// A safety number for two keys, the same on both sides: compare them (in
/// person or on a call) to be sure nobody is in the middle. Eight groups of
/// five digits (about 133 bits): someone in the middle with a leaked code
/// would need two keys of their own whose numbers collide, about 2^66 tries.
pub fn safety_number(a: &PublicKey, b: &PublicKey) -> String {
    let (lo, hi) = if a <= b { (a, b) } else { (b, a) };
    let hash = Sha256::new()
        .chain_update(b"cloak-send safety number")
        .chain_update(lo)
        .chain_update(hi)
        .finalize();
    hash.chunks(4)
        .take(8)
        .map(|c| format!("{:05}", u32::from_be_bytes(c.try_into().unwrap()) % 100_000))
        .collect::<Vec<_>>()
        .join(" ")
}

/// The relay channel two contacts meet on, above the range of codes'
/// channels. From the secret only the two of them can compute (their keys'
/// Diffie-Hellman), not from the public keys alone: those aren't secret
/// (they're age recipients, and groups share them), and whoever could find
/// the channel could see when two people meet, or sit on it.
pub fn channel(me: &Identity, other: &PublicKey) -> u32 {
    let shared = x25519_dalek::StaticSecret::from(me.secret)
        .diffie_hellman(&x25519_dalek::PublicKey::from(*other));
    let (lo, hi) = if me.public <= *other {
        (&me.public, other)
    } else {
        (other, &me.public)
    };
    let hash = Sha256::new()
        .chain_update(b"cloak-send channel 2")
        .chain_update(shared.as_bytes())
        .chain_update(lo)
        .chain_update(hi)
        .finalize();
    let n = u32::from_be_bytes(hash[..4].try_into().unwrap());
    1_000_000 + n % (u32::MAX - 1_000_000)
}

pub(crate) const KK: &str = "Noise_KK_25519_ChaChaPoly_SHA256";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_same_key_from_its_secret() {
        let id = Identity::generate();
        let again = Identity::from_secret(*id.secret(), true);
        assert_eq!(again.public(), id.public());
        assert!(again.linked() && !id.linked());
    }

    fn dir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("cloak-contacts-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        d
    }

    #[test]
    fn identity_persists() {
        let d = dir("identity");
        let a = Identity::load_or_create(&d).unwrap();
        let b = Identity::load_or_create(&d).unwrap();
        assert_eq!(a.public(), b.public());
        assert_eq!(a.secret(), b.secret());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(d.join("identity.json"))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        assert_ne!(Identity::generate().public(), a.public());
    }

    #[test]
    fn contacts_list() {
        let d = dir("list");
        let mut c = Contacts::load(&d).unwrap();
        assert!(c.list.is_empty());
        let sam = Contact {
            name: "sam".into(),
            key: [1; 32],
        };
        c.add(sam.clone());
        c.add(Contact {
            name: "Alex".into(),
            key: [2; 32],
        });
        c.save().unwrap();
        let mut c = Contacts::load(&d).unwrap();
        assert_eq!(c.get("SAM"), Some(&sam));
        assert_eq!(c.list[0].name, "Alex");
        // Same key under a new name: renamed, not duplicated.
        c.add(Contact {
            name: "samuel".into(),
            key: [1; 32],
        });
        assert!(c.get("sam").is_none());
        assert_eq!(c.list.len(), 2);
        assert!(c.remove("alex"));
        assert!(!c.remove("alex"));
    }

    #[test]
    fn names() {
        assert!(valid_name("sam").is_ok());
        assert!(valid_name("sam.work-2").is_ok());
        assert!(valid_name("7-acid-acorn").is_err());
        assert!(valid_name("").is_err());
        assert!(valid_name("a b").is_err());
        assert!(valid_name("../x").is_err());
    }

    #[test]
    fn symmetric() {
        let (a, b) = ([3u8; 32], [9u8; 32]);
        assert_eq!(safety_number(&a, &b), safety_number(&b, &a));
        let n = safety_number(&a, &b);
        assert_eq!(n.len(), 8 * 5 + 7, "{n}");
        let (x, y, z) = (
            Identity::generate(),
            Identity::generate(),
            Identity::generate(),
        );
        assert_eq!(channel(&x, y.public()), channel(&y, x.public()));
        assert!(channel(&x, y.public()) >= 1_000_000);
        assert_ne!(channel(&x, y.public()), channel(&x, z.public()));
    }
}
