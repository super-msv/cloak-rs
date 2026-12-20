//! Contacts: pair once with a code, then send and chat without one.
//!
//! - Each person has a long-term X25519 identity key ([`Identity`]), made
//!   the first time it's needed and kept in a private file.
//! - Pairing runs over a code session (whose key only the two of them
//!   have), where each side sends its public key: what arrives is the key
//!   of whoever typed the code, nobody else's.
//! - Later, both sides find each other on a relay channel derived from the
//!   secret only they share, new every day ([`channel`]), and a Noise `KK` handshake
//!   proves each one has the private key the other saved. Someone else on
//!   that channel can't complete it.
//! - The same identity can be on several devices: it's copied, with the
//!   contacts, over a code session ([`crate::give_device`]). Linked
//!   devices leave mailbox items for each other.

use std::io;
use std::path::{Path, PathBuf};

use hkdf::Hkdf;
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
    cloak_reqwest::vault::write_private(path, text.as_bytes())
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
    /// The folder it's kept in, where this device numbers what it leaves
    /// in mailboxes (see [`crate::mailbox`]).
    dir: Option<PathBuf>,
    /// The key this one replaced (see [`crate::rotate`]), and until when
    /// it's kept to read what was sent to it.
    previous: Option<([u8; 32], u64)>,
}

#[derive(Serialize, Deserialize)]
struct IdentityFile {
    secret: String,
    public: String,
    /// On more than one device.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    linked: bool,
    /// The key this one replaced, kept for a while (see
    /// [`crate::rotate`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    previous: Option<PreviousFile>,
}

#[derive(Serialize, Deserialize)]
struct PreviousFile {
    secret: String,
    /// When it's deleted (Unix seconds).
    until: u64,
}

impl Identity {
    /// A new, random identity.
    pub fn generate() -> Identity {
        let pair = snow::Builder::new(KK.parse().expect("valid Noise name"))
            .generate_keypair()
            .expect("key generation");
        Identity {
            secret: pair.private.try_into().expect("32 bytes"),
            public: pair.public.try_into().expect("32 bytes"),
            linked: false,
            dir: None,
            previous: None,
        }
    }

    /// The identity in `dir`, made (and saved) the first time. A key it
    /// replaced (see [`crate::rotate`]) is deleted from the file here once
    /// its time is up.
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
                let previous = match &file.previous {
                    Some(p) => Some((unhex(&p.secret).ok_or_else(bad)?, p.until)),
                    None => None,
                };
                let mut id = Identity {
                    secret: unhex(&file.secret).ok_or_else(bad)?,
                    public: unhex(&file.public).ok_or_else(bad)?,
                    linked: file.linked,
                    dir: Some(dir.to_path_buf()),
                    previous,
                };
                // Its time is up: deleted for good.
                if id
                    .previous
                    .is_some_and(|(_, until)| until <= crate::mailbox::now())
                {
                    id.previous = None;
                    id.save(dir)?;
                }
                Ok(id)
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                let id = Identity::generate().in_dir(dir);
                id.save(dir)?;
                Ok(id)
            }
            Err(e) => Err(e),
        }
    }

    /// The identity in the text of an `identity.json`, if it is one (and
    /// its public key goes with its secret).
    pub(crate) fn from_json(text: &str) -> Option<Identity> {
        let file: IdentityFile = serde_json::from_str(text).ok()?;
        let id = Identity::from_secret(unhex(&file.secret)?, file.linked);
        (unhex(&file.public)? == id.public).then_some(id)
    }

    /// The public half, as contacts know it.
    pub fn public(&self) -> &PublicKey {
        &self.public
    }

    /// The key this one replaced (see [`crate::rotate`]), while it's kept
    /// to read what was sent to it: in the same folder, linked or not as
    /// this one.
    pub fn previous(&self) -> Option<Identity> {
        let (secret, until) = self.previous?;
        (until > crate::mailbox::now()).then(|| Identity {
            dir: self.dir.clone(),
            ..Identity::from_secret(secret, self.linked)
        })
    }

    /// Until when the key this one replaced is kept.
    pub fn previous_until(&self) -> Option<u64> {
        self.previous.map(|(_, until)| until)
    }

    /// A new identity with `secret`, which replaces this one: this one is
    /// kept as its [`previous`](Identity::previous) until `until`.
    pub(crate) fn replaced_by(&self, secret: [u8; 32], until: u64) -> Identity {
        Identity {
            dir: self.dir.clone(),
            previous: Some((self.secret, until)),
            ..Identity::from_secret(secret, self.linked)
        }
    }

    /// The same identity, marked as used on more than one device.
    pub fn as_linked(&self) -> Identity {
        Identity {
            linked: true,
            ..self.clone()
        }
    }

    /// The same identity, kept in `dir` (as [`load_or_create`] gives it):
    /// items it leaves in mailboxes are numbered there, so their recipients
    /// can tell when some went missing. Without a folder they aren't.
    ///
    /// [`load_or_create`]: Identity::load_or_create
    pub fn in_dir(self, dir: &Path) -> Identity {
        Identity {
            dir: Some(dir.to_path_buf()),
            ..self
        }
    }

    pub(crate) fn dir(&self) -> Option<&Path> {
        self.dir.as_deref()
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
            dir: None,
            previous: None,
        }
    }

    /// Saves it as the identity in `dir` (replacing any).
    pub fn save(&self, dir: &Path) -> io::Result<()> {
        let file = IdentityFile {
            secret: hex(&self.secret),
            public: hex(&self.public),
            linked: self.linked,
            previous: self.previous.map(|(secret, until)| PreviousFile {
                secret: hex(&secret),
                until,
            }),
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
    /// What you call them.
    pub name: String,
    /// Their identity's public key.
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
    /// Every contact, in the order they were added.
    pub list: Vec<Contact>,
}

impl Contacts {
    /// Reads `contacts.json` from `dir` (none yet: an empty list).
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

    /// Writes the contacts back (encrypted, if the folder's vault is).
    pub fn save(&self) -> io::Result<()> {
        write_secret(
            &self.path,
            &serde_json::to_string_pretty(&self.list).expect("json"),
        )
    }

    /// The contact called `name`.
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

    /// Removes the contact called `name`; false if there was none.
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
///
/// # Examples
///
/// ```
/// use cloak_send::contacts::{Identity, safety_number};
///
/// let (me, them) = (Identity::generate(), Identity::generate());
/// // Both sides compute the same number, whatever the order.
/// assert_eq!(safety_number(me.public(), them.public()), safety_number(them.public(), me.public()));
/// ```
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

/// Names that two contacts share (their mailboxes, their meeting channel)
/// change every epoch, a UTC day, so the relay can't link one day's to the
/// next by the name alone.
pub const EPOCH: u64 = 86_400;

/// The epoch at `t` (Unix seconds).
pub fn epoch(t: u64) -> u64 {
    t / EPOCH
}

/// Where the names of what two contacts share come from: HKDF over the
/// secret only the two of them can compute (their keys' Diffie-Hellman)
/// and both keys. Each name has its own label, so the Diffie-Hellman
/// output itself serves nothing else (Noise and age do their own, with
/// their own key derivations).
pub(crate) fn pair_kdf(me: &Identity, other: &PublicKey) -> Hkdf<Sha256> {
    let shared = x25519_dalek::StaticSecret::from(me.secret)
        .diffie_hellman(&x25519_dalek::PublicKey::from(*other));
    let (lo, hi) = if me.public <= *other {
        (&me.public, other)
    } else {
        (other, &me.public)
    };
    let mut ikm = Vec::with_capacity(96);
    ikm.extend_from_slice(shared.as_bytes());
    ikm.extend_from_slice(lo);
    ikm.extend_from_slice(hi);
    Hkdf::<Sha256>::new(Some(b"cloak-send pair v1"), &ikm)
}

/// 32 bytes for `label` and `parts`, from a [`pair_kdf`] (or any HKDF).
/// The label and each part go in with their length in front, so no two
/// different lists of parts give the same input.
pub(crate) fn derive(kdf: &Hkdf<Sha256>, label: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut info = Vec::new();
    for p in std::iter::once(&label).chain(parts) {
        info.extend_from_slice(&(p.len() as u32).to_be_bytes());
        info.extend_from_slice(p);
    }
    let mut out = [0u8; 32];
    kdf.expand(&info, &mut out)
        .expect("32 bytes is a valid length");
    out
}

/// The relay channel two contacts meet on today: 64 hex digits (256 bits;
/// codes' channels are short numbers). From the secret only the two of
/// them can compute, not from the public keys alone: those aren't secret
/// (they're age recipients, and groups share them), and whoever could
/// find the channel could see when two people meet, or sit on it. Too
/// long to guess or squat. It changes every [`EPOCH`].
pub fn channel(me: &Identity, other: &PublicKey) -> String {
    channel_at(me, other, epoch(crate::mailbox::now()))
}

/// The channel two contacts meet on in epoch `day`.
pub fn channel_at(me: &Identity, other: &PublicKey, day: u64) -> String {
    hex(&derive(
        &pair_kdf(me, other),
        b"cloak-send channel",
        &[&day.to_be_bytes()],
    ))
}

/// How close to midnight (UTC) the other side's clock may already, or
/// still, be on the other day, for meeting.
pub(crate) const MEET_SLACK: u64 = 600;

/// The channels to look for a contact on at `t`: today's, and near
/// midnight the neighbouring day's too.
pub(crate) fn channels_at(me: &Identity, other: &PublicKey, t: u64) -> Vec<String> {
    let day = epoch(t);
    let mut out = vec![channel_at(me, other, day)];
    if epoch(t + MEET_SLACK) != day {
        out.push(channel_at(me, other, day + 1));
    } else if epoch(t.saturating_sub(MEET_SLACK)) != day {
        out.push(channel_at(me, other, day - 1));
    }
    out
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
        assert_eq!(channel(&x, y.public()).len(), 64);
        assert_ne!(channel(&x, y.public()), channel(&x, z.public()));
        // A new one every day.
        assert_eq!(channel_at(&x, y.public(), 7), channel_at(&y, x.public(), 7));
        assert_ne!(channel_at(&x, y.public(), 7), channel_at(&x, y.public(), 8));
    }

    #[test]
    fn near_midnight_both_days() {
        let (x, y) = (Identity::generate(), Identity::generate());
        let day = 20_000;
        let at = |d| channel_at(&x, y.public(), d);
        assert_eq!(
            channels_at(&x, y.public(), day * EPOCH + EPOCH / 2),
            [at(day)]
        );
        let late = (day + 1) * EPOCH - 60;
        assert_eq!(channels_at(&x, y.public(), late), [at(day), at(day + 1)]);
        let early = day * EPOCH + 60;
        assert_eq!(channels_at(&x, y.public(), early), [at(day), at(day - 1)]);
    }

    #[test]
    fn identity_remembers_its_folder() {
        let d = dir("folder");
        let id = Identity::load_or_create(&d).unwrap();
        assert_eq!(id.dir(), Some(d.as_path()));
        assert_eq!(id.as_linked().dir(), Some(d.as_path()));
        assert!(Identity::generate().dir().is_none());
        let again = Identity::load_or_create(&d).unwrap();
        assert_eq!(again.dir(), Some(d.as_path()));
    }
}
