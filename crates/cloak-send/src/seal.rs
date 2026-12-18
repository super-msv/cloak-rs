//! Sealing files: encrypted for contacts or with a passphrase, to send any
//! way you like (email, a USB stick, a cloud folder). Sealed files are
//! standard [age](https://age-encryption.org) files.
//!
//! - For contacts: their cloak key is an X25519 key, the same kind age
//!   uses, so [`recipient`] gives it as an `age1…` key, and the `age` tool
//!   can seal for cloak users too. Your own key as an age identity is
//!   [`age_identity`] (for `age -d -i`).
//! - With a passphrase: age's scrypt mode.
//! - Post-quantum: each cloak identity also has an age post-quantum key
//!   (`age1pq1…`, age's hybrid ML-KEM-768 + X25519 recipient), derived
//!   from its secret ([`pq_recipient`], [`pq_identity`]). Contacts learn
//!   it from your weekly prekeys (see [`crate::prekey`]), so once you've
//!   sent them something, [`recipients_for`] seals for their post-quantum
//!   key. age doesn't mix the two kinds in one file: if anyone it's for
//!   has no known post-quantum key, it's sealed with X25519 for everyone,
//!   which a future quantum computer could open.
//!
//! The same key is used for sessions and mailboxes (Noise), naming
//! mailboxes and channels (HKDF, see [`crate::contacts`]) and sealing
//! (age); each derives its keys its own way, with its own labels.

use std::io::{self, Read, Write};
use std::path::Path;

use age::secrecy::{ExposeSecret, SecretString};
use bech32::{Bech32, Hrp};
use hkdf::Hkdf;
use sha2::Sha256;

use crate::contacts::{Identity, PublicKey};

/// What a sealed file needs to open.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lock {
    /// A passphrase.
    Passphrase,
    /// One of the keys it was sealed for.
    Key,
}

/// A contact's key (or yours) as an age recipient, like `age1…`.
pub fn recipient(key: &[u8; 32]) -> String {
    bech32::encode_lower::<Bech32>(Hrp::parse("age").expect("hrp"), key).expect("encodes")
}

/// Your key as an age identity (`AGE-SECRET-KEY-1…`): secret, like the
/// key itself.
pub fn age_identity(me: &Identity) -> SecretString {
    let s =
        bech32::encode_upper::<Bech32>(Hrp::parse("AGE-SECRET-KEY-").expect("hrp"), me.secret())
            .expect("encodes");
    SecretString::from(s)
}

/// Your post-quantum age identity (`AGE-SECRET-KEY-PQ-1…`), from your
/// cloak secret by HKDF: the same on every linked device.
pub fn pq_identity(me: &Identity) -> age::pq::Identity {
    let mut seed = [0u8; 32];
    Hkdf::<Sha256>::new(Some(b"cloak-send age pq v1"), me.secret())
        .expand(b"cloak-send age pq identity", &mut seed)
        .expect("32 bytes is a valid length");
    let text =
        bech32::encode_upper::<Bech32>(Hrp::parse("AGE-SECRET-KEY-PQ-").expect("hrp"), &seed)
            .expect("encodes");
    text.parse().expect("a valid post-quantum identity")
}

/// Your post-quantum age key, `age1pq1…`, for people to seal for.
pub fn pq_recipient(me: &Identity) -> String {
    pq_identity(me).to_public().to_string()
}

/// Who to seal for, given cloak keys (contacts', or yours): their
/// post-quantum age keys if every one of them is known (yours always is;
/// a contact's once their prekeys have been read, see
/// [`crate::prekey::age_recipient`]), else their X25519 ones. And whether
/// it's the post-quantum ones. `dir` is the contacts folder.
pub fn recipients_for(dir: &Path, me: &Identity, keys: &[PublicKey]) -> (Vec<String>, bool) {
    let pq: Option<Vec<String>> = keys
        .iter()
        .map(|k| {
            if k == me.public() {
                Some(pq_recipient(me))
            } else {
                crate::prekey::age_recipient(dir, k)
            }
        })
        .collect();
    match pq {
        Some(list) if !list.is_empty() => (list, true),
        _ => (keys.iter().map(recipient).collect(), false),
    }
}

#[allow(deprecated)] // classic X25519: what cloak keys are
fn parse_recipient(key: &str) -> Result<Box<dyn age::Recipient>, String> {
    let bad = |e: &str| format!("{key}: not an age key ({e})");
    if key.starts_with("age1pq1") {
        let r: age::pq::Recipient = key.parse().map_err(bad)?;
        return Ok(Box::new(r));
    }
    let r: age::x25519::Recipient = key.parse().map_err(bad)?;
    Ok(Box::new(r))
}

/// Seals `input` for these recipients (`age1…` keys, see [`recipient`],
/// or post-quantum `age1pq1…` ones, see [`recipients_for`]; not both
/// kinds at once).
pub fn seal_for(
    recipients: &[String],
    input: &mut dyn Read,
    output: &mut dyn Write,
) -> Result<(), String> {
    let keys = recipients
        .iter()
        .map(|r| parse_recipient(r))
        .collect::<Result<Vec<_>, _>>()?;
    if keys.is_empty() {
        return Err("no one to seal it for".into());
    }
    let mixed = |e: age::EncryptError| match e {
        age::EncryptError::IncompatibleRecipients { .. } => {
            "post-quantum (age1pq1…) and other age keys can't be mixed in one file".to_string()
        }
        e => e.to_string(),
    };
    let encryptor =
        age::Encryptor::with_recipients(keys.iter().map(|k| k.as_ref())).map_err(mixed)?;
    finish(encryptor, input, output)
}

/// Seals `input` with a passphrase.
pub fn seal_with_passphrase(
    passphrase: &str,
    input: &mut dyn Read,
    output: &mut dyn Write,
) -> Result<(), String> {
    let encryptor =
        age::Encryptor::with_user_passphrase(SecretString::from(passphrase.to_string()));
    finish(encryptor, input, output)
}

fn finish(
    encryptor: age::Encryptor,
    input: &mut dyn Read,
    output: &mut dyn Write,
) -> Result<(), String> {
    let mut w = encryptor.wrap_output(output).map_err(|e| e.to_string())?;
    io::copy(input, &mut w).map_err(|e| e.to_string())?;
    w.finish().map_err(|e| e.to_string())?;
    Ok(())
}

/// Opens a sealed file: with your key, or a passphrase from `passphrase`
/// (asked only if the file needs one). Fails, having written perhaps part
/// of it, if it was changed: write somewhere temporary first.
pub fn open(
    me: &Identity,
    passphrase: &mut dyn FnMut() -> Result<String, String>,
    input: &mut dyn Read,
    output: &mut dyn Write,
) -> Result<Lock, String> {
    let decryptor = age::Decryptor::new(input).map_err(|e| match e {
        age::DecryptError::InvalidHeader | age::DecryptError::UnknownFormat => {
            "not a sealed file (age format)".to_string()
        }
        e => e.to_string(),
    })?;
    let (lock, reader) = if decryptor.is_scrypt() {
        let pass = passphrase()?;
        let id = age::scrypt::Identity::new(SecretString::from(pass));
        let r = decryptor
            .decrypt(std::iter::once(&id as &dyn age::Identity))
            .map_err(|e| match e {
                age::DecryptError::DecryptionFailed => "wrong passphrase".to_string(),
                e => e.to_string(),
            })?;
        (Lock::Passphrase, r)
    } else {
        let id: age::x25519::Identity = age_identity(me)
            .expose_secret()
            .parse()
            .map_err(|e: &str| e.to_string())?;
        let pq = pq_identity(me);
        let ids: [&dyn age::Identity; 2] = [&id, &pq];
        let r = decryptor.decrypt(ids.into_iter()).map_err(|e| match e {
            age::DecryptError::NoMatchingKeys => {
                "it wasn't sealed for you (or with a passphrase)".to_string()
            }
            e => e.to_string(),
        })?;
        (Lock::Key, r)
    };
    let mut reader = reader;
    io::copy(&mut reader, output).map_err(|e| match e.kind() {
        io::ErrorKind::InvalidData => "it was changed after it was sealed".to_string(),
        _ => e.to_string(),
    })?;
    Ok(lock)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn for_a_contact() {
        let (alex, sam) = (Identity::generate(), Identity::generate());
        let mut sealed = Vec::new();
        seal_for(
            &[recipient(sam.public())],
            &mut &b"for sam"[..],
            &mut sealed,
        )
        .unwrap();
        assert!(sealed.starts_with(b"age-encryption.org/v1\n"));
        let mut out = Vec::new();
        let lock = open(&sam, &mut || unreachable!(), &mut &sealed[..], &mut out).unwrap();
        assert_eq!((lock, &out[..]), (Lock::Key, &b"for sam"[..]));
        let e = open(
            &alex,
            &mut || unreachable!(),
            &mut &sealed[..],
            &mut Vec::new(),
        );
        assert!(e.unwrap_err().contains("wasn't sealed for you"));
    }

    #[test]
    fn with_a_passphrase() {
        let me = Identity::generate();
        let mut sealed = Vec::new();
        seal_with_passphrase("correct horse", &mut &b"secret"[..], &mut sealed).unwrap();
        let mut out = Vec::new();
        open(
            &me,
            &mut || Ok("correct horse".into()),
            &mut &sealed[..],
            &mut out,
        )
        .unwrap();
        assert_eq!(out, b"secret");
        let e = open(
            &me,
            &mut || Ok("wrong".into()),
            &mut &sealed[..],
            &mut Vec::new(),
        );
        assert_eq!(e.unwrap_err(), "wrong passphrase");
    }

    #[test]
    fn tampering_is_caught() {
        let sam = Identity::generate();
        let mut sealed = Vec::new();
        let data = vec![9u8; 200_000];
        seal_for(&[recipient(sam.public())], &mut &data[..], &mut sealed).unwrap();
        let n = sealed.len();
        sealed[n - 100] ^= 1;
        let e = open(
            &sam,
            &mut || unreachable!(),
            &mut &sealed[..],
            &mut Vec::new(),
        );
        assert!(e.is_err());
    }

    #[test]
    fn post_quantum() {
        let (alex, sam) = (Identity::generate(), Identity::generate());
        let key = pq_recipient(&sam);
        assert!(key.starts_with("age1pq1"));
        // The same on every device with the same secret.
        assert_eq!(
            key,
            pq_recipient(&Identity::from_secret(*sam.secret(), true))
        );
        let mut sealed = Vec::new();
        seal_for(
            std::slice::from_ref(&key),
            &mut &b"for sam"[..],
            &mut sealed,
        )
        .unwrap();
        let mut out = Vec::new();
        open(&sam, &mut || unreachable!(), &mut &sealed[..], &mut out).unwrap();
        assert_eq!(out, b"for sam");
        assert!(
            open(
                &alex,
                &mut || unreachable!(),
                &mut &sealed[..],
                &mut Vec::new()
            )
            .is_err()
        );
        // Not with a classical key in the same file.
        let e = seal_for(
            &[key, recipient(alex.public())],
            &mut &b"x"[..],
            &mut Vec::new(),
        );
        assert!(e.unwrap_err().contains("can't be mixed"));
        // Yours is always known; a contact's only once their prekeys
        // were read.
        let d = std::env::temp_dir().join(format!("cloak-seal-pq-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let (list, pq) = recipients_for(&d, &alex, &[*alex.public()]);
        assert!(pq && list[0].starts_with("age1pq1"));
        let (list, pq) = recipients_for(&d, &alex, &[*alex.public(), *sam.public()]);
        assert!(!pq && list[1] == recipient(sam.public()));
    }

    #[test]
    fn keys_look_like_ages() {
        let me = Identity::generate();
        assert!(recipient(me.public()).starts_with("age1"));
        let id: age::x25519::Identity = age_identity(&me).expose_secret().parse().unwrap();
        #[allow(deprecated)]
        let public = id.to_public().to_string();
        assert_eq!(public, recipient(me.public()));
    }
}
