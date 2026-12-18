//! Sealing files: encrypted for contacts or with a passphrase, to send any
//! way you like (email, a USB stick, a cloud folder). Sealed files are
//! standard [age](https://age-encryption.org) files.
//!
//! - For contacts: their cloak key is an X25519 key, the same kind age
//!   uses, so [`recipient`] gives it as an `age1…` key, and the `age` tool
//!   can seal for cloak users too. Your own key as an age identity is
//!   [`age_identity`] (for `age -d -i`).
//! - With a passphrase: age's scrypt mode.
//!
//! The same key is used for sessions and mailboxes (Noise), naming
//! mailboxes and channels (HKDF, see [`crate::contacts`]) and sealing
//! (age); each derives its keys its own way, with its own labels. Classic X25519
//! isn't safe against a future quantum computer, unlike age's newer
//! post-quantum keys, which cloak keys can't be turned into.

use std::io::{self, Read, Write};

use age::secrecy::{ExposeSecret, SecretString};
use bech32::{Bech32, Hrp};

use crate::contacts::Identity;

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

#[allow(deprecated)] // classic X25519: what cloak keys are
fn parse_recipient(key: &str) -> Result<age::x25519::Recipient, String> {
    key.parse()
        .map_err(|e| format!("{key}: not an age key ({e})"))
}

/// Seals `input` for these recipients (`age1…` keys, see [`recipient`]).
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
    let encryptor = age::Encryptor::with_recipients(keys.iter().map(|k| k as &dyn age::Recipient))
        .map_err(|e| e.to_string())?;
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
        let r = decryptor
            .decrypt(std::iter::once(&id as &dyn age::Identity))
            .map_err(|e| match e {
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
    fn keys_look_like_ages() {
        let me = Identity::generate();
        assert!(recipient(me.public()).starts_with("age1"));
        let id: age::x25519::Identity = age_identity(&me).expose_secret().parse().unwrap();
        #[allow(deprecated)]
        let public = id.to_public().to_string();
        assert_eq!(public, recipient(me.public()));
    }
}
