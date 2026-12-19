//! ML-KEM-768 (FIPS 203, the `ml-kem` crate from RustCrypto), added to the
//! X25519 key agreements so that what's sent today stays private even
//! from someone who records it now and has a quantum computer later.
//! Each use mixes the ML-KEM shared secret with the X25519 ones by HKDF:
//! breaking either alone isn't enough.

use ml_kem::array::Array;
use ml_kem::ml_kem_768::{Ciphertext, DecapsulationKey, EncapsulationKey};
use ml_kem::{Decapsulate, KeyExport};

/// An encapsulation (public) key, in bytes.
pub(crate) const PUBLIC: usize = 1184;
/// A ciphertext, in bytes.
pub(crate) const CIPHERTEXT: usize = 1088;

/// A new key pair: the secret's 64-byte seed, and the public key.
pub(crate) fn generate() -> ([u8; 64], Vec<u8>) {
    let seed: [u8; 64] = crate::sim::random();
    let public = public_of(&seed);
    (seed, public)
}

/// The public key of the key pair with this seed.
pub(crate) fn public_of(seed: &[u8; 64]) -> Vec<u8> {
    let dk = DecapsulationKey::from_seed(Array::from(*seed));
    dk.encapsulation_key().to_bytes().to_vec()
}

/// A fresh shared secret for the holder of `public`: the ciphertext to
/// send them, and the secret. None if `public` isn't a valid key.
pub(crate) fn encapsulate(public: &[u8]) -> Option<(Vec<u8>, [u8; 32])> {
    let ek = EncapsulationKey::new(&Array::try_from(public).ok()?).ok()?;
    let m: [u8; 32] = crate::sim::random();
    let (ct, ss) = ek.encapsulate_deterministic(&Array::from(m));
    Some((ct.to_vec(), ss.into()))
}

/// The shared secret in `ciphertext`, for the key pair with this seed.
/// A wrong ciphertext gives a different secret (ML-KEM rejects
/// implicitly), so what's derived from it won't match.
pub(crate) fn decapsulate(seed: &[u8; 64], ciphertext: &[u8]) -> Option<[u8; 32]> {
    let dk = DecapsulationKey::from_seed(Array::from(*seed));
    let ct = Ciphertext::try_from(ciphertext).ok()?;
    Some(dk.decapsulate(&ct).into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn both_sides_get_the_same_secret() {
        let (seed, public) = generate();
        assert_eq!(public.len(), PUBLIC);
        assert_eq!(public_of(&seed), public);
        let (ct, ss) = encapsulate(&public).unwrap();
        assert_eq!(ct.len(), CIPHERTEXT);
        assert_eq!(decapsulate(&seed, &ct), Some(ss));
        // Another key pair gets something else.
        let (other, _) = generate();
        assert_ne!(decapsulate(&other, &ct), Some(ss));
        assert!(encapsulate(&public[1..]).is_none());
        assert!(decapsulate(&seed, &ct[1..]).is_none());
    }
}
