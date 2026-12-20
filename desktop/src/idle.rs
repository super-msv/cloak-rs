//! The idle lock's logic, apart from the window: when the app has been
//! idle long enough ([`Clock`]), and where what arrives while it's locked
//! waits, encrypted ([`Queue`]).
//!
//! Locking (in [`crate::lock`]) puts the history away, wipes the vault's
//! key from memory ([`cloak_reqwest::vault::lock::relock`]) and shows the
//! unlock screen. Live chats go on meanwhile; what they bring is sealed
//! to a key of the queue's whose secret half is itself encrypted with a
//! vault key, so it opens only once the passphrase is given again.

use std::time::{Duration, Instant, SystemTime};

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

/// The idle lock's choices in Settings, in minutes (0: off).
pub const CHOICES: [u32; 5] = [0, 1, 5, 15, 60];

/// The idle lock's default, in minutes.
pub const DEFAULT_MINUTES: u32 = 15;

/// Whether `minutes` is one of the choices.
pub fn valid(minutes: u32) -> bool {
    CHOICES.contains(&minutes)
}

/// When there was input last. Both clocks count: the monotonic one
/// stands still while the computer sleeps on some systems, the wall clock
/// can be set back; idle is the longer of the two (never less than the
/// monotonic one says).
#[derive(Clone, Copy, Debug)]
pub struct Clock {
    mono: Instant,
    wall: SystemTime,
}

impl Clock {
    pub fn new(mono: Instant, wall: SystemTime) -> Clock {
        Clock { mono, wall }
    }

    /// Now, by both clocks.
    pub fn now() -> Clock {
        Clock::new(Instant::now(), SystemTime::now())
    }

    /// How long since the last input.
    pub fn idle(&self, now: Clock) -> Duration {
        let mono = now.mono.saturating_duration_since(self.mono);
        let wall = now.wall.duration_since(self.wall).unwrap_or_default();
        mono.max(wall)
    }

    /// Whether the app has been idle `minutes` (0: never).
    pub fn due(&self, minutes: u32, now: Clock) -> bool {
        minutes != 0 && self.idle(now) >= Duration::from_secs(u64::from(minutes) * 60)
    }
}

/// What arrives while the app is locked, each item sealed to the queue's
/// public key (X25519, then XChaCha20-Poly1305 with a key of its own).
/// The secret half is kept only encrypted, with a vault key: the queue
/// opens with that key alone, so only after unlocking.
pub struct Queue {
    public: PublicKey,
    /// The secret half: a nonce, then it encrypted.
    secret: Vec<u8>,
    items: Vec<Vec<u8>>,
}

/// Binds what's encrypted to what it's for.
const SECRET_AAD: &[u8] = b"cloak desktop: locked queue key";
const ITEM_INFO: &[u8] = b"cloak desktop: locked queue item";

fn cipher(key: &[u8; 32]) -> XChaCha20Poly1305 {
    XChaCha20Poly1305::new(key.into())
}

/// An item's key: from the shared secret and both public keys.
fn item_key(shared: &[u8; 32], eph: &[u8; 32], public: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    let mut out = Zeroizing::new([0u8; 32]);
    let info = [ITEM_INFO, eph, public].concat();
    hkdf::Hkdf::<sha2::Sha256>::new(None, shared)
        .expand(&info, &mut out[..])
        .expect("32 bytes is a valid length");
    out
}

impl Queue {
    /// A new queue whose secret half `key` (a vault key) encrypts. The
    /// secret itself is wiped when this returns.
    pub fn new(key: &[u8; 32]) -> Queue {
        let secret = StaticSecret::from(rand::random::<[u8; 32]>());
        let public = PublicKey::from(&secret);
        let nonce: [u8; 24] = rand::random();
        let bytes = Zeroizing::new(secret.to_bytes());
        let ct = cipher(key)
            .encrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: &bytes[..],
                    aad: SECRET_AAD,
                },
            )
            .expect("encrypting in memory");
        Queue {
            public,
            secret: [&nonce[..], &ct].concat(),
            items: Vec::new(),
        }
    }

    /// Seals `plain` and keeps it; nothing here can open it again.
    pub fn push(&mut self, plain: &[u8]) {
        let eph = StaticSecret::from(rand::random::<[u8; 32]>());
        let eph_pub = PublicKey::from(&eph);
        let shared = eph.diffie_hellman(&self.public);
        let key = item_key(
            shared.as_bytes(),
            eph_pub.as_bytes(),
            self.public.as_bytes(),
        );
        let nonce: [u8; 24] = rand::random();
        let ct = cipher(&key)
            .encrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: plain,
                    aad: eph_pub.as_bytes(),
                },
            )
            .expect("encrypting in memory");
        self.items
            .push([&eph_pub.as_bytes()[..], &nonce, &ct].concat());
    }

    /// The items, in order, opened with the vault key the queue was made
    /// with. A wrong key opens nothing.
    pub fn open(self, key: &[u8; 32]) -> Result<Vec<Zeroizing<Vec<u8>>>, String> {
        let bad = || "the locked queue doesn't open with this key".to_string();
        if self.secret.len() < 24 {
            return Err(bad());
        }
        let (nonce, ct) = self.secret.split_at(24);
        let bytes = Zeroizing::new(
            cipher(key)
                .decrypt(
                    XNonce::from_slice(nonce),
                    Payload {
                        msg: ct,
                        aad: SECRET_AAD,
                    },
                )
                .map_err(|_| bad())?,
        );
        let mut raw = Zeroizing::new([0u8; 32]);
        raw.copy_from_slice(bytes.get(..32).ok_or_else(bad)?);
        let secret = StaticSecret::from(*raw);
        let mut out = Vec::with_capacity(self.items.len());
        for item in &self.items {
            if item.len() < 32 + 24 {
                return Err(bad());
            }
            let (eph, rest) = item.split_at(32);
            let (nonce, ct) = rest.split_at(24);
            let eph: [u8; 32] = eph.try_into().expect("32 bytes");
            let shared = secret.diffie_hellman(&PublicKey::from(eph));
            let k = item_key(shared.as_bytes(), &eph, self.public.as_bytes());
            let plain = cipher(&k)
                .decrypt(XNonce::from_slice(nonce), Payload { msg: ct, aad: &eph })
                .map_err(|_| bad())?;
            out.push(Zeroizing::new(plain));
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(base: Clock, secs: u64) -> Clock {
        Clock::new(
            base.mono + Duration::from_secs(secs),
            base.wall + Duration::from_secs(secs),
        )
    }

    #[test]
    fn the_clock_locks_after_the_minutes_without_input() {
        let t0 = Clock::now();
        let mut c = t0;
        assert!(!c.due(1, at(t0, 59)));
        assert!(c.due(1, at(t0, 60)));
        assert!(c.due(15, at(t0, 15 * 60)));
        assert!(!c.due(15, at(t0, 15 * 60 - 1)));
        // Off never locks.
        assert!(!c.due(0, at(t0, 10 * 24 * 3600)));
        // Input starts it over.
        c = at(t0, 50);
        assert!(!c.due(1, at(t0, 100)));
        assert!(c.due(1, at(t0, 110)));
    }

    #[test]
    fn time_asleep_counts_and_a_clock_set_back_does_not_undo_idle() {
        let t0 = Clock::now();
        // The monotonic clock stood still (asleep), the wall clock went on.
        let slept = Clock::new(
            t0.mono + Duration::from_secs(5),
            t0.wall + Duration::from_secs(3600),
        );
        assert!(t0.due(15, slept));
        // The wall clock set back an hour: the monotonic one still counts.
        let back = Clock::new(
            t0.mono + Duration::from_secs(16 * 60),
            t0.wall - Duration::from_secs(3600),
        );
        assert!(t0.due(15, back));
        assert!(!t0.due(60, back));
    }

    #[test]
    fn only_the_choices_are_valid() {
        for m in CHOICES {
            assert!(valid(m));
        }
        assert!(valid(DEFAULT_MINUTES));
        assert!(!valid(2) && !valid(30) && !valid(u32::MAX));
    }

    #[test]
    fn the_queue_opens_only_with_its_key() {
        let key = [7u8; 32];
        let mut q = Queue::new(&key);
        assert!(q.items.is_empty());
        q.push(b"first");
        q.push(b"second");
        assert_eq!(q.items.len(), 2);
        // Nothing of the plaintext is in what's kept.
        for item in &q.items {
            assert!(!item.windows(5).any(|w| w == b"first"));
        }
        let wrong = Queue {
            public: q.public,
            secret: q.secret.clone(),
            items: q.items.clone(),
        };
        assert!(wrong.open(&[8u8; 32]).is_err());
        let opened = q.open(&key).unwrap();
        let opened: Vec<&[u8]> = opened.iter().map(|v| v.as_slice()).collect();
        assert_eq!(opened, [&b"first"[..], b"second"]);
    }

    #[test]
    fn a_changed_item_is_refused() {
        let key = [7u8; 32];
        let mut q = Queue::new(&key);
        q.push(b"hello");
        let last = q.items[0].len() - 1;
        q.items[0][last] ^= 1;
        assert!(q.open(&key).is_err());
    }
}
