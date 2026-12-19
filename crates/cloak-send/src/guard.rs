//! The relay's flood protection, without knowing who anyone is: shared by
//! `cloak relay` ([`crate::relay`]) and the hosted relay (`relay-worker/`
//! includes this very file), so both behave the same.
//!
//! - **Adaptive proof of work**: while the relay is calm it asks nothing.
//!   Under load it answers a WebSocket request with `429` and a
//!   [`CHALLENGE_HEADER`]: a fresh challenge, MACed by the relay, with a
//!   difficulty in bits. The client finds a nonce such that SHA-256 of the
//!   challenge and the nonce starts with that many zero bits ([`solve`]),
//!   and asks again with [`POW_HEADER`]. Each challenge works once, for
//!   [`CHALLENGE_LIFE`] milliseconds.
//! - **Load** ([`Load`]): requests arriving a second (answered or
//!   refused), bytes passed on a second, storage used and paired channels,
//!   against thresholds. The circuit breaker: once the worst of them passes
//!   its threshold, the difficulty jumps to at least [`bits_for`] the load,
//!   rises by [`SLACK_BITS`] each second the overload lasts, up to
//!   [`MAX_BITS`] (as Tor's onion services raise their suggested effort),
//!   holds for [`COOL_DOWN`] after the load passes, then eases off.
//! - **Limits that tighten under load** ([`Level`]): writes into any one
//!   mailbox a minute ([`Bucket`]), paired channels in all, a channel's
//!   bytes, life and wait.
//!
//! Nothing here is keyed by a caller: the only keys are mailboxes,
//! channels and challenges. No I/O and no clock: times are milliseconds
//! passed in.
//!
//! SHA-256 (hashcash-style leading zero bits) rather than a memory-hard
//! puzzle: verifying costs one hash, which matters when the verifier is a
//! Worker with a few milliseconds of CPU per request; it is well
//! understood and needs nothing new. Equi-X (what Tor uses) would narrow
//! the gap between phones and GPUs, but has no pure-Rust crate here yet.

use std::collections::HashMap;

use sha2::{Digest, Sha256};

/// The request header carrying a solved challenge: `<challenge>.<nonce>`.
pub const POW_HEADER: &str = "cloak-pow";
/// The `429` response header carrying a challenge to solve.
pub const CHALLENGE_HEADER: &str = "cloak-pow-challenge";
/// How long a challenge can be used (milliseconds).
pub const CHALLENGE_LIFE: i64 = 120_000;
/// The most bits the relay ever asks for: about a million hashes, a
/// fraction of a second on a laptop, a second or two on an old phone.
pub const MAX_BITS: u8 = 20;
/// Bits asked for as soon as the relay is overloaded at all.
pub const BASE_BITS: u8 = 8;
/// A solved challenge may be this many bits easier than the relay now
/// asks: the difficulty may have risen while it was being solved.
pub const SLACK_BITS: u8 = 2;

/// Requests arriving a second (averaged over [`WINDOW`]), bytes passed on
/// a second, and paired channels, past which the relay is overloaded.
pub const OPENS_HIGH: f64 = 30.0;
/// See [`OPENS_HIGH`].
pub const BYTES_HIGH: f64 = 64.0 * 1024.0 * 1024.0;
/// See [`OPENS_HIGH`].
pub const CHANNELS_HIGH: f64 = 1000.0;
/// Overloaded past this share of the storage limit.
pub const STORAGE_HIGH: f64 = 0.75;
/// The window rates are averaged over (seconds).
pub const WINDOW: usize = 10;
/// While overloaded, the difficulty rises by [`SLACK_BITS`] this often
/// (milliseconds).
pub const RAISE_EVERY: i64 = 1_000;
/// How long the difficulty holds after the load passes (milliseconds)...
pub const COOL_DOWN: i64 = 30_000;
/// ...then it drops by [`SLACK_BITS`] this often until it fits the load.
pub const STEP_DOWN: i64 = 5_000;

/// Receivers a code's channel takes at most: each one that fails the key
/// exchange (a wrong code, or someone trying codes) lets the next try,
/// until this many have.
pub const JOINS: u32 = 3;

/// What the relay asks for now, and how tight its limits are.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Level {
    /// Proof-of-work difficulty: 0 asks for none.
    pub bits: u8,
}

impl Level {
    /// Under load: every limit is tighter.
    pub fn strict(self) -> bool {
        self.bits > 0
    }

    /// Items one mailbox takes a minute.
    pub fn mailbox_items(self) -> f64 {
        if self.strict() { 10.0 } else { 30.0 }
    }

    /// Bytes one mailbox takes a minute (at least one largest item).
    pub fn mailbox_bytes(self) -> f64 {
        if self.strict() {
            32.0 * 1024.0 * 1024.0
        } else {
            64.0 * 1024.0 * 1024.0
        }
    }

    /// Paired channels in all. (A channel waiting for its receiver isn't
    /// counted: it costs the relay nothing, and a cap on them would only
    /// let someone squat it.)
    pub fn channels(self) -> u64 {
        if self.strict() { 500 } else { 2000 }
    }

    /// Bytes a channel opened now may pass, both ways together.
    pub fn channel_bytes(self) -> u64 {
        if self.strict() { 2 << 30 } else { 16 << 30 }
    }

    /// How long a channel opened now may last (milliseconds).
    pub fn channel_life(self) -> i64 {
        let hours = if self.strict() { 6 } else { 24 };
        hours * 3600 * 1000
    }

    /// How long a channel opened now waits for its receiver
    /// (milliseconds).
    pub fn channel_wait(self) -> i64 {
        let minutes = if self.strict() { 3 } else { 10 };
        minutes * 60 * 1000
    }
}

/// The difficulty for a load `score` (1.0: at a threshold): none below 1,
/// then [`BASE_BITS`] and 2 bits more each time the load doubles, so the
/// work asked grows with the square of the overload.
pub fn bits_for(score: f64) -> u8 {
    if score.is_nan() || score < 1.0 {
        return 0;
    }
    let extra = (2.0 * score.log2()).floor().clamp(0.0, MAX_BITS as f64);
    (BASE_BITS as f64 + extra).min(MAX_BITS as f64) as u8
}

/// Counts over the last [`WINDOW`] seconds.
#[derive(Debug, Default, Clone)]
pub struct Window {
    /// (second, count), one slot per second.
    slots: [(i64, f64); WINDOW],
}

impl Window {
    /// Adds `n` at time `now`.
    pub fn add(&mut self, now: i64, n: f64) {
        let sec = now.div_euclid(1000);
        let slot = &mut self.slots[sec.rem_euclid(WINDOW as i64) as usize];
        if slot.0 != sec {
            *slot = (sec, 0.0);
        }
        slot.1 += n;
    }

    /// The rate a second over the window up to `now`.
    pub fn rate(&self, now: i64) -> f64 {
        let sec = now.div_euclid(1000);
        let sum: f64 = self
            .slots
            .iter()
            .filter(|(s, _)| *s > sec - WINDOW as i64 && *s <= sec)
            .map(|(_, n)| n)
            .sum();
        sum / WINDOW as f64
    }
}

/// The relay's load, and the circuit breaker on it.
#[derive(Debug, Default, Clone)]
pub struct Load {
    opens: Window,
    bytes: Window,
    /// Bytes stored, and the most there may be.
    pub storage: u64,
    /// The most storage there may be (0: no limit).
    pub storage_max: u64,
    /// Paired channels.
    pub channels: u64,
    bits: u8,
    /// When it last rose.
    raised: i64,
    /// Until when the current difficulty holds.
    held: i64,
    /// When it last stepped down.
    stepped: i64,
}

impl Load {
    /// A calm relay that stores at most `storage_max` bytes.
    pub fn new(storage_max: u64) -> Load {
        Load {
            storage_max,
            ..Load::default()
        }
    }

    /// Counts `n` requests arriving (served or not).
    pub fn arrived(&mut self, now: i64, n: u64) {
        self.opens.add(now, n as f64);
    }

    /// Counts `n` bytes passed on (into or out of a mailbox, through a
    /// channel).
    pub fn passed(&mut self, now: i64, n: u64) {
        self.bytes.add(now, n as f64);
    }

    /// How loaded the relay is: 1.0 at the first threshold reached.
    pub fn score(&self, now: i64) -> f64 {
        let storage = if self.storage_max > 0 {
            self.storage as f64 / (self.storage_max as f64 * STORAGE_HIGH)
        } else {
            0.0
        };
        [
            self.opens.rate(now) / OPENS_HIGH,
            self.bytes.rate(now) / BYTES_HIGH,
            self.channels as f64 / CHANNELS_HIGH,
            storage,
        ]
        .into_iter()
        .fold(0.0, f64::max)
    }

    /// The level now: up at once with the load and further each
    /// [`RAISE_EVERY`] it lasts; down only after [`COOL_DOWN`],
    /// [`SLACK_BITS`] each [`STEP_DOWN`].
    pub fn level(&mut self, now: i64) -> Level {
        let score = self.score(now);
        if score >= 1.0 {
            let floor = bits_for(score);
            if self.bits < floor {
                self.bits = floor;
                self.raised = now;
            } else if now - self.raised >= RAISE_EVERY {
                self.bits = self.bits.saturating_add(SLACK_BITS).min(MAX_BITS);
                self.raised = now;
            }
            self.held = now + COOL_DOWN;
        } else if self.bits > 0 && now >= self.held && now - self.stepped >= STEP_DOWN {
            self.bits = self.bits.saturating_sub(SLACK_BITS);
            // Below the base there's nothing left to ease into.
            if self.bits < BASE_BITS {
                self.bits = 0;
            }
            self.stepped = now;
        }
        Level { bits: self.bits }
    }
}

/// A leaky bucket: how much of a minute's allowance is in use.
#[derive(Debug, Default, Clone, Copy, PartialEq)]
pub struct Bucket {
    /// In use, as of `at`.
    pub used: f64,
    /// When `used` was last brought up to date (ms).
    pub at: i64,
}

impl Bucket {
    /// Takes `amount` of an allowance of `per_minute` (which drains
    /// steadily); false, taking nothing, if it doesn't fit.
    pub fn take(&mut self, now: i64, amount: f64, per_minute: f64) -> bool {
        let drained = (now - self.at).max(0) as f64 * per_minute / 60_000.0;
        let used = (self.used - drained).max(0.0);
        self.at = now.max(self.at);
        self.used = used;
        if used + amount > per_minute {
            return false;
        }
        self.used = used + amount;
        true
    }

    /// Whether it has drained completely by `now` (and can be forgotten).
    pub fn empty(&self, now: i64, per_minute: f64) -> bool {
        self.used <= (now - self.at).max(0) as f64 * per_minute / 60_000.0
    }
}

/// HMAC-SHA256 (RFC 2104) of the parts of `msg`, one after another.
pub fn hmac(key: &[u8], msg: &[&[u8]]) -> [u8; 32] {
    let mut k = [0u8; 64];
    if key.len() > 64 {
        k[..32].copy_from_slice(&Sha256::digest(key)[..]);
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let mut inner = Sha256::new();
    inner.update(k.map(|b| b ^ 0x36));
    for m in msg {
        inner.update(m);
    }
    let inner = inner.finalize();
    let mut outer = Sha256::new();
    outer.update(k.map(|b| b ^ 0x5c));
    outer.update(&inner[..]);
    let mut out = [0u8; 32];
    out.copy_from_slice(&outer.finalize()[..]);
    out
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn is_hex(s: &str, len: usize) -> bool {
    s.len() == len
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn mac(key: &[u8], bits: u8, issued: i64, salt: &str) -> String {
    let body = format!("1.{bits}.{issued}.{salt}");
    hex(&hmac(key, &[b"cloak relay challenge v1\0", body.as_bytes()])[..16])
}

/// A challenge, as the relay sends it: `1.<bits>.<issued>.<salt>.<mac>`
/// (version, difficulty, when it was made in the relay's milliseconds, 16
/// random bytes and a MAC, both in hex).
pub fn issue(key: &[u8], bits: u8, now: i64, salt: [u8; 16]) -> String {
    let salt = hex(&salt);
    let mac = mac(key, bits, now, &salt);
    format!("1.{bits}.{now}.{salt}.{mac}")
}

/// A challenge read back (without checking its MAC).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Challenge {
    /// The difficulty: leading zero bits the work must have.
    pub bits: u8,
    /// When the relay issued it (ms since the Unix epoch).
    pub issued: i64,
    /// Its random part: what makes it single-use.
    pub salt: String,
    /// The relay's MAC over the rest (hex).
    pub mac: String,
}

impl Challenge {
    /// Reads `1.<bits>.<issued>.<salt>.<mac>`.
    pub fn parse(text: &str) -> Option<Challenge> {
        let mut parts = text.split('.');
        if parts.next()? != "1" {
            return None;
        }
        let bits: u8 = parts.next()?.parse().ok()?;
        let issued: i64 = parts.next()?.parse().ok()?;
        let salt = parts.next()?.to_string();
        let mac = parts.next()?.to_string();
        (parts.next().is_none() && is_hex(&salt, 32) && is_hex(&mac, 32)).then_some(Challenge {
            bits,
            issued,
            salt,
            mac,
        })
    }
}

/// The hash of what comes before the nonce.
fn work_prefix(challenge: &str) -> Sha256 {
    let mut h = Sha256::new();
    h.update(b"cloak relay work v1\0");
    h.update(challenge.as_bytes());
    h.update(b"\0");
    h
}

/// How many leading zero bits SHA-256 of the challenge and `nonce` has.
pub fn zeros(challenge: &str, nonce: u64) -> u32 {
    zeros_after(work_prefix(challenge), nonce)
}

fn zeros_after(mut h: Sha256, nonce: u64) -> u32 {
    h.update(nonce.to_le_bytes());
    let out = h.finalize();
    let mut n = 0;
    for &b in &out[..] {
        if b == 0 {
            n += 8;
        } else {
            n += b.leading_zeros();
            break;
        }
    }
    n
}

/// Finds a nonce for `challenge` (with `bits` of difficulty), trying from
/// `start`, at most `tries` of them: the nonce, and how many it took.
/// About 2^bits tries on average.
pub fn solve(challenge: &str, bits: u8, start: u64, tries: u64) -> (Option<u64>, u64) {
    // What comes before the nonce is hashed once.
    let prefix = work_prefix(challenge);
    for i in 0..tries {
        let nonce = start.wrapping_add(i);
        if zeros_after(prefix.clone(), nonce) >= bits as u32 {
            return (Some(nonce), i + 1);
        }
    }
    (None, tries)
}

/// Why a request's proof of work isn't accepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refused {
    /// None was sent (a client from before proof of work, or the first try).
    Missing,
    /// Not a challenge of this relay's, or not solved.
    Bad,
    /// Too old (or from before the relay restarted).
    Expired,
    /// Easier than the relay now asks.
    TooEasy,
    /// Used already.
    Spent,
}

/// A proof that passed [`check`]: spend it (see [`Spent`]) before serving.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Proof {
    /// The challenge's salt: its one use.
    pub id: String,
    /// When it can be forgotten.
    pub expires: i64,
}

/// Checks the [`POW_HEADER`] of a request (`None` if it had none) against
/// the relay's `key` and the difficulty it asks for now.
pub fn check(key: &[u8], header: Option<&str>, now: i64, bits: u8) -> Result<Proof, Refused> {
    let header = header.ok_or(Refused::Missing)?.trim();
    let (text, nonce) = header.rsplit_once('.').ok_or(Refused::Bad)?;
    let nonce: u64 = nonce.parse().map_err(|_| Refused::Bad)?;
    let c = Challenge::parse(text).ok_or(Refused::Bad)?;
    if !same(
        mac(key, c.bits, c.issued, &c.salt).as_bytes(),
        c.mac.as_bytes(),
    ) {
        return Err(Refused::Bad);
    }
    if c.issued > now + 5_000 || now - c.issued > CHALLENGE_LIFE {
        return Err(Refused::Expired);
    }
    if c.bits.saturating_add(SLACK_BITS) < bits {
        return Err(Refused::TooEasy);
    }
    if zeros(text, nonce) < c.bits as u32 {
        return Err(Refused::Bad);
    }
    Ok(Proof {
        id: c.salt,
        expires: c.issued + CHALLENGE_LIFE,
    })
}

/// When to sweep a map of things that lapse: once it holds more than a
/// floor and has doubled since the last sweep. A sweep is a full scan, so
/// sweeping on every call once the map is large would cost time in
/// proportion to its size on each one (quadratic under a flood, and under
/// the caller's lock); this way each entry pays for a sweep at most a
/// constant number of times, and the map stays within twice what is live
/// (or the floor).
#[derive(Debug, Clone, Copy)]
pub struct Prune {
    /// Below this many entries a map is never swept.
    floor: usize,
    /// The size that calls for the next sweep.
    next: usize,
}

impl Default for Prune {
    /// A floor of 1024.
    fn default() -> Self {
        Prune::with_floor(1024)
    }
}

impl Prune {
    /// Never sweeps a map of `floor` entries or fewer.
    pub const fn with_floor(floor: usize) -> Prune {
        Prune { floor, next: floor }
    }

    /// Whether a map of `len` entries is due a sweep.
    pub fn due(&self, len: usize) -> bool {
        len > self.next
    }

    /// Notes a sweep that left `len` entries.
    pub fn swept(&mut self, len: usize) {
        self.next = self.floor.max(len.saturating_mul(2));
    }
}

/// Whether `a` and `b` are equal, in time that doesn't depend on where
/// they differ (for MACs).
fn same(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |d, (x, y)| d | (x ^ y)) == 0
}

/// Challenges used, until they'd have expired anyway.
#[derive(Debug, Default, Clone)]
pub struct Spent {
    used: HashMap<String, i64>,
    prune: Prune,
}

impl Spent {
    /// Uses `proof`; false if it was used before.
    pub fn spend(&mut self, proof: &Proof, now: i64) -> bool {
        if self.prune.due(self.used.len()) {
            self.used.retain(|_, &mut expires| expires >= now);
            self.prune.swept(self.used.len());
        }
        if self.used.get(&proof.id).is_some_and(|&e| e >= now) {
            return false;
        }
        self.used.insert(proof.id.clone(), proof.expires);
        true
    }

    /// How many are remembered.
    pub fn len(&self) -> usize {
        self.used.len()
    }

    /// Whether none are.
    pub fn is_empty(&self) -> bool {
        self.used.is_empty()
    }
}

/// What a `429` asking for work says, for people whose client can't do it
/// (older than 0.8): read as the reason by newer clients too.
pub fn busy_text(bits: u8) -> String {
    format!(
        "the relay is under heavy load and asks for proof of work ({bits} bits), which needs \
         cloak 0.8 or later: update cloak, or try again later"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hmac_matches_rfc_4231() {
        // Test case 2.
        let out = hmac(b"Jefe", &[b"what do ya want ", b"for nothing?"]);
        assert_eq!(
            hex(&out),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
        // Test case 6: a key longer than a block.
        let out = hmac(
            &[0xaa; 131],
            &[b"Test Using Larger Than Block-Size Key - Hash Key First"],
        );
        assert_eq!(
            hex(&out),
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
        );
    }

    #[test]
    fn a_solved_challenge_passes_once() {
        let key = [7u8; 32];
        let c = issue(&key, 8, 1_000, [1; 16]);
        let (nonce, tries) = solve(&c, 8, 0, 1 << 16);
        let nonce = nonce.unwrap();
        assert!(tries >= 1);
        let header = format!("{c}.{nonce}");
        let proof = check(&key, Some(&header), 2_000, 8).unwrap();
        let mut spent = Spent::default();
        assert!(spent.spend(&proof, 2_000));
        assert!(!spent.spend(&proof, 3_000), "single use");
        // Forgotten only once it has expired anyway.
        assert!(spent.spend(&proof, 1_000 + CHALLENGE_LIFE + 1));
    }

    #[test]
    fn macs_compare_whole() {
        assert!(same(b"0123abcd", b"0123abcd"));
        assert!(!same(b"0123abcd", b"0123abce"));
        assert!(!same(b"x123abcd", b"0123abcd"));
        assert!(!same(b"0123abc", b"0123abcd"));
        assert!(same(b"", b""));
    }

    #[test]
    fn a_large_spent_set_stays_fast() {
        // A flood: 200 000 distinct proofs, all live (each lives
        // CHALLENGE_LIFE, the spends span less). Sweeping on every spend
        // would scan the whole set each time (some 2e10 steps); amortized
        // it sweeps only when the set has doubled.
        let mut spent = Spent::default();
        let start = std::time::Instant::now();
        let n = 200_000i64;
        for i in 0..n {
            let now = i / 4;
            let proof = Proof {
                id: format!("{i:032x}"),
                expires: now + CHALLENGE_LIFE,
            };
            assert!(spent.spend(&proof, now));
        }
        assert_eq!(spent.len(), n as usize);
        // Still single use, and expired ones still go.
        let again = Proof {
            id: format!("{:032x}", n - 1),
            expires: n / 4 + CHALLENGE_LIFE,
        };
        assert!(!spent.spend(&again, n / 4));
        let late = n / 4 + 2 * CHALLENGE_LIFE;
        assert!(spent.spend(&again, late), "forgotten once expired");
        // Generous for a slow CI machine in debug: the quadratic version
        // takes minutes.
        let took = start.elapsed();
        assert!(took < std::time::Duration::from_secs(20), "took {took:?}");
    }

    #[test]
    fn sweeps_wait_for_the_map_to_double() {
        let mut p = Prune::with_floor(4);
        assert!(!p.due(4));
        assert!(p.due(5));
        // A sweep that left 10 live: the next waits for more than 20.
        p.swept(10);
        assert!(!p.due(20));
        assert!(p.due(21));
        // One that left almost nothing falls back to the floor.
        p.swept(1);
        assert!(p.due(5));
    }

    #[test]
    fn bad_proofs_are_refused() {
        let key = [7u8; 32];
        let c = issue(&key, 8, 1_000, [1; 16]);
        let nonce = solve(&c, 8, 0, 1 << 16).0.unwrap();
        let ok = format!("{c}.{nonce}");
        assert_eq!(check(&key, None, 2_000, 8), Err(Refused::Missing));
        assert_eq!(check(&[8u8; 32], Some(&ok), 2_000, 8), Err(Refused::Bad));
        assert_eq!(
            check(&key, Some(&ok), 1_000 + CHALLENGE_LIFE + 1, 8),
            Err(Refused::Expired)
        );
        assert!(check(&key, Some(&ok), 2_000, 8 + SLACK_BITS).is_ok());
        assert_eq!(
            check(&key, Some(&ok), 2_000, 8 + SLACK_BITS + 1),
            Err(Refused::TooEasy)
        );
        // A nonce that doesn't solve it.
        let wrong = (0..).find(|&n| zeros(&c, n) < 8).unwrap();
        assert_eq!(
            check(&key, Some(&format!("{c}.{wrong}")), 2_000, 8),
            Err(Refused::Bad)
        );
        // An easier difficulty written in: the MAC no longer matches.
        let forged = c.replacen("1.8.", "1.0.", 1);
        assert_eq!(
            check(&key, Some(&format!("{forged}.0")), 2_000, 0),
            Err(Refused::Bad)
        );
        assert_eq!(check(&key, Some("junk"), 2_000, 8), Err(Refused::Bad));
    }

    #[test]
    fn the_difficulty_follows_the_load() {
        assert_eq!(bits_for(0.0), 0);
        assert_eq!(bits_for(0.99), 0);
        assert_eq!(bits_for(1.0), BASE_BITS);
        assert_eq!(bits_for(2.0), BASE_BITS + 2);
        assert_eq!(bits_for(4.0), BASE_BITS + 4);
        assert_eq!(bits_for(1e9), MAX_BITS);
        assert_eq!(bits_for(f64::NAN), 0);
    }

    #[test]
    fn calm_asks_nothing() {
        let mut load = Load {
            storage_max: 1 << 30,
            ..Load::default()
        };
        for t in 0..60 {
            load.arrived(t * 1000, 20);
            load.passed(t * 1000, 1 << 20);
            assert_eq!(load.level(t * 1000), Level::default());
        }
    }

    #[test]
    fn the_breaker_trips_and_cools_down() {
        let mut load = Load::default();
        // 100 a second for 10 seconds: over 3 times the threshold.
        for t in 0..10 {
            load.arrived(t * 1000, 100);
        }
        let tripped = load.level(9_000);
        assert_eq!(tripped.bits, bits_for(100.0 / OPENS_HIGH));
        assert!(tripped.strict());
        // Still overloaded a second later: harder.
        let harder = load.level(9_000 + RAISE_EVERY);
        assert_eq!(harder.bits, tripped.bits + SLACK_BITS);
        // Quiet: the window empties, but the level holds for the cool-down.
        assert_eq!(load.level(25_000), harder);
        assert_eq!(load.level(9_000 + RAISE_EVERY + COOL_DOWN - 1), harder);
        // Then steps down, and off.
        let mut t = 9_000 + RAISE_EVERY + COOL_DOWN;
        let mut last = harder.bits;
        while last > 0 {
            let now = load.level(t).bits;
            assert!(now <= last);
            last = now;
            t += 1000;
            assert!(t < 200_000, "never relaxed");
        }
        // Up again at once with new load.
        for s in 0..10 {
            load.arrived(t + s * 1000, 1000);
        }
        assert!(load.level(t + 9_000).bits >= BASE_BITS + 6);
    }

    #[test]
    fn a_long_overload_reaches_the_most() {
        let mut load = Load::default();
        let mut t = 0;
        while t < 60_000 {
            load.arrived(t, 40);
            load.level(t);
            t += 1000;
        }
        assert_eq!(load.level(t).bits, MAX_BITS);
    }

    #[test]
    fn storage_and_channels_count_as_load() {
        let mut load = Load {
            storage_max: 1000,
            storage: 800,
            ..Load::default()
        };
        assert!(load.level(0).strict());
        let mut load = Load {
            channels: CHANNELS_HIGH as u64,
            ..Load::default()
        };
        assert_eq!(load.level(0).bits, BASE_BITS);
    }

    #[test]
    fn limits_tighten_under_load() {
        let calm = Level::default();
        let busy = Level { bits: BASE_BITS };
        assert!(busy.mailbox_items() < calm.mailbox_items());
        assert!(busy.mailbox_bytes() < calm.mailbox_bytes());
        assert!(busy.channels() < calm.channels());
        assert!(busy.channel_bytes() < calm.channel_bytes());
        assert!(busy.channel_life() < calm.channel_life());
        assert!(busy.channel_wait() < calm.channel_wait());
        // A largest mailbox item always fits a fresh minute.
        assert!(busy.mailbox_bytes() >= (32 << 20) as f64);
    }

    #[test]
    fn buckets_drain() {
        let mut b = Bucket::default();
        for _ in 0..30 {
            assert!(b.take(0, 1.0, 30.0));
        }
        assert!(!b.take(0, 1.0, 30.0), "a minute's worth at once");
        assert!(!b.take(1_000, 1.0, 30.0));
        assert!(b.take(2_000, 1.0, 30.0), "one back every 2 seconds");
        assert!(!b.empty(30_000, 30.0));
        assert!(b.empty(62_000, 30.0));
    }

    #[test]
    fn windows_average_the_last_seconds() {
        let mut w = Window::default();
        w.add(0, 100.0);
        assert_eq!(w.rate(500), 10.0);
        assert_eq!(w.rate(9_999), 10.0);
        assert_eq!(w.rate(10_000), 0.0);
        w.add(10_000, 50.0);
        w.add(10_500, 50.0);
        assert_eq!(w.rate(10_900), 10.0);
    }

    #[test]
    fn challenges_read_back() {
        let c = issue(&[1; 32], 12, 42, [0xab; 16]);
        let p = Challenge::parse(&c).unwrap();
        assert_eq!((p.bits, p.issued), (12, 42));
        assert!(Challenge::parse("2.1.1.aa.bb").is_none());
        assert!(Challenge::parse(&format!("{c}.1")).is_none());
    }
}
