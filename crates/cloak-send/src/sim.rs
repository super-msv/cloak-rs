//! Where cloak-send reads the clock and takes its randomness: the real
//! ones, unless a simulation test (the `sim` feature, `crates/cloak-sim`)
//! has put its own in place, so that a whole run follows from one seed.
//!
//! - `now`: the time of day (Unix seconds), which names mailboxes and
//!   channels and dates prekeys.
//! - `rng`, `random`, `random_range`: jitter, shuffles, IDs, keys and
//!   nonces.
//!
//! With the `sim` feature, `install` replaces them for the current
//! thread (a simulation runs on one), and `Dial` is how connections are
//! made instead of sockets: `Route::Sim` for a modelled VPN or
//! Tor, `install`'s `direct` for `Route::Direct`. Without it,
//! nothing here can be replaced.

use rand::RngCore;
use rand::distr::uniform::{SampleRange, SampleUniform};
use rand::distr::{Distribution, StandardUniform};

/// The time (Unix seconds).
pub(crate) fn now() -> u64 {
    #[cfg(feature = "sim")]
    if let Some(t) = with(|s| (s.clock)().as_secs() + s.warp.as_secs()) {
        return t;
    }
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Randomness: the thread's generator, or the simulation's.
pub(crate) fn rng() -> Source {
    Source
}

/// A random value (as `rand::random`).
pub(crate) fn random<T>() -> T
where
    StandardUniform: Distribution<T>,
{
    rand::Rng::random(&mut rng())
}

/// A random value in `range` (as `rand::random_range`).
pub(crate) fn random_range<T: SampleUniform, R: SampleRange<T>>(range: R) -> T {
    rand::Rng::random_range(&mut rng(), range)
}

/// What [`rng`] gives.
pub(crate) struct Source;

impl RngCore for Source {
    fn next_u32(&mut self) -> u32 {
        #[cfg(feature = "sim")]
        if let Some(n) = with(|s| s.rng.next_u32()) {
            return n;
        }
        rand::rng().next_u32()
    }

    fn next_u64(&mut self) -> u64 {
        #[cfg(feature = "sim")]
        if let Some(n) = with(|s| s.rng.next_u64()) {
            return n;
        }
        rand::rng().next_u64()
    }

    fn fill_bytes(&mut self, dst: &mut [u8]) {
        #[cfg(feature = "sim")]
        if with(|s| s.rng.fill_bytes(dst)).is_some() {
            return;
        }
        rand::rng().fill_bytes(dst)
    }
}

#[cfg(feature = "sim")]
pub use replace::*;

#[cfg(feature = "sim")]
mod replace {
    use std::cell::RefCell;
    use std::future::Future;
    use std::io;
    use std::pin::Pin;
    use std::sync::Arc;
    use std::time::Duration;

    use rand::SeedableRng;
    use rand::rngs::StdRng;

    use crate::net::Io;

    /// A connection being made.
    pub type Dialing = Pin<Box<dyn Future<Output = io::Result<Pin<Box<dyn Io>>>> + Send>>;

    /// How a simulation makes connections.
    pub trait Dial: Send + Sync {
        /// "vpn", "tor" or "direct", as `Route::name` says.
        fn name(&self) -> &'static str;
        /// Connects to `host:port`, with the isolation key the connection
        /// would have through a VPN or Tor.
        fn dial(&self, host: &str, port: u16, isolation: &str) -> Dialing;
        /// Starts what a connection under `isolation` would go through,
        /// without connecting (see `cloak_reqwest::Connector::prepare`).
        fn prepare(
            &self,
            _host: &str,
            _port: u16,
            _isolation: &str,
        ) -> Pin<Box<dyn Future<Output = ()> + Send>> {
            Box::pin(async {})
        }
    }

    /// What a simulation replaces.
    pub struct Sim {
        /// The time since the Unix epoch.
        pub clock: Box<dyn Fn() -> Duration>,
        /// The seed for all of cloak-send's randomness.
        pub seed: u64,
        /// How `Route::Direct` connects (None: it can't).
        pub direct: Option<Arc<dyn Dial>>,
    }

    pub(super) struct State {
        pub(super) clock: Box<dyn Fn() -> Duration>,
        pub(super) warp: Duration,
        pub(super) rng: StdRng,
        pub(super) direct: Option<Arc<dyn Dial>>,
    }

    thread_local! {
        static STATE: RefCell<Option<State>> = const { RefCell::new(None) };
    }

    pub(super) fn with<T>(f: impl FnOnce(&mut State) -> T) -> Option<T> {
        STATE.with(|s| s.borrow_mut().as_mut().map(f))
    }

    /// Replaces the clock, the randomness and direct connections on this
    /// thread, until [`uninstall`].
    pub fn install(sim: Sim) {
        STATE.with(|s| {
            *s.borrow_mut() = Some(State {
                clock: sim.clock,
                warp: Duration::ZERO,
                rng: StdRng::seed_from_u64(sim.seed),
                direct: sim.direct,
            })
        });
    }

    /// Puts the real clock, randomness and sockets back.
    pub fn uninstall() {
        STATE.with(|s| *s.borrow_mut() = None);
    }

    /// Moves the clock on by `by` at once (as after a laptop's sleep):
    /// `now` jumps, timers already set (and the relay's monotonic
    /// clock: a server doesn't sleep) don't.
    pub fn warp(by: Duration) {
        with(|s| s.warp += by);
    }

    /// How `Route::Direct` connects in this simulation.
    pub(crate) fn direct() -> Option<Arc<dyn Dial>> {
        with(|s| s.direct.clone()).flatten()
    }

    /// The names two contacts' things go by on epoch `day` (see
    /// `crate::contacts::EPOCH`), for checking what the relay saw: the
    /// mailbox from `me` to `other`, the one back, the prekey boxes each
    /// way (that week's), and their meeting channel.
    pub fn pair_names(
        me: &crate::contacts::Identity,
        other: &crate::contacts::PublicKey,
        day: u64,
    ) -> [String; 5] {
        let mine = me.public();
        let week = day * crate::contacts::EPOCH / crate::prekey::WEEK;
        [
            crate::mailbox::mailbox_id(me, other, mine, other, day),
            crate::mailbox::mailbox_id(me, other, other, mine, day),
            crate::prekey::box_id(me, other, mine, other, week),
            crate::prekey::box_id(me, other, other, mine, week),
            crate::contacts::channel_at(me, other, day),
        ]
    }

    /// A group's mailboxes (one per epoch this device knows) on `day`.
    pub fn group_mailboxes(group: &crate::group::Group, day: u64) -> Vec<String> {
        group.all_mailboxes(day)
    }

    /// Whether a simulation is installed on this thread.
    pub fn active() -> bool {
        with(|_| ()).is_some()
    }
}
