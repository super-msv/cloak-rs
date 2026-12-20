//! A seam for deterministic simulation tests (feature `sim`; nothing
//! changes without it): [`Network::Sim`](crate::Network) hands every
//! connection the local proxy makes to a [`Net`] the test provides, on a
//! simulated network and clock. Everything above it is the real code: the
//! URL and redirect checks, the proxy's refusals, the direct path's
//! look-up-once-then-connect, isolation keys, body caps, search pacing.
//!
//! [`install`] also replaces the time of day and the randomness (isolation
//! keys, the proxy's login) on the current thread, so that a run follows
//! from its seed. Waits, timeouts, pacing and backoff read tokio's clock,
//! which the simulation drives.

use std::cell::RefCell;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::time::Duration;

use rand::SeedableRng;
use rand::rngs::StdRng;
use tokio::io::{AsyncRead, AsyncWrite};

use crate::Exit;

/// A connection's two directions.
pub trait Io: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> Io for T {}

/// What a [`Net`] returns.
pub type Connecting<'a, T> = Pin<Box<dyn Future<Output = io::Result<T>> + Send + 'a>>;

/// The simulated network.
pub trait Net: Send + Sync {
    /// `"vpn"` or `"tor"` (through [`Net::tunnel`]), or `"direct"` (the
    /// proxy looks names up with [`Net::lookup`] and connects with
    /// [`Net::connect`], as it does with the system's).
    fn name(&self) -> &'static str;

    /// A connection to `host:port` through an exit, under `isolation`;
    /// the exit looks names up. Says which exit it left from. With
    /// `public_only`, a name that resolves to a private address fails
    /// with `PermissionDenied`, as `Connector::connect_public_via` does.
    fn tunnel(
        &self,
        host: &str,
        port: u16,
        isolation: &str,
        public_only: bool,
    ) -> Connecting<'_, (Box<dyn Io>, Exit)>;

    /// A direct connection's name lookup.
    fn lookup(&self, host: &str, port: u16) -> Connecting<'_, Vec<SocketAddr>>;

    /// A direct connection to the first of `addrs` that answers.
    fn connect(&self, addrs: Vec<SocketAddr>) -> Connecting<'_, Box<dyn Io>>;
}

/// What a simulation replaces besides the network.
pub struct Sim {
    /// The time since the Unix epoch.
    pub clock: Box<dyn Fn() -> Duration>,
    /// The seed for all of cloak-web's randomness.
    pub seed: u64,
}

struct State {
    clock: Box<dyn Fn() -> Duration>,
    rng: StdRng,
}

thread_local! {
    static STATE: RefCell<Option<State>> = const { RefCell::new(None) };
}

/// Replaces the time of day and the randomness on this thread (a
/// simulation runs on one), until [`uninstall`].
pub fn install(sim: Sim) {
    STATE.with(|s| {
        *s.borrow_mut() = Some(State {
            clock: sim.clock,
            rng: StdRng::seed_from_u64(sim.seed),
        })
    });
}

/// Puts the real clock and randomness back.
pub fn uninstall() {
    STATE.with(|s| *s.borrow_mut() = None);
}

/// The simulation's time of day, if one is installed.
pub(crate) fn now() -> Option<Duration> {
    STATE.with(|s| s.borrow().as_ref().map(|s| (s.clock)()))
}

/// Runs `f` on the simulation's generator, if one is installed.
pub(crate) fn with_rng<T>(f: impl FnOnce(&mut StdRng) -> T) -> Option<T> {
    STATE.with(|s| s.borrow_mut().as_mut().map(|s| f(&mut s.rng)))
}
