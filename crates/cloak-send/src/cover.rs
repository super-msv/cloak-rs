//! Cover traffic for live chats (`cloak chat --cover`, opt-in): while a
//! chat is open, each side sends a message at random moments (a Poisson
//! process: the gaps are exponentially distributed, every
//! [`DEFAULT_EVERY`] on average), whether you typed something or not.
//! What you type waits for the next of those moments and goes out in its
//! place; when there's nothing to send, a [`Kind::Pad`] frame goes
//! instead, which the other side drops. Both are padded to the same size
//! (256 bytes on the wire for a message of up to 237 bytes, see
//! [`crate::pad`]), and both are encrypted, so the relay (or anyone
//! watching the connection) can't tell them apart.
//!
//! What it hides: when you type and send, and when you stop. What it
//! doesn't: that you're in a chat at all (the connection is there and
//! busy), and how long it lasts; a message over 237 bytes is a bigger
//! frame, and stands out by its size. What it costs: a message waits for
//! its moment, [`DEFAULT_EVERY`] on average; and about 256 bytes (plus the
//! WebSocket's and TLS's few dozen) each way at each moment, about 1 MB an
//! hour each way at the default.
//!
//! Only a side from 0.8 on can drop cover frames: with an older one, there
//! is no cover traffic, and the chat says so ([`Pacer::new`]).
//!
//! Cover traffic opens no connections and leaves nothing in mailboxes; it
//! counts towards a channel's allowance of bytes on the relay (gigabytes),
//! and [`MIN_EVERY`] keeps it modest.

use std::collections::VecDeque;
use std::sync::Mutex;
use std::time::Duration;

use tokio::time::Instant;

use crate::session::{Error, Kind, SessionTx};

/// The average gap between cover moments.
pub const DEFAULT_EVERY: Duration = Duration::from_secs(1);
/// The shortest average gap allowed.
pub const MIN_EVERY: Duration = Duration::from_millis(200);
/// The longest.
pub const MAX_EVERY: Duration = Duration::from_secs(60);

/// What the chat says when the other side can't take cover traffic.
pub const OLD_PEER: &str =
    "no cover traffic: the other side's cloak is older than 0.8 (it would show it as an error)";

static CONFIGURED: Mutex<Option<Duration>> = Mutex::new(None);

/// Turns cover traffic on for the chats this process starts from now on,
/// with an average gap of `every` (kept within [`MIN_EVERY`] and
/// [`MAX_EVERY`]), or off with `None`.
pub fn configure(every: Option<Duration>) {
    *CONFIGURED.lock().unwrap() = every.map(|e| e.clamp(MIN_EVERY, MAX_EVERY));
}

/// The average gap set with [`configure`], if cover traffic is on.
pub fn configured() -> Option<Duration> {
    *CONFIGURED.lock().unwrap()
}

/// A gap drawn from the exponential distribution with mean `every` (at
/// most ten times it, so a chat never goes quiet for long).
pub fn gap(every: Duration) -> Duration {
    // In (0, 1]: never ln(0).
    let u = 1.0 - crate::sim::random_range(0.0..1.0f64);
    every.mul_f64((-u.ln()).min(10.0))
}

/// Sends a chat's frames: at once without cover traffic; with it, only at
/// the cover moments, one frame each, a [`Kind::Pad`] frame when nothing
/// is waiting.
pub struct Pacer {
    tx: SessionTx,
    every: Option<Duration>,
    queue: VecDeque<(Kind, Vec<u8>)>,
    next: Instant,
    covers: u64,
}

impl Pacer {
    /// A pacer for `tx`, with cover traffic every `every` on average if
    /// asked for. The note says why there's none when it was asked for
    /// and the other side can't take it.
    pub fn new(tx: SessionTx, every: Option<Duration>) -> (Pacer, Option<&'static str>) {
        let old = every.is_some() && tx.peer_version() < 2;
        let every = every.filter(|_| !old);
        let next = Instant::now() + every.map(gap).unwrap_or_default();
        (
            Pacer {
                tx,
                every,
                queue: VecDeque::new(),
                next,
                covers: 0,
            },
            old.then_some(OLD_PEER),
        )
    }

    /// Whether cover traffic is on.
    pub fn covering(&self) -> bool {
        self.every.is_some()
    }

    /// Cover frames sent so far.
    pub fn covers(&self) -> u64 {
        self.covers
    }

    /// Sends a frame: now, or at the next cover moment.
    pub async fn send(&mut self, kind: Kind, data: &[u8]) -> Result<(), Error> {
        if self.every.is_some() {
            self.queue.push_back((kind, data.to_vec()));
            Ok(())
        } else {
            self.tx.send(kind, data).await
        }
    }

    /// Waits for the next cover moment (forever without cover traffic).
    /// Safe to drop: call [`fire`](Self::fire) when it returns.
    pub async fn due(&self) {
        match self.every {
            Some(_) => tokio::time::sleep_until(self.next).await,
            None => std::future::pending().await,
        }
    }

    /// At a cover moment: sends what's waiting first, else a cover frame,
    /// and picks the next moment.
    pub async fn fire(&mut self) -> Result<(), Error> {
        let Some(every) = self.every else {
            return Ok(());
        };
        self.next = Instant::now() + gap(every);
        match self.queue.pop_front() {
            Some((kind, data)) => self.tx.send(kind, &data).await,
            None => {
                self.covers += 1;
                self.tx.send(Kind::Pad, &[]).await
            }
        }
    }

    /// Leaving: sends what's still waiting, then [`Kind::Bye`], and
    /// closes.
    pub async fn leave(mut self) {
        while let Some((kind, data)) = self.queue.pop_front() {
            if self.tx.send(kind, &data).await.is_err() {
                return;
            }
        }
        let _ = self.tx.send(Kind::Bye, &[]).await;
        self.tx.close().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gaps_average_out() {
        let every = Duration::from_millis(500);
        let n = 20_000;
        let total: Duration = (0..n).map(|_| gap(every)).sum();
        let mean = total.as_secs_f64() / n as f64;
        assert!((mean - 0.5).abs() < 0.03, "{mean}");
        assert!((0..1000).all(|_| gap(every) <= every * 10));
    }

    #[test]
    fn configure_keeps_it_in_bounds() {
        configure(Some(Duration::from_millis(1)));
        assert_eq!(configured(), Some(MIN_EVERY));
        configure(Some(Duration::from_secs(3600)));
        assert_eq!(configured(), Some(MAX_EVERY));
        configure(None);
        assert_eq!(configured(), None);
    }
}
