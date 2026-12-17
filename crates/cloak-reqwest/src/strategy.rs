//! Policies for choosing which VPN endpoint a new connection uses.

use std::collections::HashMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use crate::Endpoint;

/// What the strategy is choosing for.
#[derive(Debug)]
pub struct Selection<'a> {
    /// All available endpoints; never empty.
    pub endpoints: &'a [Endpoint],
    /// Destination host of the connection being opened.
    pub host: &'a str,
    pub port: u16,
    /// 0 for the first try, incremented each time a chosen tunnel fails.
    pub attempt: usize,
}

/// How a connection attempt through an endpoint ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// The connection was established through the tunnel.
    Connected,
    /// The tunnel itself could not be brought up; another endpoint will be tried.
    TunnelFailed,
    /// The tunnel is up but the destination could not be reached.
    TargetFailed,
}

/// Chooses the endpoint for each new HTTP connection.
///
/// Any `Fn(&Selection) -> usize` closure is also a `Strategy`.
pub trait Strategy: Send + Sync + 'static {
    /// Returns an index into `selection.endpoints`.
    fn select(&self, selection: &Selection<'_>) -> usize;

    /// Feedback on the endpoint returned by an earlier `select`.
    fn report(&self, _endpoints: &[Endpoint], _endpoint: usize, _outcome: Outcome) {}
}

impl<F> Strategy for F
where
    F: Fn(&Selection<'_>) -> usize + Send + Sync + 'static,
{
    fn select(&self, selection: &Selection<'_>) -> usize {
        self(selection)
    }
}

/// Each new connection uses the next endpoint, wrapping around.
#[derive(Debug, Default)]
pub struct RoundRobin(AtomicUsize);

impl Strategy for RoundRobin {
    fn select(&self, s: &Selection<'_>) -> usize {
        self.0.fetch_add(1, Ordering::Relaxed) % s.endpoints.len()
    }
}

/// Stays on one endpoint, moving to the next only when its tunnel fails.
#[derive(Debug, Default)]
pub struct Sequential(AtomicUsize);

impl Strategy for Sequential {
    fn select(&self, s: &Selection<'_>) -> usize {
        self.0.load(Ordering::Relaxed) % s.endpoints.len()
    }

    fn report(&self, endpoints: &[Endpoint], endpoint: usize, outcome: Outcome) {
        if outcome == Outcome::TunnelFailed {
            // Only advance if nobody else already moved past the failed endpoint.
            let next = (endpoint + 1) % endpoints.len();
            let _ = self
                .0
                .compare_exchange(endpoint, next, Ordering::Relaxed, Ordering::Relaxed);
        }
    }
}

/// Each new connection uses a uniformly random endpoint: a simple random
/// sample, so a provider with more servers gets proportionally more traffic.
/// See [`ProviderWeighted`] to split traffic between providers instead.
#[derive(Debug, Default)]
pub struct Random;

impl Strategy for Random {
    fn select(&self, s: &Selection<'_>) -> usize {
        rand::random_range(0..s.endpoints.len())
    }
}

/// Picks a provider by weight, then a uniformly random endpoint within it.
///
/// By default every provider weighs 1, so traffic is split evenly between
/// providers however many servers each has. A weight of 0 excludes a
/// provider.
///
/// ```
/// use cloak_reqwest::strategy::ProviderWeighted;
/// // Two thirds of connections through IVPN, one third through Proton.
/// let strategy = ProviderWeighted::new().weight("ivpn", 2.0).weight("proton", 1.0);
/// ```
#[derive(Clone, Debug)]
pub struct ProviderWeighted {
    weights: Vec<(String, f64)>,
    default_weight: f64,
}

impl Default for ProviderWeighted {
    fn default() -> Self {
        ProviderWeighted {
            weights: Vec::new(),
            default_weight: 1.0,
        }
    }
}

impl ProviderWeighted {
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets a provider's weight (by [`Endpoint::provider`], e.g. `"ivpn"`).
    /// Negative or non-finite weights count as 0.
    pub fn weight(mut self, provider: &str, weight: f64) -> Self {
        self.weights.retain(|(p, _)| p != provider);
        self.weights.push((provider.to_string(), weight));
        self
    }

    /// Weight of providers not named with [`weight`](Self::weight). Default 1;
    /// 0 uses only the named providers.
    pub fn default_weight(mut self, weight: f64) -> Self {
        self.default_weight = weight;
        self
    }

    fn weight_of(&self, provider: &str) -> f64 {
        let w = self
            .weights
            .iter()
            .find(|(p, _)| p == provider)
            .map_or(self.default_weight, |(_, w)| *w);
        if w.is_finite() && w > 0.0 { w } else { 0.0 }
    }
}

impl Strategy for ProviderWeighted {
    fn select(&self, s: &Selection<'_>) -> usize {
        // Providers present, in order of first appearance, with endpoint counts.
        let mut providers: Vec<(&str, usize)> = Vec::new();
        for e in s.endpoints {
            match providers.iter_mut().find(|(p, _)| *p == e.provider) {
                Some((_, n)) => *n += 1,
                None => providers.push((&e.provider, 1)),
            }
        }
        let total: f64 = providers.iter().map(|(p, _)| self.weight_of(p)).sum();
        if total <= 0.0 {
            // Every provider is weighted out; fall back to a uniform pick
            // rather than refusing to connect.
            return rand::random_range(0..s.endpoints.len());
        }

        let mut target = rand::random_range(0.0..total);
        let mut chosen = providers[providers.len() - 1];
        for &(p, n) in &providers {
            let w = self.weight_of(p);
            if w > 0.0 && target < w {
                chosen = (p, n);
                break;
            }
            target -= w;
        }

        let k = rand::random_range(0..chosen.1);
        s.endpoints
            .iter()
            .enumerate()
            .filter(|(_, e)| e.provider == chosen.0)
            .nth(k)
            .map_or(0, |(i, _)| i)
    }
}

/// Keeps each destination host on the same endpoint while it is in use, and
/// lets `inner` pick for new hosts.
///
/// A website then sees one IP for as long as you keep using it, which logins
/// and many anti-abuse systems expect; different sites still get different
/// endpoints. A host unused for `ttl` gets a fresh pick next time, and so
/// does one whose endpoint fails. Hosts are matched exactly, so
/// `www.example.com` and `api.example.com` are picked separately.
#[derive(Debug)]
pub struct Sticky<S> {
    inner: S,
    ttl: Duration,
    hosts: Mutex<HashMap<String, (usize, Instant)>>,
}

impl<S: Strategy> Sticky<S> {
    pub fn new(inner: S, ttl: Duration) -> Self {
        Sticky {
            inner,
            ttl,
            hosts: Mutex::new(HashMap::new()),
        }
    }
}

impl<S: Strategy> Strategy for Sticky<S> {
    fn select(&self, s: &Selection<'_>) -> usize {
        let now = Instant::now();
        let mut hosts = self.hosts.lock().unwrap();
        if s.attempt == 0
            && let Some((index, last_used)) = hosts.get_mut(s.host)
            && now.duration_since(*last_used) < self.ttl
            && *index < s.endpoints.len()
        {
            *last_used = now;
            return *index;
        }
        let index = self.inner.select(s);
        if hosts.len() >= 10_000 {
            hosts.retain(|_, (_, t)| now.duration_since(*t) < self.ttl);
        }
        hosts.insert(s.host.to_string(), (index, now));
        index
    }

    fn report(&self, endpoints: &[Endpoint], endpoint: usize, outcome: Outcome) {
        if outcome == Outcome::TunnelFailed {
            self.hosts
                .lock()
                .unwrap()
                .retain(|_, (i, _)| *i != endpoint);
        }
        self.inner.report(endpoints, endpoint, outcome);
    }
}

/// Lets a boxed strategy be wrapped, e.g. in [`Sticky`].
impl Strategy for Box<dyn Strategy> {
    fn select(&self, selection: &Selection<'_>) -> usize {
        (**self).select(selection)
    }

    fn report(&self, endpoints: &[Endpoint], endpoint: usize, outcome: Outcome) {
        (**self).report(endpoints, endpoint, outcome)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Key, WireGuard};

    fn endpoints(n: usize) -> Vec<Endpoint> {
        with_provider("test", n)
    }

    fn with_provider(provider: &str, n: usize) -> Vec<Endpoint> {
        (0..n)
            .map(|i| Endpoint {
                provider: provider.into(),
                name: i.to_string(),
                country: None,
                city: None,
                wireguard: WireGuard {
                    private_key: Key::from_bytes([0; 32]),
                    peer_public_key: Key::from_bytes([0; 32]),
                    preshared_key: None,
                    server: "127.0.0.1:1".parse().unwrap(),
                    addresses: vec![],
                    dns: vec![],
                    mtu: 1420,
                    keepalive: None,
                },
            })
            .collect()
    }

    fn pick(s: &dyn Strategy, e: &[Endpoint]) -> usize {
        s.select(&Selection {
            endpoints: e,
            host: "x",
            port: 80,
            attempt: 0,
        })
    }

    #[test]
    fn round_robin_wraps() {
        let e = endpoints(3);
        let s = RoundRobin::default();
        let picks: Vec<_> = (0..5).map(|_| pick(&s, &e)).collect();
        assert_eq!(picks, [0, 1, 2, 0, 1]);
    }

    #[test]
    fn sequential_advances_only_on_tunnel_failure() {
        let e = endpoints(2);
        let s = Sequential::default();
        assert_eq!(pick(&s, &e), 0);
        s.report(&e, 0, Outcome::TargetFailed);
        assert_eq!(pick(&s, &e), 0);
        s.report(&e, 0, Outcome::TunnelFailed);
        assert_eq!(pick(&s, &e), 1);
        // A stale failure report for 0 must not move it again.
        s.report(&e, 0, Outcome::TunnelFailed);
        assert_eq!(pick(&s, &e), 1);
        s.report(&e, 1, Outcome::TunnelFailed);
        assert_eq!(pick(&s, &e), 0);
    }

    /// Share of 20,000 picks that land on each provider: 10 "a" endpoints, 990 "b".
    fn shares(s: &dyn Strategy) -> (f64, f64) {
        let mut e = with_provider("a", 10);
        e.extend(with_provider("b", 990));
        let n = 20_000;
        let a = (0..n).filter(|_| e[pick(s, &e)].provider == "a").count();
        (a as f64 / n as f64, (n - a) as f64 / n as f64)
    }

    #[test]
    fn random_is_uniform_over_endpoints() {
        let (a, _) = shares(&Random);
        assert!(a < 0.03, "{a}");
    }

    #[test]
    fn provider_weighted_splits_by_provider() {
        let (a, b) = shares(&ProviderWeighted::new());
        assert!((a - 0.5).abs() < 0.03 && (b - 0.5).abs() < 0.03, "{a} {b}");

        let (a, _) = shares(&ProviderWeighted::new().weight("a", 3.0));
        assert!((a - 0.75).abs() < 0.03, "{a}");

        let (a, _) = shares(&ProviderWeighted::new().weight("b", 0.0));
        assert_eq!(a, 1.0);

        let (_, b) = shares(&ProviderWeighted::new().default_weight(0.0).weight("b", 1.0));
        assert_eq!(b, 1.0);
    }

    #[test]
    fn provider_weighted_covers_every_endpoint_of_a_provider() {
        let mut e = with_provider("a", 3);
        e.extend(with_provider("b", 2));
        let s = ProviderWeighted::new().weight("a", 0.0);
        let mut seen: Vec<_> = (0..200).map(|_| pick(&s, &e)).collect();
        seen.sort();
        seen.dedup();
        assert_eq!(seen, [3, 4]);
    }

    #[test]
    fn provider_weighted_all_zero_still_picks() {
        let e = endpoints(4);
        let s = ProviderWeighted::new().default_weight(0.0);
        assert!(pick(&s, &e) < 4);
    }

    fn pick_host(s: &dyn Strategy, e: &[Endpoint], host: &str, attempt: usize) -> usize {
        s.select(&Selection {
            endpoints: e,
            host,
            port: 443,
            attempt,
        })
    }

    #[test]
    fn sticky_keeps_hosts_on_one_endpoint() {
        let e = endpoints(10);
        let s = Sticky::new(RoundRobin::default(), Duration::from_secs(60));
        let a = pick_host(&s, &e, "a.com", 0);
        let b = pick_host(&s, &e, "b.com", 0);
        assert_ne!(a, b);
        for _ in 0..5 {
            assert_eq!(pick_host(&s, &e, "a.com", 0), a);
            assert_eq!(pick_host(&s, &e, "b.com", 0), b);
        }
        // A retry after a failure moves the host on, and it stays moved.
        let retry = pick_host(&s, &e, "a.com", 1);
        assert_ne!(retry, a);
        assert_eq!(pick_host(&s, &e, "a.com", 0), retry);
    }

    #[test]
    fn sticky_forgets_failed_endpoints_and_idle_hosts() {
        let e = endpoints(10);
        let s = Sticky::new(RoundRobin::default(), Duration::from_secs(60));
        let a = pick_host(&s, &e, "a.com", 0);
        s.report(&e, a, Outcome::TunnelFailed);
        assert_ne!(pick_host(&s, &e, "a.com", 0), a);

        let s = Sticky::new(RoundRobin::default(), Duration::ZERO);
        let a = pick_host(&s, &e, "a.com", 0);
        assert_ne!(pick_host(&s, &e, "a.com", 0), a);
    }
}
