//! Owns the endpoints and their (lazily started) tunnels, and asks the strategy
//! which one each new connection goes through.

use std::collections::HashMap;
use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use tokio::sync::Mutex;

use crate::Endpoint;
use crate::strategy::{Outcome, Selection, Strategy};
use crate::tunnel::{ConnectError, Host, Stream, Tunnel};

/// How long a name that doesn't exist (NXDOMAIN, or no address) is remembered.
const UNRESOLVABLE_TTL: Duration = Duration::from_secs(60);
/// How long a liveness probe of a tunnel may take.
const PROBE_TIMEOUT: Duration = Duration::from_secs(6);
/// What WireGuard over IPv6 adds to a packet (40 IP + 8 UDP + 32
/// WireGuard): a tunnel inside another one needs that much less MTU.
const WIREGUARD_OVERHEAD: usize = 80;
/// When a connection still isn't up after this (or a third of the connect
/// timeout, if less), the tunnel is probed, and a dead one is given up on
/// as soon as the probe goes unanswered for as long again.
const EARLY_CHECK: Duration = Duration::from_secs(4);

fn early_check(connect_timeout: Duration) -> Duration {
    EARLY_CHECK.min(connect_timeout / 3)
}

/// Entry servers tried before giving up on bringing an exit up.
const ENTRY_ATTEMPTS: usize = 3;
/// How a tunnel's error starts when its server never answered the
/// handshake (see `tunnel.rs`).
const NO_HANDSHAKE: &str = "no WireGuard handshake reply";
/// How the error starts when no entry server could be reached.
const ENTRY_FAILED: &str = "entry ";
/// Keepalive (seconds) for both tunnels of a multihop route, so the entry
/// server's NAT keeps the inner tunnel's flow open.
pub(crate) const MULTIHOP_KEEPALIVE: u16 = 25;

#[derive(Clone)]
pub(crate) struct Settings {
    pub handshake_timeout: Duration,
    pub connect_timeout: Duration,
    pub max_attempts: usize,
    /// How long an endpoint whose tunnel failed is skipped.
    pub cooldown: Duration,
    /// Keeps the tunnels' UDP sockets off a system-wide VPN route.
    pub bypass: Option<crate::Bypass>,
    /// Every tunnel makes the post-quantum exchange its server offers (all
    /// of them offer one: the others were left out).
    pub quantum: bool,
    /// Where servers that failed are remembered for the next program (see
    /// [`crate::unreachable`]); None: not at all.
    pub remember: Option<std::path::PathBuf>,
}

pub(crate) struct Pool {
    endpoints: Vec<Endpoint>,
    tunnels: Vec<Mutex<Option<Tunnel>>>,
    /// Multihop: every tunnel runs inside a tunnel to one of these servers.
    entries: Vec<Endpoint>,
    /// The entry tunnel in use, and its index in `entries`.
    entry: Mutex<Option<(usize, Tunnel)>>,
    /// Until when each entry server is left out after failing (ms since
    /// `started`).
    entry_cooldown: Vec<AtomicU64>,
    /// Per endpoint: skip it until this many ms after `started`.
    cooldown: Vec<AtomicU64>,
    started: Instant,
    /// Names recently found not to exist.
    unresolvable: std::sync::Mutex<HashMap<String, Instant>>,
    strategy: Box<dyn Strategy>,
    settings: Settings,
}

impl Pool {
    pub fn new(
        endpoints: Vec<Endpoint>,
        entries: Vec<Endpoint>,
        strategy: Box<dyn Strategy>,
        settings: Settings,
    ) -> Arc<Pool> {
        let tunnels = endpoints.iter().map(|_| Mutex::new(None)).collect();
        // Servers an earlier program found dead stay skipped as long as
        // they would have in it.
        let remembered = |list: &[Endpoint]| -> Vec<AtomicU64> {
            let left = match &settings.remember {
                Some(file) => crate::unreachable::load(file, list),
                None => vec![Duration::ZERO; list.len()],
            };
            left.iter()
                .map(|d| AtomicU64::new(d.as_millis() as u64))
                .collect()
        };
        let cooldown = remembered(&endpoints);
        let entry_cooldown = remembered(&entries);
        Arc::new(Pool {
            endpoints,
            tunnels,
            entries,
            entry: Mutex::new(None),
            entry_cooldown,
            cooldown,
            started: Instant::now(),
            unresolvable: Default::default(),
            strategy,
            settings,
        })
    }

    pub fn endpoints(&self) -> &[Endpoint] {
        &self.endpoints
    }

    pub fn is_quantum_resistant(&self) -> bool {
        self.settings.quantum
    }

    /// Takes a running tunnel of `from` as this pool's multihop entry:
    /// `from`'s endpoints must be this pool's entries, in the same order.
    pub async fn adopt_entry(&self, from: &Pool) {
        for (index, slot) in from.tunnels.iter().enumerate() {
            if let Some(tunnel) = slot.lock().await.as_ref().filter(|t| !t.is_closed()) {
                *self.entry.lock().await = Some((index, tunnel.clone()));
                return;
            }
        }
    }

    /// Opens a TCP connection to `host:port` through the endpoint the strategy
    /// picks, moving on to another pick if that tunnel is down.
    #[cfg(feature = "tor")]
    pub async fn connect(&self, host: Host, port: u16) -> io::Result<Stream> {
        self.connect_via(host, port, "")
            .await
            .map(|(stream, _)| stream)
    }

    /// Like [`Pool::connect`], also returning the endpoint's index.
    /// `isolation` is passed on to the strategy (see
    /// [`Selection::isolation`]).
    pub async fn connect_via(
        &self,
        host: Host,
        port: u16,
        isolation: &str,
    ) -> io::Result<(Stream, usize)> {
        let host_str = match &host {
            Host::Ip(ip) => ip.to_string(),
            Host::Name(name) | Host::PublicName(name) => name.clone(),
        };
        // Out of a VPN endpoint, a name is looked up by the VPN's resolver:
        // never an onion address.
        crate::onion::check(&host_str)?;
        if self.unresolvable(&host_str) {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("{host_str}: no such host (looked up recently)"),
            ));
        }
        let mut last_error = String::new();
        let mut resolver_errors = 0;
        let attempts = self.settings.max_attempts.max(1);

        for attempt in 0..attempts {
            let index = self.pick(&host_str, port, attempt, isolation)?;
            let endpoint = &self.endpoints[index];

            let result = match self.tunnel(index).await {
                Ok(tunnel) => {
                    match self
                        .connect_checked(&tunnel, host.clone(), port, &host_str)
                        .await
                    {
                        Some(result) => result,
                        // A timeout alone doesn't say whose fault it is: ask the
                        // tunnel whether it's still passing traffic.
                        None => {
                            let secs = self.settings.connect_timeout.as_secs();
                            if tokio::time::timeout(PROBE_TIMEOUT, tunnel.probe())
                                .await
                                .unwrap_or(false)
                            {
                                Err(ConnectError::Target(io::Error::new(
                                    io::ErrorKind::TimedOut,
                                    format!(
                                        "{host_str}:{port} did not respond within {secs}s \
                                         (the VPN tunnel itself is working)"
                                    ),
                                )))
                            } else {
                                Err(ConnectError::Tunnel(format!(
                                    "connecting timed out after {secs}s and the tunnel \
                                     isn't passing traffic"
                                )))
                            }
                        }
                    }
                }
                // No entry server works: every exit would fail the same
                // way, and none of them is to blame.
                Err(e) if e.starts_with(ENTRY_FAILED) => {
                    return Err(io::Error::new(io::ErrorKind::ConnectionRefused, e));
                }
                Err(e) => Err(ConnectError::Tunnel(e)),
            };

            match result {
                Ok(stream) => {
                    tracing::debug!(
                        "{host_str}:{port} via {} ({})",
                        endpoint.name,
                        endpoint.provider
                    );
                    self.strategy
                        .report(&self.endpoints, index, Outcome::Connected);
                    return Ok((stream, index));
                }
                // The destination's problem: no other endpoint will do better.
                Err(ConnectError::Target(e)) => {
                    tracing::debug!(endpoint = %endpoint.name, "{e}");
                    self.strategy
                        .report(&self.endpoints, index, Outcome::TargetFailed);
                    if e.kind() == io::ErrorKind::NotFound {
                        self.remember_unresolvable(&host_str);
                    }
                    return Err(e);
                }
                // Could be the resolver behind this endpoint or the name's own
                // DNS: one other endpoint gets a try before blaming the name.
                Err(ConnectError::Resolver(e)) => {
                    tracing::debug!(endpoint = %endpoint.name, "{e}");
                    self.strategy
                        .report(&self.endpoints, index, Outcome::TargetFailed);
                    resolver_errors += 1;
                    if resolver_errors >= 2 || attempt + 1 == attempts {
                        return Err(io::Error::new(
                            io::ErrorKind::NotFound,
                            format!("{e} (through {resolver_errors} VPN endpoints)"),
                        ));
                    }
                }
                // The VPN's problem: try another endpoint, and skip this one
                // for a while.
                Err(ConnectError::Tunnel(e)) => {
                    tracing::warn!(endpoint = %endpoint.name, error = %e, "VPN endpoint failed");
                    if e.starts_with(NO_HANDSHAKE) {
                        self.cool_down_server(index);
                    } else {
                        self.cool_down(index);
                    }
                    self.strategy
                        .report(&self.endpoints, index, Outcome::TunnelFailed);
                    last_error = format!("{}: {e}", endpoint.name);
                }
            }
        }

        Err(io::Error::new(
            io::ErrorKind::NotConnected,
            format!("no working VPN tunnel after {attempts} endpoints (last: {last_error})"),
        ))
    }

    /// Starts the tunnel the strategy would pick for `host:port` under
    /// `isolation` (see [`crate::Connector::prepare`]); a failed one is
    /// cooled down as a connection's would be.
    pub async fn prepare(&self, host: &str, port: u16, isolation: &str) {
        let Ok(index) = self.pick(host, port, 0, isolation) else {
            return;
        };
        if let Err(e) = self.tunnel(index).await {
            tracing::debug!(endpoint = %self.endpoints[index].name, "preparing: {e}");
            if e.starts_with(NO_HANDSHAKE) {
                self.cool_down_server(index);
            } else if !e.starts_with(ENTRY_FAILED) {
                self.cool_down(index);
            }
            self.strategy
                .report(&self.endpoints, index, Outcome::TunnelFailed);
        }
    }

    /// Connects through `tunnel`, within the connect timeout (`None` once
    /// it runs out). A connection that is slow to come up doesn't wait the
    /// whole timeout on a dead tunnel: after [`early_check`] the tunnel is
    /// probed, while the connection keeps trying, and if the probe gets no
    /// answer it's the tunnel's fault at once, so another endpoint gets a
    /// try in seconds rather than after the full timeout.
    async fn connect_checked(
        &self,
        tunnel: &Tunnel,
        host: Host,
        port: u16,
        host_str: &str,
    ) -> Option<Result<Stream, ConnectError>> {
        let total = self.settings.connect_timeout;
        let connecting = tokio::time::timeout(total, tunnel.connect(host, port));
        tokio::pin!(connecting);
        let check = early_check(total);
        tokio::select! {
            biased;
            r = &mut connecting => return r.ok(),
            () = tokio::time::sleep(check) => {}
        }
        let probing = tokio::time::timeout(check, tunnel.probe());
        tokio::pin!(probing);
        tokio::select! {
            biased;
            r = &mut connecting => return r.ok(),
            alive = &mut probing => {
                if !alive.unwrap_or(false) {
                    return Some(Err(ConnectError::Tunnel(format!(
                        "connecting to {host_str}:{port} stalled for {}s and the tunnel \
                         isn't passing traffic",
                        check.as_secs()
                    ))));
                }
            }
        }
        // The tunnel works: the destination is slow; give it the rest.
        connecting.await.ok()
    }

    /// Asks the strategy for an endpoint, asking again (a bounded number of
    /// times) while it picks ones that recently failed.
    fn pick(&self, host: &str, port: u16, attempt: usize, isolation: &str) -> io::Result<usize> {
        let mut index = 0;
        for i in 0..32 {
            index = self.strategy.select(&Selection {
                endpoints: &self.endpoints,
                host,
                port,
                // Asked again, it's as for another try: a strategy that
                // keeps a site on one endpoint (`Sticky`) would otherwise
                // pick the same, cooling one (one at the same server as a
                // route that failed) every time.
                attempt: if i == 0 { attempt } else { attempt.max(1) },
                isolation,
            });
            if index >= self.endpoints.len() {
                return Err(io::Error::other(format!(
                    "strategy chose endpoint {index}, but there are only {}",
                    self.endpoints.len()
                )));
            }
            if !self.cooling(index) {
                break;
            }
        }
        // If the strategy insists (e.g. a fixed choice), let it have its way.
        Ok(index)
    }

    fn unresolvable(&self, host: &str) -> bool {
        let mut names = self.unresolvable.lock().unwrap();
        match names.get(host) {
            Some(at) if at.elapsed() < UNRESOLVABLE_TTL => true,
            Some(_) => {
                names.remove(host);
                false
            }
            None => false,
        }
    }

    fn remember_unresolvable(&self, host: &str) {
        let mut names = self.unresolvable.lock().unwrap();
        if names.len() >= 10_000 {
            names.retain(|_, at| at.elapsed() < UNRESOLVABLE_TTL);
        }
        names.insert(host.to_string(), Instant::now());
    }

    fn now_ms(&self) -> u64 {
        self.started.elapsed().as_millis() as u64
    }

    fn cooling(&self, index: usize) -> bool {
        self.cooldown[index].load(Ordering::Relaxed) > self.now_ms()
    }

    fn cool_down(&self, index: usize) {
        let until = self.now_ms() + self.settings.cooldown.as_millis() as u64;
        self.cooldown[index].store(until, Ordering::Relaxed);
        if let Some(file) = &self.settings.remember {
            crate::unreachable::remember(file, &self.endpoints[index], self.settings.cooldown);
        }
    }

    /// Skips, for a while, every endpoint at the same server address as
    /// `index`: one that gave no handshake reply. A provider's multihop
    /// routes all start at their entry server's address, and when it's
    /// down, trying its other routes one by one costs a handshake timeout
    /// each.
    fn cool_down_server(&self, index: usize) {
        let ip = self.endpoints[index].wireguard.server.ip();
        for (i, e) in self.endpoints.iter().enumerate() {
            if e.wireguard.server.ip() == ip {
                self.cool_down(i);
            }
        }
    }

    /// The running tunnel for an endpoint, starting it if needed. Concurrent
    /// callers for the same endpoint share one start.
    async fn tunnel(&self, index: usize) -> Result<Tunnel, String> {
        let mut slot = self.tunnels[index].lock().await;
        if let Some(tunnel) = slot.as_ref().filter(|t| !t.is_closed()) {
            return Ok(tunnel.clone());
        }
        *slot = None;
        let endpoint = &self.endpoints[index];
        let tunnel = if self.entries.is_empty() {
            tracing::debug!(endpoint = %endpoint.name, "starting tunnel");
            Tunnel::start(
                &endpoint.wireguard,
                self.settings.handshake_timeout,
                self.settings.bypass.as_ref(),
                self.settings.quantum,
            )
            .await?
        } else {
            let (entry_index, entry) = self.entry_tunnel().await?;
            let outer = &self.entries[entry_index];
            tracing::debug!(endpoint = %endpoint.name, entry = %outer.name, "starting tunnel");
            let mut wg = endpoint.wireguard.clone();
            wg.mtu = wg
                .mtu
                .min(outer.wireguard.mtu.saturating_sub(WIREGUARD_OVERHEAD));
            wg.keepalive.get_or_insert(MULTIHOP_KEEPALIVE);
            Tunnel::start_via(
                &wg,
                self.settings.handshake_timeout,
                &entry,
                self.settings.quantum,
            )
            .await
            .map_err(|e| format!("{e} (via entry {})", outer.name))?
        };
        *slot = Some(tunnel.clone());
        Ok(tunnel)
    }

    /// The running entry tunnel, starting one if needed: a few entry
    /// servers are tried, from a random one on.
    async fn entry_tunnel(&self) -> Result<(usize, Tunnel), String> {
        let mut slot = self.entry.lock().await;
        if let Some((index, tunnel)) = slot.as_ref().filter(|(_, t)| !t.is_closed()) {
            return Ok((*index, tunnel.clone()));
        }
        *slot = None;
        let start = rand::random_range(0..self.entries.len());
        let mut last_error = String::new();
        let now = self.now_ms();
        // Those not cooling down first, then the rest.
        let mut order: Vec<usize> = (0..self.entries.len())
            .map(|i| (start + i) % self.entries.len())
            .collect();
        order.sort_by_key(|&i| self.entry_cooldown[i].load(Ordering::Relaxed) > now);
        for &index in order.iter().take(ENTRY_ATTEMPTS) {
            let entry = &self.entries[index];
            tracing::debug!(entry = %entry.name, "starting entry tunnel");
            let mut wg = entry.wireguard.clone();
            wg.keepalive.get_or_insert(MULTIHOP_KEEPALIVE);
            match Tunnel::start(
                &wg,
                self.settings.handshake_timeout,
                self.settings.bypass.as_ref(),
                self.settings.quantum,
            )
            .await
            {
                Ok(tunnel) => {
                    *slot = Some((index, tunnel.clone()));
                    return Ok((index, tunnel));
                }
                Err(e) => {
                    tracing::warn!(entry = %entry.name, error = %e, "entry server failed");
                    let until = self.now_ms() + self.settings.cooldown.as_millis() as u64;
                    self.entry_cooldown[index].store(until, Ordering::Relaxed);
                    if let Some(file) = &self.settings.remember {
                        crate::unreachable::remember(file, entry, self.settings.cooldown);
                    }
                    last_error = format!("{ENTRY_FAILED}{}: {e}", entry.name);
                }
            }
        }
        Err(last_error)
    }
}
