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

pub(crate) struct Settings {
    pub handshake_timeout: Duration,
    pub connect_timeout: Duration,
    pub max_attempts: usize,
    /// How long an endpoint whose tunnel failed is skipped.
    pub cooldown: Duration,
    /// Linux `SO_MARK` for the tunnels' UDP sockets, so policy routing can
    /// keep them off a system-wide VPN route.
    pub socket_mark: Option<u32>,
}

pub(crate) struct Pool {
    endpoints: Vec<Endpoint>,
    tunnels: Vec<Mutex<Option<Tunnel>>>,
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
        strategy: Box<dyn Strategy>,
        settings: Settings,
    ) -> Arc<Pool> {
        let tunnels = endpoints.iter().map(|_| Mutex::new(None)).collect();
        let cooldown = endpoints.iter().map(|_| AtomicU64::new(0)).collect();
        Arc::new(Pool {
            endpoints,
            tunnels,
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

    /// Opens a TCP connection to `host:port` through the endpoint the strategy
    /// picks, moving on to another pick if that tunnel is down.
    pub async fn connect(&self, host: Host, port: u16) -> io::Result<Stream> {
        self.connect_via(host, port).await.map(|(stream, _)| stream)
    }

    /// Like [`Pool::connect`], also returning the endpoint's index.
    pub async fn connect_via(&self, host: Host, port: u16) -> io::Result<(Stream, usize)> {
        let host_str = match &host {
            Host::Ip(ip) => ip.to_string(),
            Host::Name(name) => name.clone(),
        };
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
            let index = self.pick(&host_str, port, attempt)?;
            let endpoint = &self.endpoints[index];

            let result = match self.tunnel(index).await {
                Ok(tunnel) => {
                    match tokio::time::timeout(
                        self.settings.connect_timeout,
                        tunnel.connect(host.clone(), port),
                    )
                    .await
                    {
                        Ok(result) => result,
                        // A timeout alone doesn't say whose fault it is: ask the
                        // tunnel whether it's still passing traffic.
                        Err(_) => {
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
                    self.cool_down(index);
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

    /// Asks the strategy for an endpoint, asking again (a bounded number of
    /// times) while it picks ones that recently failed.
    fn pick(&self, host: &str, port: u16, attempt: usize) -> io::Result<usize> {
        let mut index = 0;
        for _ in 0..32 {
            index = self.strategy.select(&Selection {
                endpoints: &self.endpoints,
                host,
                port,
                attempt,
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
        tracing::debug!(endpoint = %endpoint.name, "starting tunnel");
        let tunnel = Tunnel::start(
            &endpoint.wireguard,
            self.settings.handshake_timeout,
            self.settings.socket_mark,
        )
        .await?;
        *slot = Some(tunnel.clone());
        Ok(tunnel)
    }
}
