//! The simulated world: a relay, VPN exits, people's machines, the clock,
//! faults, and the seed runner.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::{Duration, UNIX_EPOCH};

use cloak_send::net::Io;
use cloak_send::sim::{Dial, Dialing};
use cloak_send::{Link, RelayUrl, Route};
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::wire::{Log, Tee, sim_now};

/// When every simulation starts: 2026-12-17 22:00 UTC, two hours before a
/// change of day (mailbox and channel names change at midnight UTC).
pub const START: u64 = 1_797_544_800;
/// The relay's address in the simulation.
pub const RELAY: &str = "relay";
pub const RELAY_PORT: u16 = 4000;
const EXIT_PORT: u16 = 9000;

/// How a machine reaches the relay.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Via {
    /// Through the VPN: one of the exits, picked by isolation key.
    Vpn,
    /// Over Tor (modelled the same way, through the exits).
    Tor,
    /// Directly from home: only where a scenario opts in.
    Direct,
}

/// A connection a machine asked for, as its route saw it.
#[derive(Debug, Clone)]
pub struct DialRec {
    pub home: String,
    pub route: &'static str,
    pub isolation: String,
}

/// A connection through an exit: from where, its isolation key, and the
/// exit's own address towards the relay.
#[derive(Debug, Clone)]
pub struct ExitRec {
    pub isolation: String,
    pub upstream: Option<SocketAddr>,
}

/// Everything recorded in a run.
#[derive(Default)]
pub struct Obs {
    pub relay_conns: Vec<Log>,
    pub exits: Vec<ExitRec>,
    pub dials: Vec<DialRec>,
    /// When the relay (re)started.
    pub relay_starts: Vec<Duration>,
    /// Homes that opted in to direct connections.
    pub direct_ok: Vec<String>,
    /// Plaintext that must never reach the relay: (what, bytes).
    pub markers: Vec<(String, Vec<u8>)>,
    /// Secrets that must never leave a machine: (what, bytes).
    pub secrets: Vec<(String, Vec<u8>)>,
    /// A trace of what happened, for the determinism check.
    pub trace: Vec<String>,
    /// Each relay start's state, to look into at the end.
    pub probes: Vec<cloak_send::relay::Probe>,
    /// Everything the relay logged, at every level.
    pub relay_log: Vec<String>,
    /// The relay's storage limit.
    pub storage_max: u64,
}

pub type Shared = Arc<Mutex<Obs>>;

pub fn note(obs: &Shared, line: impl Into<String>) {
    let line = format!("{:?} {}", sim_now(), line.into());
    obs.lock().unwrap().trace.push(line);
}

/// A route through the exits (VPN or Tor).
struct Tunnel {
    home: String,
    name: &'static str,
    exits: Vec<String>,
    obs: Shared,
    /// How long a tunnel to an exit takes to come up, the first time
    /// it's used (the [`Run::tunnels`] model).
    setup: Duration,
    /// Starting tunnels ahead (`Dial::prepare`) does that.
    prepared: bool,
    /// When each exit's tunnel is (or was) up.
    up: Arc<Mutex<BTreeMap<String, tokio::time::Instant>>>,
}

impl Tunnel {
    /// When the tunnel to `exit` is up: it starts now if it hasn't yet.
    fn up(&self, exit: &str) -> tokio::time::Instant {
        *self
            .up
            .lock()
            .unwrap()
            .entry(exit.to_string())
            .or_insert_with(|| tokio::time::Instant::now() + self.setup)
    }
}

/// A stable pick of exit for an isolation key, as a VPN pool keeps one
/// endpoint per key.
fn pick(isolation: &str, n: usize) -> usize {
    let mut h: u64 = 0xcbf29ce484222325;
    for b in isolation.bytes() {
        h ^= b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    (h % n as u64) as usize
}

impl Dial for Tunnel {
    fn name(&self) -> &'static str {
        self.name
    }

    fn dial(&self, host: &str, port: u16, isolation: &str) -> Dialing {
        let exit = self.exits[pick(isolation, self.exits.len())].clone();
        let up = self.up(&exit);
        let header = format!("{host} {port} {isolation}\n");
        let (obs, home, name, isolation) = (
            self.obs.clone(),
            self.home.clone(),
            self.name,
            isolation.to_string(),
        );
        Box::pin(async move {
            tokio::time::sleep_until(up).await;
            let r = async {
                let mut s = tokio::time::timeout(
                    Duration::from_secs(10),
                    turmoil::net::TcpStream::connect((exit.as_str(), EXIT_PORT)),
                )
                .await
                .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "tunnel down"))??;
                s.write_all(header.as_bytes()).await?;
                Ok::<_, std::io::Error>(s)
            }
            .await;
            obs.lock().unwrap().dials.push(DialRec {
                home,
                route: name,
                isolation,
            });
            Ok(Box::pin(r?) as Pin<Box<dyn Io>>)
        })
    }

    fn prepare(
        &self,
        _host: &str,
        _port: u16,
        isolation: &str,
    ) -> Pin<Box<dyn std::future::Future<Output = ()> + Send>> {
        if !self.prepared {
            return Box::pin(async {});
        }
        let up = self.up(&self.exits[pick(isolation, self.exits.len())]);
        Box::pin(tokio::time::sleep_until(up))
    }
}

/// How a run models the VPN's tunnels (see [`Run::tunnels`]).
#[derive(Clone, Copy, Debug)]
pub struct Tunnels {
    /// How long one takes to come up, the first time it's used.
    pub setup: Duration,
    /// Whether starting them ahead (`Dial::prepare`) does that; false
    /// models cloak before it could.
    pub prepared: bool,
}

/// `Route::Direct` in the simulation: from whichever machine asks.
struct Direct {
    obs: Shared,
}

impl Dial for Direct {
    fn name(&self) -> &'static str {
        "direct"
    }

    fn dial(&self, host: &str, port: u16, isolation: &str) -> Dialing {
        let (obs, host, isolation) = (self.obs.clone(), host.to_string(), isolation.to_string());
        let home = HOME.with(|h| h.borrow().clone());
        Box::pin(async move {
            let r = tokio::time::timeout(
                Duration::from_secs(10),
                turmoil::net::TcpStream::connect((host.as_str(), port)),
            )
            .await
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "no answer"))
            .and_then(|r| r);
            let home = r
                .as_ref()
                .ok()
                .and_then(|s| s.local_addr().ok())
                .and_then(|a| turmoil::reverse_lookup(a.ip()))
                .or(home)
                .unwrap_or_else(|| "an unknown machine".into());
            obs.lock().unwrap().dials.push(DialRec {
                home,
                route: "direct",
                isolation,
            });
            Ok(Box::pin(r?) as Pin<Box<dyn Io>>)
        })
    }
}

thread_local! {
    /// The machine whose software is running right now (see [`Homed`]).
    static HOME: std::cell::RefCell<Option<String>> = const { std::cell::RefCell::new(None) };
}

/// A machine's software, which says whose it is while it runs: so a
/// direct connection that fails can still be put down to its machine.
pub struct Homed<F> {
    home: String,
    inner: Pin<Box<F>>,
}

pub fn homed<F: std::future::Future>(home: &str, inner: F) -> Homed<F> {
    Homed {
        home: home.to_string(),
        inner: Box::pin(inner),
    }
}

impl<F: std::future::Future> std::future::Future for Homed<F> {
    type Output = F::Output;

    fn poll(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<F::Output> {
        let home = self.home.clone();
        HOME.with(|h| *h.borrow_mut() = Some(home));
        let r = self.inner.as_mut().poll(cx);
        HOME.with(|h| *h.borrow_mut() = None);
        r
    }
}

/// Network conditions for a run.
pub struct Net {
    pub latency: (Duration, Duration),
    pub exits: usize,
    /// How far the simulation moves at each step.
    pub tick: Duration,
}

/// A run: the simulation, what it records, and the plan's own randomness
/// (separate from cloak-send's, which the seed also fixes).
pub struct Run {
    pub seed: u64,
    pub rng: StdRng,
    pub obs: Shared,
    pub sim: turmoil::Sim<'static>,
    pub dir: PathBuf,
    pub exits: Vec<String>,
    /// How tunnels are modelled (default: up at once, as before this
    /// model).
    pub tunnels: Tunnels,
    _guard: Guard,
    _log: tracing::subscriber::DefaultGuard,
}

/// cloak-send's warnings, into the run's trace.
#[derive(Clone)]
struct LogWriter(Shared);

impl std::io::Write for LogWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let line = String::from_utf8_lossy(buf).trim_end().to_string();
        note(&self.0, format!("log: {line}"));
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// The relay's log, every level, into its own list.
#[derive(Clone)]
struct RelayLogWriter(Shared);

impl std::io::Write for RelayLogWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let line = String::from_utf8_lossy(buf).trim_end().to_string();
        self.0.lock().unwrap().relay_log.push(line);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Puts the real clock and randomness back when a run ends.
struct Guard;

impl Drop for Guard {
    fn drop(&mut self) {
        cloak_send::sim::uninstall();
    }
}

thread_local! {
    /// Where the last run's trace was written.
    static LAST_TRACE: std::cell::RefCell<Option<PathBuf>> = const { std::cell::RefCell::new(None) };
}

impl Drop for Run {
    /// Writes the trace next to the run's files (kept if it failed, see
    /// [`seeds`]).
    fn drop(&mut self) {
        let path = self.dir.join("trace.txt");
        let trace = format!(
            "seed {}\n{}",
            self.seed,
            self.obs.lock().unwrap().trace.join("\n")
        );
        if std::fs::write(&path, trace).is_ok() {
            LAST_TRACE.with(|t| *t.borrow_mut() = Some(path));
        }
    }
}

impl Run {
    pub fn new(scenario: &str, seed: u64, net: Net, length: Duration) -> Run {
        let obs: Shared = Arc::default();
        let mut rng = StdRng::seed_from_u64(seed ^ 0x05ee_d0fc_10a4);
        let sim = turmoil::Builder::new()
            .rng_seed(seed)
            .epoch(UNIX_EPOCH + Duration::from_secs(START))
            .simulation_duration(length)
            .tick_duration(net.tick)
            .min_message_latency(net.latency.0)
            .max_message_latency(net.latency.1)
            .build();
        cloak_send::sim::install(cloak_send::sim::Sim {
            clock: Box::new(|| turmoil::since_epoch().unwrap_or(Duration::from_secs(START))),
            seed: rng.random(),
            direct: Some(Arc::new(Direct { obs: obs.clone() })),
        });
        let dir = std::env::temp_dir().join(format!(
            "cloak-sim-{}-{scenario}-{seed}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        use tracing_subscriber::Layer;
        use tracing_subscriber::layer::SubscriberExt;
        let writer = LogWriter(obs.clone());
        let relay_writer = RelayLogWriter(obs.clone());
        let log = tracing_subscriber::registry()
            .with(
                tracing_subscriber::fmt::layer()
                    .without_time()
                    .with_ansi(false)
                    .with_writer(move || writer.clone())
                    .with_filter(tracing_subscriber::filter::LevelFilter::WARN),
            )
            .with(
                tracing_subscriber::fmt::layer()
                    .without_time()
                    .with_ansi(false)
                    .with_writer(move || relay_writer.clone())
                    .with_filter(
                        tracing_subscriber::filter::Targets::new()
                            .with_target("cloak_send::relay", tracing::Level::DEBUG),
                    ),
            );
        let mut run = Run {
            _log: tracing::subscriber::set_default(log),
            seed,
            rng,
            obs,
            sim,
            dir,
            exits: Vec::new(),
            tunnels: Tunnels {
                setup: Duration::ZERO,
                prepared: true,
            },
            _guard: Guard,
        };
        for i in 0..net.exits {
            run.exit(&format!("exit{i}"));
        }
        run
    }

    /// The relay, keeping at most `storage_max` bytes in mailboxes.
    pub fn relay(&mut self, storage_max: u64) {
        self.obs.lock().unwrap().storage_max = storage_max;
        let obs = self.obs.clone();
        self.sim.host(RELAY, move || {
            let obs = obs.clone();
            async move {
                obs.lock().unwrap().relay_starts.push(sim_now());
                let listener = turmoil::net::TcpListener::bind(("0.0.0.0", RELAY_PORT)).await?;
                let next = || async {
                    let (stream, peer) = listener.accept().await?;
                    let (tee, log) = Tee::new(stream, peer);
                    obs.lock().unwrap().relay_conns.push(log);
                    Ok((Box::pin(tee) as Pin<Box<dyn Io>>, peer))
                };
                let seen = |p| obs.lock().unwrap().probes.push(p);
                cloak_send::relay::serve_probed(next, storage_max, seen).await?;
                Ok(())
            }
        });
    }

    /// A VPN exit (or Tor guard): passes connections on to where their
    /// first line says, noting each one's isolation key.
    fn exit(&mut self, name: &str) {
        let obs = self.obs.clone();
        self.sim.host(name, move || {
            let obs = obs.clone();
            async move {
                let listener = turmoil::net::TcpListener::bind(("0.0.0.0", EXIT_PORT)).await?;
                loop {
                    let (mut s, _) = listener.accept().await?;
                    let obs = obs.clone();
                    tokio::spawn(async move {
                        let mut line = Vec::new();
                        let mut b = [0u8; 1];
                        while s.read_exact(&mut b).await.is_ok() && b[0] != b'\n' {
                            line.push(b[0]);
                        }
                        let line = String::from_utf8_lossy(&line).into_owned();
                        let mut parts = line.splitn(3, ' ');
                        let host = parts.next().unwrap_or("").to_string();
                        let port: u16 = parts.next().and_then(|p| p.parse().ok()).unwrap_or(0);
                        let isolation = parts.next().unwrap_or("").to_string();
                        let up = tokio::time::timeout(
                            Duration::from_secs(10),
                            turmoil::net::TcpStream::connect((host.as_str(), port)),
                        )
                        .await
                        .ok()
                        .and_then(|r| r.ok());
                        obs.lock().unwrap().exits.push(ExitRec {
                            isolation,
                            upstream: up.as_ref().and_then(|u| u.local_addr().ok()),
                        });
                        if let Some(mut up) = up {
                            let _ = tokio::io::copy_bidirectional(&mut s, &mut up).await;
                        }
                    });
                }
            }
        });
        self.exits.push(name.to_string());
    }

    /// How `home` reaches the relay.
    pub fn link(&self, home: &str, via: Via) -> Link {
        let relay = RelayUrl::parse(&format!("ws://{RELAY}:{RELAY_PORT}")).unwrap();
        let route = match via {
            Via::Direct => {
                self.obs.lock().unwrap().direct_ok.push(home.to_string());
                Route::Direct
            }
            Via::Vpn | Via::Tor => Route::Sim(Arc::new(Tunnel {
                home: home.to_string(),
                name: if via == Via::Vpn { "vpn" } else { "tor" },
                exits: self.exits.clone(),
                obs: self.obs.clone(),
                setup: self.tunnels.setup,
                // As `Connector::prepare`: over Tor, nothing.
                prepared: self.tunnels.prepared && via == Via::Vpn,
                up: Arc::default(),
            })),
        };
        Link::new(relay, route)
    }

    /// A folder for one machine's state.
    pub fn home_dir(&self, name: &str) -> PathBuf {
        let d = self.dir.join(name);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    /// Runs until the clients finish, applying `faults` (sorted by time)
    /// as their times come.
    pub fn run(&mut self, mut faults: Vec<(Duration, Fault)>) -> Result<(), String> {
        faults.sort_by_key(|(t, _)| *t);
        let mut faults = std::collections::VecDeque::from(faults);
        loop {
            while faults
                .front()
                .is_some_and(|(t, _)| *t <= self.sim.elapsed())
            {
                let (_, f) = faults.pop_front().unwrap();
                self.apply(f);
            }
            match self.sim.step() {
                Ok(true) => break,
                Ok(false) => {}
                Err(e) => return Err(format!("the simulation failed: {e}")),
            }
        }
        // Whatever was cut off is healed for good.
        Ok(())
    }

    fn apply(&mut self, f: Fault) {
        let line = format!("{:?} fault {f:?}", self.sim.elapsed());
        self.obs.lock().unwrap().trace.push(line);
        match f {
            Fault::Partition(a, b) => self.sim.partition(a.as_str(), b.as_str()),
            Fault::Repair(a, b) => self.sim.repair(a.as_str(), b.as_str()),
            Fault::Hold(a, b) => self.sim.hold(a.as_str(), b.as_str()),
            Fault::Release(a, b) => self.sim.release(a.as_str(), b.as_str()),
            Fault::Bounce(h) => self.sim.bounce(h.as_str()),
            Fault::Crash(h) => self.sim.crash(h.as_str()),
        }
    }

    /// The run's trace and what crossed the wire, by size and time only
    /// (keys from outside cloak-send's randomness differ between runs).
    pub fn digest(&self) -> String {
        use std::hash::{Hash, Hasher};
        let obs = self.obs.lock().unwrap();
        let mut h = std::collections::hash_map::DefaultHasher::new();
        obs.trace.hash(&mut h);
        for c in &obs.relay_conns {
            let c = c.lock().unwrap();
            c.opened.hash(&mut h);
            for (t, b) in &c.read {
                (t, b.len()).hash(&mut h);
            }
        }
        format!("{:016x}", h.finish())
    }
}

/// Something that goes wrong.
#[derive(Debug, Clone)]
pub enum Fault {
    /// Nothing gets through between two hosts until repaired.
    Partition(String, String),
    Repair(String, String),
    /// Held back (and so reordered against other links) until released.
    Hold(String, String),
    Release(String, String),
    /// Restarted: a relay loses what it held in memory; a machine starts
    /// again from its files.
    Bounce(String),
    /// Stopped (until bounced).
    Crash(String),
}

/// Random faults over `span`, each up to `longest`, among `hosts` and the relay and exits: cuts
/// and holds between them, relay restarts (if `relay_restarts`), crashed
/// and restarted machines (from `crashable`).
pub fn random_faults(
    run: &mut Run,
    span: Duration,
    longest: Duration,
    hosts: &[&str],
    crashable: &[&str],
    relay_restarts: bool,
) -> Vec<(Duration, Fault)> {
    let mut out = Vec::new();
    let n = run.rng.random_range(0..8);
    let mut others: Vec<String> = run.exits.clone();
    others.push(RELAY.into());
    for _ in 0..n {
        let at = Duration::from_millis(run.rng.random_range(0..span.as_millis() as u64));
        let len = Duration::from_millis(run.rng.random_range(500..longest.as_millis() as u64));
        let a = hosts[run.rng.random_range(0..hosts.len())].to_string();
        let b = others[run.rng.random_range(0..others.len())].clone();
        match run.rng.random_range(0..4) {
            0 | 1 => {
                out.push((at, Fault::Partition(a.clone(), b.clone())));
                out.push((at + len, Fault::Repair(a, b)));
            }
            2 => {
                out.push((at, Fault::Hold(a.clone(), b.clone())));
                out.push((at + len.min(Duration::from_secs(20)), Fault::Release(a, b)));
            }
            _ if relay_restarts => out.push((at, Fault::Bounce(RELAY.into()))),
            _ if !crashable.is_empty() => {
                let h = crashable[run.rng.random_range(0..crashable.len())].to_string();
                out.push((at, Fault::Crash(h.clone())));
                out.push((at + len, Fault::Bounce(h)));
            }
            _ => {}
        }
    }
    out
}

/// Runs `scenario` for each seed: `CLOAK_SIM_SEED=n` for that one,
/// `CLOAK_SIM_SEEDS=n` for that many (from `CLOAK_SIM_SEED_BASE`, 0 by
/// default), else `default` of them. The first (a replayed seed too) is
/// run twice and must come out the same, digest for digest; with
/// `CLOAK_SIM_TWICE=1`, every one is. A failure says the seed and how to
/// replay it.
pub fn seeds(test: &str, default: u64, scenario: impl Fn(u64) -> Result<String, String>) {
    install_panic_counter();
    let env = |k: &str| {
        std::env::var(k)
            .ok()
            .and_then(|v| v.trim().parse::<u64>().ok())
    };
    let list: Vec<u64> = match env("CLOAK_SIM_SEED") {
        Some(s) => vec![s],
        None => {
            let base = env("CLOAK_SIM_SEED_BASE").unwrap_or(0);
            let n = env("CLOAK_SIM_SEEDS").unwrap_or(default);
            (base..base + n).collect()
        }
    };
    let every = env("CLOAK_SIM_TWICE").is_some_and(|n| n > 0);
    let mut failed = BTreeMap::new();
    for (i, &seed) in list.iter().enumerate() {
        let started = std::time::Instant::now();
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| scenario(seed)))
            .unwrap_or_else(|p| {
                Err(p
                    .downcast_ref::<String>()
                    .cloned()
                    .or_else(|| p.downcast_ref::<&str>().map(|s| s.to_string()))
                    .map(|s| format!("panic: {s}"))
                    .unwrap_or_else(|| "panic".into()))
            });
        let result = result.and_then(|digest| {
            // Without `--cfg tokio_unstable`, tokio's `select!` draws its
            // own random numbers, so two runs of a seed may differ in the
            // order of ready branches: replays then aren't step-for-step,
            // and a difference isn't a bug in the code under test.
            if (i == 0 || every) && cfg!(tokio_unstable) {
                // The same seed again: the same run.
                let again = scenario(seed)?;
                if again != digest {
                    return Err(format!(
                        "determinism: seed {seed} ran differently twice ({digest} vs {again})"
                    ));
                }
            }
            Ok(digest)
        });
        let panics = take_panics();
        // A failed run's files and trace are kept, to look into.
        if let Some(trace) = LAST_TRACE.with(|t| t.borrow_mut().take()) {
            if result.is_err() || panics > 0 {
                eprintln!(
                    "{test}: seed {seed}: files and trace in {}",
                    trace.display()
                );
            } else if let Some(dir) = trace.parent() {
                let _ = std::fs::remove_dir_all(dir);
            }
        }
        let result = match result {
            Ok(_) if panics > 0 => Err(format!("no_panics: {panics} task(s) panicked")),
            r => r,
        };
        match result {
            Ok(digest) => eprintln!("{test}: seed {seed} ok ({digest}, {:?})", started.elapsed()),
            Err(e) => {
                eprintln!(
                    "{test}: seed {seed} FAILED: {e}\n  replay: CLOAK_SIM_SEED={seed} \
                     RUSTFLAGS=\"--cfg tokio_unstable\" cargo test -p cloak-sim --test sim \
                     {test} -- --nocapture"
                );
                failed.insert(seed, e);
            }
        }
    }
    if !failed.is_empty() {
        let list: Vec<String> = failed
            .iter()
            .map(|(s, e)| format!("seed {s}: {e}"))
            .collect();
        panic!(
            "{test}: {} seed(s) failed:\n{}",
            failed.len(),
            list.join("\n")
        );
    }
}

thread_local! {
    static PANICS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// Counts panics on this thread (a simulation's tasks all run on it),
/// including those in spawned tasks, which tokio would otherwise swallow.
fn install_panic_counter() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        let default = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            PANICS.with(|p| p.set(p.get() + 1));
            default(info);
        }));
    });
}

fn take_panics() -> u64 {
    PANICS.with(|p| p.replace(0))
}
