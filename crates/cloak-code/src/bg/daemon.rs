//! The daemon (`cloak code daemon`, started on demand): it owns the
//! background sessions, so they keep running when the terminal that
//! started them closes.
//!
//! Each session runs in a host process of its own ([`super::host`]),
//! started with the environment, folder and arguments of the terminal
//! that asked; the daemon keeps what it showed (the transcript, in
//! memory only), its status, and the questions waiting, and passes
//! answers back. It listens only on a socket of yours
//! ([`super::transport`]), never on the network, never opens the vault,
//! and exits once it has had no session and no client for a while
//! (`CLOAK_CODE_DAEMON_IDLE`, in seconds: 60).

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::io::{AsyncBufReadExt, AsyncWrite, AsyncWriteExt, BufReader, Lines};
use tokio::sync::mpsc::{UnboundedSender, unbounded_channel};
use tokio::sync::{oneshot, watch};

use super::proto::{
    self, Event, FromHost, Info, Request, Response, Spec, State, Status, ToHost, VERSION,
};
use super::transport::{Listener, Stream};

/// How the daemon starts a session's host: this program (and the words
/// that run cloak-code in it, `code` inside `cloak`).
#[derive(Clone, Debug)]
pub struct Exe {
    /// The program.
    pub program: PathBuf,
    /// The words before cloak-code's own arguments.
    pub prefix: Vec<String>,
}

/// A session the daemon has.
struct Rec {
    info: Info,
    args: Vec<String>,
    cwd: PathBuf,
    events: Vec<Event>,
    /// The answer so far in this turn (for `last`).
    answer: String,
    to_host: Option<UnboundedSender<ToHost>>,
    kill: Option<oneshot::Sender<()>>,
    state: Option<State>,
    /// A release asked of the host already.
    releasing: bool,
    /// Its handover, once the host gave it.
    released: Option<Response>,
}

/// The daemon's sessions and clients.
pub struct Daemon {
    recs: Mutex<BTreeMap<String, Rec>>,
    changed: watch::Sender<u64>,
    clients: AtomicUsize,
    quiet_since: Mutex<Instant>,
    idle: Duration,
    exe: Exe,
}

/// How long the daemon waits, with nothing to do, before it exits.
pub fn idle_from_env() -> Duration {
    let secs = std::env::var("CLOAK_CODE_DAEMON_IDLE")
        .ok()
        .and_then(|s| s.trim().parse::<f64>().ok())
        .filter(|s| *s >= 0.0)
        .unwrap_or(60.0);
    Duration::from_secs_f64(secs)
}

fn now() -> u64 {
    crate::session::now()
}

/// Lines out to a client.
async fn write<W: AsyncWrite + Unpin>(w: &mut W, r: &Response) -> bool {
    w.write_all(proto::line(r).as_bytes()).await.is_ok() && w.flush().await.is_ok()
}

fn first_line(s: &str, n: usize) -> String {
    let l = s.trim().lines().next().unwrap_or("").trim();
    crate::tools::one_line(l, n)
}

impl Daemon {
    /// A daemon starting hosts with `exe`, exiting after `idle` with
    /// nothing to do.
    pub fn new(exe: Exe, idle: Duration) -> Arc<Daemon> {
        Arc::new(Daemon {
            recs: Mutex::new(BTreeMap::new()),
            changed: watch::channel(0).0,
            clients: AtomicUsize::new(0),
            quiet_since: Mutex::new(Instant::now()),
            idle,
            exe,
        })
    }

    fn touch(&self) {
        *self.quiet_since.lock().unwrap() = Instant::now();
        self.changed.send_modify(|g| *g += 1);
    }

    /// The sessions, newest first.
    pub fn list(&self) -> Vec<Info> {
        let mut v: Vec<Info> = self
            .recs
            .lock()
            .unwrap()
            .values()
            .map(|r| r.info.clone())
            .collect();
        v.sort_by(|a, b| b.started.cmp(&a.started).then(b.id.cmp(&a.id)));
        v
    }

    /// The key of the session `id` names. Err says why there's none.
    fn find(recs: &BTreeMap<String, Rec>, id: &str) -> Result<String, String> {
        if recs.contains_key(id) {
            return Ok(id.to_string());
        }
        let hits: Vec<&String> = recs
            .iter()
            .filter(|(_, r)| r.info.matches(id))
            .map(|(k, _)| k)
            .collect();
        match hits.as_slice() {
            [one] => Ok((*one).clone()),
            [] => Err(format!(
                "there's no background session {id} (`cloak code ps` lists them)"
            )),
            many => Err(format!(
                "{} background sessions start with {id}: give more of the id",
                many.len()
            )),
        }
    }

    /// Starts a session's host. Returns its id.
    pub fn start(self: &Arc<Self>, spec: Spec) -> Result<String, String> {
        // A saved session keeps the start of its own id; a new one's
        // saved id will start with this one (see `Spec::id`).
        let own = spec
            .resume
            .as_deref()
            .and_then(|r| r.get(..8))
            .filter(|p| p.bytes().all(|b| b.is_ascii_hexdigit()))
            .filter(|p| !self.recs.lock().unwrap().contains_key(*p))
            .map(str::to_ascii_lowercase);
        let id = loop {
            if let Some(o) = &own {
                break o.clone();
            }
            let id = format!("{:08x}", rand::random::<u32>());
            if !self.recs.lock().unwrap().contains_key(&id) {
                break id;
            }
        };
        let mut cmd = tokio::process::Command::new(&self.exe.program);
        cmd.args(&self.exe.prefix)
            .arg("--bg-host")
            .args(&spec.args)
            .current_dir(&spec.cwd)
            .env_clear()
            .envs(spec.env.iter().map(|(k, v)| (k, v)))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(false);
        #[cfg(windows)]
        {
            // No console window of its own.
            cmd.creation_flags(0x0800_0000);
        }
        let mut child = cmd
            .spawn()
            .map_err(|e| format!("couldn't start the session: {e}"))?;
        let pid = child.id();
        let mut stdin = child.stdin.take().ok_or("no stdin")?;
        let stdout = child.stdout.take().ok_or("no stdout")?;
        let title = spec
            .prompt
            .as_deref()
            .map(|p| first_line(p, 60))
            .unwrap_or_default();
        // The host gets what the command line can't carry; the
        // environment and arguments it has already.
        let first = Spec {
            args: Vec::new(),
            env: Vec::new(),
            id: id.clone(),
            ..spec.clone()
        };
        let (to_host, mut from_daemon) = unbounded_channel::<ToHost>();
        let (kill, killed) = oneshot::channel::<()>();
        self.recs.lock().unwrap().insert(
            id.clone(),
            Rec {
                info: Info {
                    id: id.clone(),
                    title,
                    cwd: spec.cwd.clone(),
                    status: Some(Status::Starting),
                    step: "starting".into(),
                    started: now(),
                    updated: now(),
                    pid,
                    ..Info::default()
                },
                args: spec.args.clone(),
                cwd: spec.cwd.clone(),
                events: Vec::new(),
                answer: String::new(),
                to_host: Some(to_host),
                kill: Some(kill),
                state: spec.state.clone(),
                releasing: false,
                released: None,
            },
        );
        self.touch();
        // To the host: the spec, then what the daemon says.
        tokio::spawn(async move {
            if stdin
                .write_all(proto::line(&first).as_bytes())
                .await
                .is_err()
            {
                return;
            }
            drop(first);
            while let Some(m) = from_daemon.recv().await {
                if stdin.write_all(proto::line(&m).as_bytes()).await.is_err()
                    || stdin.flush().await.is_err()
                {
                    break;
                }
            }
        });
        // From the host.
        let me = self.clone();
        let key = id.clone();
        let reader = tokio::spawn(async move {
            let mut lines = BufReader::new(stdout).lines();
            while let Ok(Some(l)) = lines.next_line().await {
                if let Ok(m) = proto::parse::<FromHost>(&l) {
                    me.on_host(&key, m);
                }
            }
        });
        // Its end.
        let me = self.clone();
        let key = id.clone();
        tokio::spawn(async move {
            let code = tokio::select! {
                s = child.wait() => s.ok().and_then(|s| s.code()),
                _ = killed => {
                    let _ = child.kill().await;
                    None
                }
            };
            let _ = reader.await;
            me.host_gone(&key, code);
        });
        Ok(id)
    }

    /// A message from session `key`'s host.
    fn on_host(&self, key: &str, m: FromHost) {
        {
            let mut recs = self.recs.lock().unwrap();
            let Some(r) = recs.get_mut(key) else {
                return;
            };
            let i = &mut r.info;
            i.updated = now();
            match m {
                FromHost::Ready {
                    session,
                    title,
                    provider,
                    model,
                    route,
                    direct,
                    offline,
                    ephemeral,
                    mode,
                    usage,
                } => {
                    i.session = Some(session);
                    if !title.is_empty() {
                        i.title = title;
                    }
                    i.provider = provider;
                    i.model = model;
                    i.route = route;
                    i.direct = direct;
                    i.offline = offline;
                    i.ephemeral = ephemeral;
                    i.mode = mode;
                    i.usage = usage;
                    i.status = Some(Status::Running);
                    i.step = "starting".into();
                }
                FromHost::Event { event, cost } => {
                    if cost.is_some() {
                        i.cost = cost;
                    }
                    match &event {
                        Event::User { text } => {
                            if i.title.is_empty() {
                                i.title = first_line(text, 60);
                            }
                            r.answer.clear();
                            i.step = "thinking".into();
                        }
                        Event::Text { text } => {
                            r.answer.push_str(text);
                            i.last = Some(first_line(&r.answer, 100));
                            i.step = "writing".into();
                        }
                        Event::Thinking { .. } => i.step = "thinking".into(),
                        Event::ToolStart { summary, .. } => {
                            r.answer.clear();
                            i.step = first_line(summary, 80);
                        }
                        Event::ToolDone { .. } => i.step = "thinking".into(),
                        Event::Asked { asked } => {
                            i.waiting.push(asked.clone());
                            i.status = Some(Status::Waiting);
                        }
                        Event::Answered { q, .. } => {
                            i.waiting.retain(|a| a.q() != *q);
                            if i.waiting.is_empty() && i.status == Some(Status::Waiting) {
                                i.status = Some(Status::Running);
                            }
                        }
                        Event::Usage { total } => i.usage = *total,
                        Event::Done { stop } => {
                            i.waiting.clear();
                            i.step = stop.replace('_', " ");
                        }
                        Event::Error { text } => i.error = Some(first_line(text, 200)),
                        _ => {}
                    }
                    // Streamed text as one event, not thousands.
                    match (r.events.last_mut(), event) {
                        (Some(Event::Text { text: a }), Event::Text { text: b }) => a.push_str(&b),
                        (Some(Event::Thinking { text: a }), Event::Thinking { text: b }) => {
                            a.push_str(&b)
                        }
                        (_, e) => r.events.push(e),
                    }
                }
                FromHost::Idle => {
                    i.status = Some(Status::Idle);
                    i.waiting.clear();
                }
                FromHost::Released {
                    session,
                    adopt,
                    state,
                } => {
                    r.released = Some(Response::Handover {
                        args: r.args.clone(),
                        cwd: r.cwd.clone(),
                        session,
                        adopt,
                        state,
                    });
                }
                FromHost::Ended {
                    stopped,
                    error,
                    state,
                } => {
                    i.waiting.clear();
                    if state.is_some() {
                        r.state = state;
                    }
                    i.status = Some(if error.is_some() {
                        Status::Failed
                    } else if stopped {
                        Status::Stopped
                    } else {
                        Status::Done
                    });
                    if error.is_some() {
                        i.error = error;
                    }
                }
            }
        }
        self.touch();
    }

    /// Session `key`'s host ended (`code`: its exit code, if it had one).
    fn host_gone(&self, key: &str, code: Option<i32>) {
        {
            let mut recs = self.recs.lock().unwrap();
            let Some(r) = recs.get_mut(key) else {
                return;
            };
            r.to_host = None;
            r.kill = None;
            r.info.pid = None;
            r.info.waiting.clear();
            if r.info.status().live() && r.released.is_none() {
                r.info.status = Some(Status::Failed);
                if r.info.error.is_none() {
                    r.info.error = Some(match code {
                        Some(c) => format!("its process ended (exit code {c})"),
                        None => "its process was stopped".into(),
                    });
                }
            }
            // An ephemeral session leaves nothing behind once it's gone.
            if r.info.ephemeral && r.released.is_none() {
                r.events.clear();
                r.answer.clear();
                r.info.last = None;
            }
        }
        self.touch();
    }

    /// Sends `m` to session `id`'s host.
    pub fn tell(&self, id: &str, m: ToHost) -> Result<(), String> {
        let recs = self.recs.lock().unwrap();
        let key = Self::find(&recs, id)?;
        let r = &recs[&key];
        match &r.to_host {
            Some(tx) if r.info.status().live() => tx
                .send(m)
                .map_err(|_| "the session has just ended".to_string()),
            _ => Err(format!(
                "the session is {}: there's nothing to answer or stop",
                r.info.status().word()
            )),
        }
    }

    /// `kill`: stops a session (its host saves, then ends; after 5
    /// seconds it's ended anyway), or forgets a finished one.
    pub fn kill(self: &Arc<Self>, id: &str) -> Result<String, String> {
        let mut recs = self.recs.lock().unwrap();
        let key = Self::find(&recs, id)?;
        let r = recs.get_mut(&key).expect("found");
        if !r.info.status().live() {
            recs.remove(&key);
            drop(recs);
            self.touch();
            return Ok(format!("Removed {key} from the list."));
        }
        if let Some(tx) = &r.to_host {
            let _ = tx.send(ToHost::Stop);
        }
        r.info.step = "stopping".into();
        let me = self.clone();
        let k = key.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(5)).await;
            let kill = me
                .recs
                .lock()
                .unwrap()
                .get_mut(&k)
                .and_then(|r| r.kill.take());
            if let Some(kill) = kill {
                let _ = kill.send(());
            }
        });
        drop(recs);
        self.touch();
        Ok(format!("Stopping {key}."))
    }

    /// `attach`: waits until session `id`'s turn is over (the client
    /// gone meanwhile: None), then hands it over and forgets it.
    async fn release<R: tokio::io::AsyncBufRead + Unpin>(
        &self,
        id: &str,
        lines: &mut Lines<R>,
    ) -> Option<Response> {
        let mut rx = self.changed.subscribe();
        loop {
            {
                let mut recs = self.recs.lock().unwrap();
                let key = match Self::find(&recs, id) {
                    Ok(k) => k,
                    Err(message) => return Some(Response::Error { message }),
                };
                let r = recs.get_mut(&key).expect("found");
                if let Some(h) = r.released.take() {
                    recs.remove(&key);
                    drop(recs);
                    self.touch();
                    return Some(h);
                }
                match r.info.status() {
                    Status::Starting | Status::Running | Status::Waiting => {}
                    Status::Idle => {
                        if !r.releasing
                            && let Some(tx) = &r.to_host
                        {
                            r.releasing = true;
                            let _ = tx.send(ToHost::Release);
                        }
                    }
                    Status::Done | Status::Stopped
                        if !r.info.ephemeral && r.info.session.is_some() =>
                    {
                        let h = Response::Handover {
                            args: r.args.clone(),
                            cwd: r.cwd.clone(),
                            session: r.info.session.clone().unwrap_or_default(),
                            adopt: None,
                            state: r.state.clone().unwrap_or_default(),
                        };
                        recs.remove(&key);
                        drop(recs);
                        self.touch();
                        return Some(h);
                    }
                    s => {
                        let why =
                            r.info.error.clone().unwrap_or_else(|| {
                                "it was kept in memory only (--ephemeral)".into()
                            });
                        return Some(Response::Error {
                            message: format!(
                                "the session is {} and can't be continued: {why}",
                                s.word()
                            ),
                        });
                    }
                }
            }
            tokio::select! {
                _ = rx.changed() => {}
                l = lines.next_line() => {
                    if !matches!(l, Ok(Some(_))) {
                        return None;
                    }
                }
            }
        }
    }

    /// Streams session `id`'s events from `from`, and its status as it
    /// changes, until the client goes (or the session does).
    async fn watch<R, W>(&self, id: &str, from: usize, lines: &mut Lines<R>, w: &mut W)
    where
        R: tokio::io::AsyncBufRead + Unpin,
        W: AsyncWrite + Unpin,
    {
        let mut rx = self.changed.subscribe();
        let mut sent = from;
        let mut last: Option<Info> = None;
        loop {
            let now = {
                let recs = self.recs.lock().unwrap();
                Self::find(&recs, id).map(|key| {
                    let r = &recs[&key];
                    // The last event may still grow (streamed text): it's
                    // sent again, whole, when it does.
                    let start = sent.min(r.events.len());
                    (r.events[start..].to_vec(), r.info.clone(), r.events.len())
                })
            };
            let (new, info, last_open) = match now {
                Ok(n) => n,
                Err(message) => {
                    write(w, &Response::Error { message }).await;
                    return;
                }
            };
            for (i, e) in new.into_iter().enumerate() {
                let n = sent.min(last_open) + i;
                if !write(w, &Response::Event { n, event: e }).await {
                    return;
                }
            }
            // Everything up to the last one is final.
            sent = last_open.saturating_sub(1).max(sent.min(last_open));
            if last.as_ref() != Some(&info) {
                if !write(
                    w,
                    &Response::Status {
                        info: Box::new(info.clone()),
                    },
                )
                .await
                {
                    return;
                }
                last = Some(info);
            }
            tokio::select! {
                _ = rx.changed() => {}
                l = lines.next_line() => {
                    if !matches!(l, Ok(Some(_))) {
                        return;
                    }
                }
            }
        }
    }

    /// One client, until it goes.
    async fn client(self: Arc<Self>, s: Stream) {
        self.clients.fetch_add(1, Ordering::SeqCst);
        self.touch();
        let (r, mut w) = tokio::io::split(s);
        let mut lines = BufReader::new(r).lines();
        while let Ok(Some(l)) = lines.next_line().await {
            let req = match proto::parse::<Request>(&l) {
                Ok(r) => r,
                Err(message) => {
                    write(&mut w, &Response::Error { message }).await;
                    continue;
                }
            };
            let res = match req {
                Request::Hello { .. } => Response::Hello {
                    version: VERSION,
                    pid: std::process::id(),
                },
                Request::Start { spec } => match self.start(*spec) {
                    Ok(id) => Response::Started { id },
                    Err(message) => Response::Error { message },
                },
                Request::List => Response::Sessions { list: self.list() },
                Request::Answer { id, q, reply } => {
                    match self.tell(&id, ToHost::Answer { q, reply }) {
                        Ok(()) => Response::Ok,
                        Err(message) => Response::Error { message },
                    }
                }
                Request::Interrupt { id } => match self.tell(&id, ToHost::Interrupt) {
                    Ok(()) => Response::Ok,
                    Err(message) => Response::Error { message },
                },
                Request::Kill { id } => match self.kill(&id) {
                    Ok(_) => Response::Ok,
                    Err(message) => Response::Error { message },
                },
                Request::Watch { id, from } => {
                    self.watch(&id, from, &mut lines, &mut w).await;
                    break;
                }
                Request::Release { id } => match self.release(&id, &mut lines).await {
                    Some(r) => r,
                    None => break,
                },
            };
            if !write(&mut w, &res).await {
                break;
            }
        }
        self.clients.fetch_sub(1, Ordering::SeqCst);
        self.touch();
    }

    /// Whether it has nothing to do: no client, no session running, for
    /// its idle time.
    fn idle(&self) -> bool {
        self.clients.load(Ordering::SeqCst) == 0
            && !self
                .recs
                .lock()
                .unwrap()
                .values()
                .any(|r| r.info.status().live())
            && self.quiet_since.lock().unwrap().elapsed() >= self.idle
    }

    /// Asks every running session to stop (saving), and waits a little.
    async fn stop_all(&self) {
        let keys: Vec<String> = self.recs.lock().unwrap().keys().cloned().collect();
        for k in &keys {
            let _ = self.tell(k, ToHost::Stop);
        }
        for _ in 0..50 {
            if !self
                .recs
                .lock()
                .unwrap()
                .values()
                .any(|r| r.info.status().live())
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }

    /// Serves on `listener` until idle (or told to stop by a signal).
    pub async fn serve(self: Arc<Self>, mut listener: Listener) {
        let tick = self
            .idle
            .clamp(Duration::from_millis(50), Duration::from_secs(1));
        let mut t = tokio::time::interval(tick);
        let quit = quit_signal();
        tokio::pin!(quit);
        loop {
            tokio::select! {
                s = listener.accept() => match s {
                    Ok(s) => {
                        tokio::spawn(self.clone().client(s));
                    }
                    Err(e) => {
                        tracing::warn!("accept: {e}");
                        tokio::time::sleep(Duration::from_millis(100)).await;
                    }
                },
                _ = t.tick() => {
                    if self.idle() {
                        break;
                    }
                    // Its socket removed (its folder cleaned up): nobody
                    // can reach it any more.
                    #[cfg(unix)]
                    if std::fs::symlink_metadata(listener.path()).is_err() {
                        self.stop_all().await;
                        break;
                    }
                }
                _ = &mut quit => {
                    self.stop_all().await;
                    break;
                }
            }
        }
    }
}

/// SIGTERM or SIGINT (ctrl+c on Windows).
async fn quit_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let (Ok(mut a), Ok(mut b)) = (
            signal(SignalKind::terminate()),
            signal(SignalKind::interrupt()),
        ) else {
            return std::future::pending().await;
        };
        tokio::select! {
            _ = a.recv() => {}
            _ = b.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        if tokio::signal::ctrl_c().await.is_err() {
            std::future::pending::<()>().await;
        }
    }
}

/// `cloak code daemon`: listens until idle. Err: it couldn't (another
/// is running, the folder isn't private).
pub async fn run(exe: Exe) -> Result<(), String> {
    let listener = Listener::bind().await?;
    tracing::info!("listening on {}", listener.path().display());
    Daemon::new(exe, idle_from_env()).serve(listener).await;
    Ok(())
}
