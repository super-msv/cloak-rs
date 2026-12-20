//! Commands: run in the sandbox with a timeout, or in the background
//! (read their output later, stop them; all stopped when cloak-code exits).
//! A command running in the foreground can be moved to the background
//! while it runs ([`Jobs::background_foreground`], ctrl+b): it becomes a
//! job, with its sandbox, process group and output so far.

use std::collections::BTreeMap;
use std::process::Stdio;
use std::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use std::time::Instant;

use serde_json::{Value, json};
use tokio::io::AsyncReadExt;
use tokio::process::Child;

use super::{Context, Output, Tool, field, one_line, truncate_middle};
use crate::model::ToolSpec;
use crate::permissions::{Kind, risky_command};
use crate::sandbox::devices::{self, Allow};

/// Default timeout.
const TIMEOUT: Duration = Duration::from_secs(120);
/// Longest timeout.
const MAX_TIMEOUT: Duration = Duration::from_secs(600);
/// Most output returned to the model.
const OUTPUT: usize = 30_000;
/// Most output kept for a background job.
const JOB_OUTPUT: usize = 1 << 20;

/// Starts a command: sandboxed, its own process group, secrets referenced
/// as `$CLOAK_SECRET_NAME` in its environment.
fn spawn(command: &str, ctx: &Context, extra: &[Allow]) -> Result<Child, String> {
    spawn_tracked(command, ctx, false, extra).map(|(c, _)| c)
}

/// The devices a command asks for (`"devices": ["gpu"]`), checked.
fn requested(input: &Value) -> Result<Vec<Allow>, String> {
    let Some(list) = input.get("devices") else {
        return Ok(Vec::new());
    };
    let names: Vec<String> = list
        .as_array()
        .ok_or("`devices` must be a list of names (\"gpu\", \"/dev/ttyUSB0\")")?
        .iter()
        .map(|v| v.as_str().unwrap_or("").to_string())
        .collect();
    devices::parse_all(&names)
}

/// The devices a command asks for that the session doesn't allow yet.
fn unallowed(input: &Value, ctx: &Context) -> Vec<Allow> {
    let now = ctx.sandbox.allowed();
    requested(input)
        .unwrap_or_default()
        .into_iter()
        .filter(|a| !now.contains(a))
        .collect()
}

/// Why a command asks for devices, naming what they show: the ones it
/// asks for that the session doesn't allow (none: None).
fn devices_asked(input: &Value, ctx: &Context) -> Option<String> {
    let wanted = unallowed(input, ctx);
    if wanted.is_empty() {
        return None;
    }
    let shows: Vec<String> = wanted
        .iter()
        .map(|a| match a {
            Allow::Group(g) => {
                format!("{} ({}; it shows {})", g.name(), g.about(), g.shows())
            }
            Allow::Path(p) => p.display().to_string(),
        })
        .collect();
    Some(format!(
        "asks to use {} for this command only",
        shows.join(", ")
    ))
}

/// [`spawn`], over an overlay of the project when `track` and overlay
/// rewind is on ([`crate::sandbox::Sandbox::command_tracked`]).
fn spawn_tracked(
    command: &str,
    ctx: &Context,
    track: bool,
    extra: &[Allow],
) -> Result<(Child, Option<crate::sandbox::Tracked>), String> {
    let env: Vec<(String, String)> = ctx
        .secrets
        .inject(command)?
        .into_iter()
        .map(|(k, v)| (k, v.to_string()))
        .collect();
    let command = &*crate::secrets::for_shell(command);
    let (mut cmd, tracked) = if track {
        ctx.sandbox
            .command_tracked_with(command, &ctx.cwd, &env, extra)?
    } else {
        let (sh, flag) = if cfg!(windows) {
            ("cmd.exe", "/C")
        } else {
            ("/bin/sh", "-c")
        };
        let argv = [sh.to_string(), flag.to_string(), command.to_string()];
        (
            ctx.sandbox
                .command_argv_with(&argv, &ctx.cwd, &env, extra)?,
            None,
        )
    };
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    #[cfg(unix)]
    cmd.process_group(0);
    let child = cmd
        .spawn()
        .map_err(|e| format!("couldn't start the command: {e}"))?;
    ctx.sandbox.adopt(&child);
    Ok((child, tracked))
}

/// Stops a child and everything it started.
fn kill(child: &mut Child) {
    #[cfg(unix)]
    if let Some(pid) = child.id() {
        // SAFETY: signalling our own child's process group.
        unsafe {
            libc::kill(-(pid as i32), libc::SIGKILL);
        }
    }
    let _ = child.start_kill();
}

/// Copies a child's stdout and stderr, interleaved, into `buf`, keeping
/// its last `cap` bytes (raised when a command moves to the background).
fn collect(
    child: &mut Child,
    buf: Arc<Mutex<String>>,
    cap: Arc<AtomicUsize>,
) -> Vec<tokio::task::JoinHandle<()>> {
    let mut handles = Vec::new();
    let out = child
        .stdout
        .take()
        .map(|s| Box::new(s) as Box<dyn tokio::io::AsyncRead + Unpin + Send>);
    let err = child
        .stderr
        .take()
        .map(|s| Box::new(s) as Box<dyn tokio::io::AsyncRead + Unpin + Send>);
    for mut stream in [out, err].into_iter().flatten() {
        let buf = buf.clone();
        let cap = cap.clone();
        handles.push(tokio::spawn(async move {
            let mut chunk = [0u8; 8192];
            loop {
                match stream.read(&mut chunk).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        let mut b = buf.lock().unwrap();
                        b.push_str(&String::from_utf8_lossy(&chunk[..n]));
                        let cap = cap.load(Ordering::Relaxed);
                        if b.len() > cap {
                            let mut cut = b.len() - cap;
                            while !b.is_char_boundary(cut) {
                                cut += 1;
                            }
                            b.drain(..cut);
                        }
                    }
                }
            }
        }));
    }
    handles
}

/// Why commands can't run in offline mode in this sandbox, if they can't:
/// the proxy refuses every connection then, but only a sandbox that
/// enforces its network keeps commands to the proxy.
pub fn offline_refusal(sandbox: &crate::sandbox::Sandbox) -> Option<String> {
    (!sandbox.network_enforced()).then(|| {
        format!(
            "commands don't run in offline mode here: this sandbox ({}) can't keep them off the \
             network, so nothing would stop them sending something out",
            sandbox.label()
        )
    })
}

/// Where the sandbox doesn't hold the protected paths read-only: a copy
/// of them to put back after `command`, unless the user approved it as
/// changing them ([`super::held`]).
fn hold(command: &str, ctx: &Context) -> Option<super::held::Snapshot> {
    let sandbox = &ctx.sandbox;
    if !super::held::needed(sandbox) {
        return None;
    }
    let roots = ctx.roots();
    if crate::permissions::protected_command(command, &ctx.cwd, &roots).is_some() {
        return None;
    }
    Some(super::held::Snapshot::take(&roots))
}

/// Runs a shell command.
pub struct Shell;

#[async_trait::async_trait]
impl Tool for Shell {
    fn spec(&self) -> ToolSpec {
        ToolSpec {
            name: "shell".into(),
            description: "Run a shell command in the project (sandboxed: the project and /tmp \
                are writable, the network goes through cloak's proxy). Output is stdout and \
                stderr together. Default timeout 2 minutes, at most 10. With `background`, it \
                keeps running and returns a job id: read its output or stop it with `jobs`. \
                Secrets are used by name: write $CLOAK_SECRET_NAME and the value is put in the \
                command's environment (you never see it). Devices (the GPU, sound, cameras, \
                serial and USB devices, the display) are hidden: when this command needs one, \
                name it in `devices` and the user is asked."
                .into(),
            schema: json!({"type": "object", "properties": {
                "command": {"type": "string"},
                "timeout_ms": {"type": "integer"},
                "background": {"type": "boolean"},
                "description": {"type": "string", "description": "What it does, in a few words"},
                "devices": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Devices this command needs that the sandbox hides: gpu, \
                        audio, camera, serial, usb, display, kvm, or a path under /dev. The \
                        user is asked; only for this command."
                },
            }, "required": ["command"]}),
        }
    }

    fn kind(&self) -> Kind {
        Kind::Exec
    }

    fn subject(&self, input: &Value, _ctx: &Context) -> String {
        input["command"].as_str().unwrap_or("").trim().to_string()
    }

    fn offline(&self, _input: &Value, ctx: &Context) -> Option<String> {
        offline_refusal(&ctx.sandbox)
    }

    fn risky(&self, input: &Value, ctx: &Context) -> Option<String> {
        let command = input["command"].as_str().unwrap_or("");
        // Devices the session doesn't allow: asked, naming what they show.
        if let Some(why) = devices_asked(input, ctx) {
            return Some(why);
        }
        // A command given a secret could send it anywhere it reaches: it
        // asks, naming the secrets, unless a rule names it exactly.
        let used = crate::secrets::referenced(command);
        if !used.is_empty() {
            return Some(format!(
                "uses your secret{} {} (it could send {} anywhere it reaches)",
                if used.len() == 1 { "" } else { "s" },
                used.join(", "),
                if used.len() == 1 { "it" } else { "them" }
            ));
        }
        risky_command(command, &ctx.root)
    }

    /// Devices are granted per call, beside the command: a rule naming
    /// the command (or "don't ask again" on it, or a hook) says nothing
    /// about them, so asking for any the session doesn't allow always
    /// asks.
    fn always_asks(&self, input: &Value, ctx: &Context) -> Option<String> {
        devices_asked(input, ctx)
    }

    fn protected(&self, input: &Value, ctx: &Context) -> Option<String> {
        crate::permissions::protected_command(
            input["command"].as_str().unwrap_or(""),
            &ctx.cwd,
            &ctx.roots(),
        )
    }

    fn summary(&self, input: &Value) -> String {
        let cmd = one_line(input["command"].as_str().unwrap_or("?"), 100);
        if input["background"].as_bool() == Some(true) {
            format!("Shell (background) {cmd}")
        } else {
            format!("Shell {cmd}")
        }
    }

    async fn run(&self, input: Value, ctx: &Context) -> Output {
        let command = match field(&input, "command") {
            Ok(c) => c.to_string(),
            Err(e) => return e,
        };
        // Asked for and approved (the question was asked: see `risky`).
        let extra = match requested(&input) {
            Ok(d) => d,
            Err(e) => return Output::error(e),
        };
        if input["background"].as_bool() == Some(true) {
            return match ctx.jobs.start(&command, ctx, &extra) {
                Ok(id) => {
                    ctx.journal
                        .lock()
                        .unwrap()
                        .untracked(&command, "it runs in the background");
                    Output::ok(format!(
                        "started job {id}; read its output with jobs {{\"action\": \"output\", \"id\": {id}}}"
                    ))
                }
                Err(e) => Output::error(e),
            };
        }
        // What the command changes in the project goes in the checkpoint:
        // exactly, over an overlay (`[sandbox] overlay`); otherwise as
        // well as a scan before and after can tell.
        // (A command an editor runs in its own terminal is scanned.)
        let overlay = *ctx.sandbox.overlay() == crate::sandbox::OverlayState::On
            && super::editor::current().is_none_or(|e| !e.terminal());
        if !overlay {
            ctx.journal.lock().unwrap().before_command();
        }
        let mut held = hold(&command, ctx);
        let (mut out, tracked, moved) = foreground(&command, &input, ctx, overlay, &extra).await;
        if let Some(id) = moved {
            // A job now: what it changed so far is recorded, the rest isn't;
            // the protected paths are put back when it ends.
            let mut j = ctx.journal.lock().unwrap();
            j.after_command(&command);
            j.untracked(&command, "it was moved to the background");
            drop(j);
            ctx.jobs.hold(id, held.take());
            return out;
        }
        // A failure that looks like a device the sandbox hides: say how.
        if out.is_error {
            let mut allowed = ctx.sandbox.allowed();
            devices::merge(&mut allowed, &extra);
            if ctx.sandbox.devices_note().is_none()
                && let Some(h) = devices::hint(&out.content, &allowed)
            {
                out.content.push('\n');
                out.content.push_str(&h);
            }
        }
        if let Some(h) = held {
            let changes = h.restore();
            if !changes.is_empty() {
                out.content.push_str(&super::held::note(&changes));
                out.is_error = true;
            }
        }
        match tracked {
            #[cfg(target_os = "linux")]
            Some(t) => {
                let problems = ctx.journal.lock().unwrap().apply_overlay(&t, &command);
                if !problems.is_empty() {
                    out.content.push_str(&format!(
                        "\n[some of its changes couldn't be applied to the project: {}]",
                        problems.join("; ")
                    ));
                    out.is_error = true;
                }
            }
            #[cfg(not(target_os = "linux"))]
            Some(_) => {}
            None if overlay => {}
            None => ctx.journal.lock().unwrap().after_command(&command),
        }
        out
    }
}

/// Runs a command and waits for it (or the timeout, or the user).
/// With `track`, over an overlay when overlay rewind is on: its changes
/// are returned, waiting to be applied (always, however it ended).
async fn foreground(
    command: &str,
    input: &Value,
    ctx: &Context,
    track: bool,
    extra: &[Allow],
) -> (Output, Option<crate::sandbox::Tracked>, Option<u32>) {
    {
        let timeout = input["timeout_ms"]
            .as_u64()
            .map(Duration::from_millis)
            .unwrap_or(TIMEOUT)
            .min(MAX_TIMEOUT);
        // An editor driving the session may run it in its own terminal
        // (the same sandboxed command; see `super::editor`). Not over an
        // overlay: `run` scans around it instead.
        if !track
            && extra.is_empty()
            && let Some(out) = super::editor::run_command(command, timeout, OUTPUT, ctx).await
        {
            return (out, None, None);
        }
        let (mut child, tracked) = match spawn_tracked(command, ctx, track, extra) {
            Ok(c) => c,
            Err(e) => return (Output::error(e), None, None),
        };
        let started = Instant::now();
        let buf = Arc::new(Mutex::new(String::new()));
        let cap = Arc::new(AtomicUsize::new(OUTPUT * 4));
        let readers = collect(&mut child, buf.clone(), cap.clone());
        // It may move to the background (not over an overlay: its changes
        // are applied when it ends, which a job doesn't wait for).
        let movable = tracked.is_none().then(|| ctx.jobs.foreground(command, ctx));
        let detach = async {
            match &movable {
                Some(m) => m.notify.notified().await,
                None => std::future::pending().await,
            }
        };
        let status = tokio::select! {
            s = child.wait() => Some(s),
            _ = tokio::time::sleep(timeout) => None,
            _ = ctx.cancel.cancelled() => {
                kill(&mut child);
                settle(&mut child, tracked.is_some()).await;
                return (Output::error("interrupted by the user"), tracked, None);
            }
            _ = detach => {
                drop(movable);
                cap.store(JOB_OUTPUT, Ordering::Relaxed);
                let so_far = buf.lock().unwrap().clone();
                let id = ctx.jobs.adopt(command, child, buf, None, started);
                let mut content = format!(
                    "The user moved this command to the background: it keeps running as job \
                     {id}. Read the rest of its output with jobs {{\"action\": \"output\", \
                     \"id\": {id}}}; its exit code comes with it once it ends."
                );
                if !so_far.trim().is_empty() {
                    content.push_str(&format!(
                        "\nIts output so far:\n{}",
                        truncate_middle(so_far.trim_end(), OUTPUT)
                    ));
                }
                return (Output::ok(content), None, Some(id));
            }
        };
        drop(movable);
        let note = match status {
            None => {
                kill(&mut child);
                settle(&mut child, tracked.is_some()).await;
                format!("\n[timed out after {}s and was stopped]", timeout.as_secs())
            }
            Some(Ok(s)) => match s.code() {
                Some(0) => String::new(),
                Some(c) => format!("\n[exit code {c}]"),
                None => "\n[stopped by a signal]".into(),
            },
            Some(Err(e)) => format!("\n[{e}]"),
        };
        for r in readers {
            let _ = tokio::time::timeout(Duration::from_secs(2), r).await;
        }
        let text = buf.lock().unwrap().clone();
        let failed = !note.is_empty();
        let mut content = truncate_middle(text.trim_end(), OUTPUT);
        if content.is_empty() && !failed {
            content = "(no output)".into();
        }
        content.push_str(&note);
        (
            Output {
                content,
                is_error: failed,
                ..Output::default()
            },
            tracked,
            None,
        )
    }
}

/// After a stopped command, with an overlay: waits for it to be gone, and
/// a moment more for what was inside its sandbox (stopped with it), so no
/// write lands after its changes are applied.
async fn settle(child: &mut Child, overlay: bool) {
    if overlay {
        let _ = tokio::time::timeout(Duration::from_secs(5), child.wait()).await;
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

struct Job {
    command: String,
    started: Instant,
    ended: Option<Instant>,
    child: Option<Child>,
    output: Arc<Mutex<String>>,
    read_to: usize,
    status: Arc<Mutex<Option<String>>>,
    /// The protected paths as they were when it started, where the
    /// sandbox doesn't hold them ([`super::held`]).
    held: Option<super::held::Snapshot>,
}

/// Background commands.
#[derive(Default)]
pub struct Jobs {
    next: AtomicU32,
    jobs: Mutex<BTreeMap<u32, Job>>,
    /// Commands running in the foreground that may move to the
    /// background: who started them (the egress agent: `code` for the main
    /// agent), and their signal.
    foreground: Mutex<Vec<(u64, String, Arc<tokio::sync::Notify>)>>,
    next_fg: AtomicU64,
}

/// A foreground command that may move to the background: unlisted when
/// dropped.
pub struct Movable<'a> {
    jobs: &'a Jobs,
    n: u64,
    /// Fires when it should move.
    pub notify: Arc<tokio::sync::Notify>,
}

impl Drop for Movable<'_> {
    fn drop(&mut self) {
        self.jobs
            .foreground
            .lock()
            .unwrap()
            .retain(|(n, _, _)| *n != self.n);
    }
}

/// A job, as the UI lists it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JobView {
    /// Its id.
    pub id: u32,
    /// The command.
    pub command: String,
    /// When it started.
    pub started: Instant,
    /// When it ended, if it has.
    pub ended: Option<Instant>,
    /// How it ended (`exited with code 0`, `stopped`), if it has.
    pub status: Option<String>,
}

impl Jobs {
    /// Starts one, returns its id.
    pub fn start(&self, command: &str, ctx: &Context, extra: &[Allow]) -> Result<u32, String> {
        let held = hold(command, ctx);
        let mut child = spawn(command, ctx, extra)?;
        let output = Arc::new(Mutex::new(String::new()));
        collect(
            &mut child,
            output.clone(),
            Arc::new(AtomicUsize::new(JOB_OUTPUT)),
        );
        Ok(self.adopt(command, child, output, held, Instant::now()))
    }

    /// Takes a running command (its output still being collected into
    /// `output`) as a job; its output so far counts as read.
    fn adopt(
        &self,
        command: &str,
        child: Child,
        output: Arc<Mutex<String>>,
        held: Option<super::held::Snapshot>,
        started: Instant,
    ) -> u32 {
        let id = self.next.fetch_add(1, Ordering::Relaxed) + 1;
        let read_to = output.lock().unwrap().len();
        self.jobs.lock().unwrap().insert(
            id,
            Job {
                command: command.to_string(),
                started,
                ended: None,
                child: Some(child),
                output,
                read_to,
                status: Arc::new(Mutex::new(None)),
                held,
            },
        );
        id
    }

    /// Gives job `id` the protected paths' copy to put back when it ends.
    fn hold(&self, id: u32, held: Option<super::held::Snapshot>) {
        if let Some(j) = self.jobs.lock().unwrap().get_mut(&id) {
            j.held = held;
            Jobs::poll(j);
        }
    }

    /// Lists a foreground command as one that may move to the
    /// background, until the returned guard is dropped.
    pub fn foreground(&self, _command: &str, ctx: &Context) -> Movable<'_> {
        let n = self.next_fg.fetch_add(1, Ordering::Relaxed);
        let notify = Arc::new(tokio::sync::Notify::new());
        let who = ctx.agents.egress().agent().to_string();
        self.foreground
            .lock()
            .unwrap()
            .push((n, who, notify.clone()));
        Movable {
            jobs: self,
            n,
            notify,
        }
    }

    /// Whether a foreground command started by `who` (`code`: the main
    /// agent, or you with `!`) is running.
    pub fn has_foreground(&self, who: &str) -> bool {
        self.foreground
            .lock()
            .unwrap()
            .iter()
            .any(|(_, w, _)| w == who)
    }

    /// Moves `who`'s foreground commands to the background (ctrl+b): each
    /// becomes a job and its tool call returns. Returns how many.
    pub fn background_foreground(&self, who: &str) -> usize {
        let fg = self.foreground.lock().unwrap();
        let mut n = 0;
        for (_, w, notify) in fg.iter() {
            if w == who {
                notify.notify_one();
                n += 1;
            }
        }
        n
    }

    /// Every job, oldest first, as the UI lists them.
    pub fn views(&self) -> Vec<JobView> {
        let mut jobs = self.jobs.lock().unwrap();
        jobs.iter_mut()
            .map(|(id, j)| {
                Jobs::poll(j);
                JobView {
                    id: *id,
                    command: j.command.clone(),
                    started: j.started,
                    ended: j.ended,
                    status: j.status.lock().unwrap().clone(),
                }
            })
            .collect()
    }

    /// A job's whole output so far (kept: its last megabyte), without
    /// moving where the `jobs` tool reads from.
    pub fn peek(&self, id: u32) -> Option<String> {
        let mut jobs = self.jobs.lock().unwrap();
        let j = jobs.get_mut(&id)?;
        Jobs::poll(j);
        let out = j.output.lock().unwrap().clone();
        Some(out)
    }

    fn poll(job: &mut Job) {
        if let Some(c) = &mut job.child
            && let Ok(Some(s)) = c.try_wait()
        {
            *job.status.lock().unwrap() = Some(match s.code() {
                Some(c) => format!("exited with code {c}"),
                None => "stopped by a signal".into(),
            });
            job.child = None;
            job.ended = Some(Instant::now());
            Jobs::put_back(job);
        }
    }

    /// Once a job has ended: its changes to protected paths undone, and
    /// said in its output.
    fn put_back(job: &mut Job) {
        if let Some(h) = job.held.take() {
            let changes = h.restore();
            if !changes.is_empty() {
                job.output
                    .lock()
                    .unwrap()
                    .push_str(&super::held::note(&changes));
            }
        }
    }

    /// How many are still running (for the status line).
    pub fn running(&self) -> usize {
        let mut jobs = self.jobs.lock().unwrap();
        jobs.values_mut()
            .map(|j| {
                Jobs::poll(j);
                usize::from(j.child.is_some())
            })
            .sum()
    }

    /// One line per job.
    pub fn list(&self) -> String {
        let mut jobs = self.jobs.lock().unwrap();
        if jobs.is_empty() {
            return "no background jobs".into();
        }
        jobs.iter_mut()
            .map(|(id, j)| {
                Jobs::poll(j);
                let state = j.status.lock().unwrap().clone().unwrap_or("running".into());
                format!("{id}: {} ({state})", one_line(&j.command, 80))
            })
            .collect::<Vec<_>>()
            .join("\n")
    }

    /// New output since the last read.
    pub fn output(&self, id: u32) -> Result<String, String> {
        let mut jobs = self.jobs.lock().unwrap();
        let j = jobs.get_mut(&id).ok_or_else(|| format!("no job {id}"))?;
        Jobs::poll(j);
        let out = j.output.lock().unwrap().clone();
        let from = j.read_to.min(out.len());
        let mut from = from;
        while !out.is_char_boundary(from) {
            from -= 1;
        }
        j.read_to = out.len();
        let state = j
            .status
            .lock()
            .unwrap()
            .clone()
            .unwrap_or("still running".into());
        let new = &out[from..];
        Ok(format!(
            "{}\n[{state}]",
            if new.is_empty() {
                "(no new output)"
            } else {
                new.trim_end()
            }
        ))
    }

    /// Stops one.
    pub fn kill(&self, id: u32) -> Result<String, String> {
        let mut jobs = self.jobs.lock().unwrap();
        let j = jobs.get_mut(&id).ok_or_else(|| format!("no job {id}"))?;
        match j.child.take() {
            Some(mut c) => {
                kill(&mut c);
                *j.status.lock().unwrap() = Some("stopped".into());
                j.ended = Some(Instant::now());
                Jobs::put_back(j);
                Ok(format!("stopped job {id}"))
            }
            None => Ok(format!("job {id} had already ended")),
        }
    }

    /// Stops them all (on exit).
    pub fn kill_all(&self) {
        for j in self.jobs.lock().unwrap().values_mut() {
            if let Some(mut c) = j.child.take() {
                kill(&mut c);
                Jobs::put_back(j);
            }
        }
    }
}

impl Drop for Jobs {
    fn drop(&mut self) {
        self.kill_all();
    }
}

/// Lists, reads and stops background jobs.
pub struct JobsTool;

#[async_trait::async_trait]
impl Tool for JobsTool {
    fn spec(&self) -> ToolSpec {
        ToolSpec {
            name: "jobs".into(),
            description: "Background commands started with shell's `background`: `list` them, \
                read new `output` of one, or `kill` one."
                .into(),
            schema: json!({"type": "object", "properties": {
                "action": {"type": "string", "enum": ["list", "output", "kill"]},
                "id": {"type": "integer"},
            }, "required": ["action"]}),
        }
    }

    fn kind(&self) -> Kind {
        Kind::Read
    }

    fn summary(&self, input: &Value) -> String {
        match input["id"].as_u64() {
            Some(id) => format!("Jobs {} {id}", input["action"].as_str().unwrap_or("?")),
            None => format!("Jobs {}", input["action"].as_str().unwrap_or("?")),
        }
    }

    async fn run(&self, input: Value, ctx: &Context) -> Output {
        let id = input["id"].as_u64().map(|i| i as u32);
        let result = match (input["action"].as_str(), id) {
            (Some("list"), _) => Ok(ctx.jobs.list()),
            (Some("output"), Some(id)) => ctx.jobs.output(id),
            (Some("kill"), Some(id)) => ctx.jobs.kill(id),
            (Some("output" | "kill"), None) => Err("give the job's `id`".into()),
            _ => Err("`action` is list, output or kill".into()),
        };
        match result {
            Ok(s) => Output::ok(truncate_middle(&s, OUTPUT)),
            Err(e) => Output::error(e),
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::tools::testing::context;

    #[tokio::test]
    async fn runs_with_exit_codes_and_timeouts() {
        let dir = tempfile::tempdir().unwrap();
        let ctx = context(dir.path());
        let out = Shell
            .run(json!({"command": "echo out; echo err >&2"}), &ctx)
            .await;
        assert!(!out.is_error);
        assert!(out.content.contains("out") && out.content.contains("err"));
        let out = Shell.run(json!({"command": "exit 3"}), &ctx).await;
        assert!(out.is_error && out.content.contains("exit code 3"));
        let out = Shell
            .run(json!({"command": "sleep 5", "timeout_ms": 100}), &ctx)
            .await;
        assert!(out.is_error && out.content.contains("timed out"));
    }

    #[tokio::test]
    async fn secrets_by_reference() {
        let dir = tempfile::tempdir().unwrap();
        let ctx = context(dir.path());
        ctx.secrets.set("TOKEN", "s3cr3t-value").unwrap();
        let out = Shell
            .run(
                json!({"command": "printf %s \"$CLOAK_SECRET_TOKEN\" | wc -c"}),
                &ctx,
            )
            .await;
        assert_eq!(out.content.trim(), "12");
        // Not in other commands' environment.
        let out = Shell
            .run(json!({"command": "env | grep -c CLOAK_SECRET_TOKEN"}), &ctx)
            .await;
        assert!(out.content.starts_with('0'), "{}", out.content);
        let out = Shell
            .run(json!({"command": "echo $CLOAK_SECRET_NOPE"}), &ctx)
            .await;
        assert!(out.is_error && out.content.contains("no secret named NOPE"));
    }

    /// A command that uses a secret asks, naming it, in auto mode and
    /// under an allow rule with a `*`; only a rule naming it exactly lifts
    /// that, and never once the session read untrusted content.
    #[test]
    fn devices_ask_once_then_follow_the_session() {
        use crate::permissions::{Call, Decision, Mode, Rules, decide};
        use crate::sandbox::devices::{Allow, Group};
        let dir = tempfile::tempdir().unwrap();
        let ctx = context(dir.path());
        let input = json!({ "command": "nvidia-smi -L", "devices": ["gpu"] });
        let risky = Shell.risky(&input, &ctx);
        assert!(
            risky
                .as_deref()
                .is_some_and(|r| r.contains("gpu") && r.contains("UUID")),
            "{risky:?}"
        );
        // It asks in every mode, even with a rule allowing the command's
        // family.
        let call = Call {
            tool: "shell",
            kind: Kind::Exec,
            subject: "nvidia-smi -L",
            risky,
            protected: None,
        };
        let wide = Rules::new(&["shell(nvidia-smi*)".into()], &[]).unwrap();
        assert!(matches!(
            decide(Mode::Auto, &wide, false, &call),
            Decision::Ask(_)
        ));
        // Allowed for the session: no question.
        ctx.sandbox.allow(&[Allow::Group(Group::Gpu)]);
        assert!(Shell.risky(&input, &ctx).is_none());
        assert!(requested(&json!({"devices": ["/etc"]})).is_err());
        assert!(requested(&json!({})).unwrap().is_empty());
    }

    #[test]
    fn secrets_in_commands_ask() {
        use crate::permissions::{Call, Decision, Mode, Rules, decide};
        let dir = tempfile::tempdir().unwrap();
        let ctx = context(dir.path());
        let cmd = "curl -H \"Authorization: $CLOAK_SECRET_GH\" https://api.example";
        let input = json!({ "command": cmd });
        let risky = Shell.risky(&input, &ctx);
        assert!(
            risky.as_deref().is_some_and(|r| r.contains("GH")),
            "{risky:?}"
        );
        let call = Call {
            tool: "shell",
            kind: Kind::Exec,
            subject: cmd,
            risky,
            protected: None,
        };
        let wide = Rules::new(&["shell(curl*)".into()], &[]).unwrap();
        for tainted in [false, true] {
            for rules in [&Rules::default(), &wide] {
                assert!(matches!(
                    decide(Mode::Auto, rules, tainted, &call),
                    Decision::Ask(_)
                ));
            }
        }
        let exact = Rules::new(&[cmd.to_string()].map(|c| format!("shell({c})")), &[]).unwrap();
        assert_eq!(decide(Mode::Auto, &exact, false, &call), Decision::Allow);
        assert!(matches!(
            decide(Mode::Auto, &exact, true, &call),
            Decision::Ask(_)
        ));
    }

    /// Ctrl+b on a running command: the call returns at once with its
    /// job id and output so far; the job goes on, and nothing of its
    /// output or its exit code is lost.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_running_command_moves_to_the_background() {
        let dir = tempfile::tempdir().unwrap();
        let ctx = context(dir.path());
        let who = ctx.agents.egress().agent().to_string();
        assert!(!ctx.jobs.has_foreground(&who));
        let run = {
            let ctx = ctx.clone();
            tokio::spawn(async move {
                Shell
                    .run(
                        json!({"command": "echo one; sleep 0.5; echo two; exit 3"}),
                        &ctx,
                    )
                    .await
            })
        };
        // Once it has said something.
        for _ in 0..200 {
            if ctx.jobs.has_foreground(&who) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        tokio::time::sleep(Duration::from_millis(150)).await;
        // Someone else's (a subagent's) commands don't move.
        assert_eq!(ctx.jobs.background_foreground("code/explore"), 0);
        assert_eq!(ctx.jobs.background_foreground(&who), 1);
        let started = std::time::Instant::now();
        let out = run.await.unwrap();
        assert!(started.elapsed() < Duration::from_millis(400));
        assert!(!out.is_error, "{}", out.content);
        assert!(out.content.contains("job 1"), "{}", out.content);
        assert!(out.content.contains("one"), "{}", out.content);
        assert!(!ctx.jobs.has_foreground(&who));
        let views = ctx.jobs.views();
        assert_eq!(views.len(), 1);
        assert!(views[0].ended.is_none());
        // It ends on its own, as a job.
        for _ in 0..300 {
            if ctx.jobs.running() == 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
        let rest = ctx.jobs.output(1).unwrap();
        assert!(rest.contains("two"), "{rest}");
        assert!(!rest.contains("one"), "read once: {rest}");
        assert!(rest.contains("exited with code 3"), "{rest}");
        assert_eq!(
            ctx.jobs
                .peek(1)
                .unwrap()
                .split_whitespace()
                .collect::<Vec<_>>(),
            ["one", "two"]
        );
        assert!(ctx.jobs.views()[0].ended.is_some());
    }

    #[tokio::test]
    async fn background_jobs() {
        let dir = tempfile::tempdir().unwrap();
        let ctx = context(dir.path());
        let out = Shell
            .run(
                json!({"command": "echo started; sleep 30", "background": true}),
                &ctx,
            )
            .await;
        assert!(out.content.contains("job 1"), "{}", out.content);
        tokio::time::sleep(Duration::from_millis(300)).await;
        let out = JobsTool
            .run(json!({"action": "output", "id": 1}), &ctx)
            .await;
        assert!(
            out.content.contains("started") && out.content.contains("still running"),
            "{}",
            out.content
        );
        let out = JobsTool.run(json!({"action": "kill", "id": 1}), &ctx).await;
        assert!(out.content.contains("stopped"));
        assert!(
            JobsTool
                .run(json!({"action": "list"}), &ctx)
                .await
                .content
                .contains("stopped")
        );
    }

    /// Where the sandbox doesn't hold the protected paths (here: none),
    /// a command's writes to them that its text doesn't show are undone
    /// and reported; one whose text shows it (so the user was asked and
    /// approved it) keeps them.
    #[cfg(unix)]
    #[tokio::test]
    async fn protected_paths_are_put_back_after_a_command() {
        let d = tempfile::tempdir().unwrap();
        let root = crate::permissions::resolve_links(d.path());
        std::fs::create_dir_all(root.join(".git/hooks")).unwrap();
        std::fs::write(root.join(".git/config"), "[core]\n").unwrap();
        let ctx = context(&root);
        assert!(super::super::held::needed(&ctx.sandbox));
        for cmd in [
            "cd .git/hooks && printf x > pre-commit",
            "cd .git && echo x >> config",
            "cd .git && cp /bin/sh hooks/pre-push",
            "d=.git; echo x > $d/hooks/post-checkout",
            "v=.vscode; mkdir $v && echo {} > $v/tasks.json",
            "c=.claude; ln -s /tmp $c",
        ] {
            let out = Shell.run(json!({"command": cmd}), &ctx).await;
            assert!(out.content.contains("undone"), "{cmd}: {}", out.content);
            assert_eq!(
                std::fs::read_to_string(root.join(".git/config")).unwrap(),
                "[core]\n",
                "{cmd}"
            );
            let hooks: Vec<_> = std::fs::read_dir(root.join(".git/hooks"))
                .unwrap()
                .collect();
            assert!(hooks.is_empty(), "{cmd}");
            assert!(
                !root.join(".vscode").exists() && !root.join(".claude").exists(),
                "{cmd}"
            );
        }
        // Approved as changing a protected path (the check saw it): kept.
        let out = Shell
            .run(json!({"command": "echo '#' >> .git/config"}), &ctx)
            .await;
        assert!(!out.content.contains("undone"), "{}", out.content);
        assert_ne!(
            std::fs::read_to_string(root.join(".git/config")).unwrap(),
            "[core]\n"
        );
        // An ordinary command says nothing.
        let out = Shell.run(json!({"command": "echo hi > a.txt"}), &ctx).await;
        assert_eq!(out.content, "(no output)");
    }
}
