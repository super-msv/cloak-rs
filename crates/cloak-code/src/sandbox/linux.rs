//! The Linux sandbox: namespaces, a new root view, Landlock, seccomp, all
//! with plain system calls (libc).
//!
//! cloak-code starts itself again with [`super::HELPER_ENV`] set to the
//! job (policy, level, command). That helper, single-threaded from the
//! start, sets everything up and runs the command: see [`helper_main`].

use std::ffi::CString;
use std::io::{Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use super::devices::{self, Plan};
use super::{HELPER_ENV, Level, Net, Policy};

/// What the helper is asked to do.
#[derive(Serialize, Deserialize)]
struct Job {
    policy: Policy,
    full: bool,
    argv: Vec<String>,
    cwd: PathBuf,
    /// The devices allowed, worked out ([`devices::plan`]).
    #[serde(default)]
    devices: Plan,
}

/// The command that runs `argv` sandboxed.
pub fn command(
    exe: &Path,
    policy: &Policy,
    level: &Level,
    argv: &[String],
    cwd: &Path,
    env: &[(String, String)],
) -> Result<tokio::process::Command, String> {
    if *level == Level::Full {
        // The helper makes these in the project: listed first, so a
        // killed session's are swept.
        crate::leftovers::note_placeholders(&policy.placeholders);
    }
    let full = *level == Level::Full;
    let plan = devices::plan(
        &policy.devices,
        &devices::RealFs,
        &|k| policy.display_var(k),
        full,
    );
    let mut policy = policy.clone();
    // The allowed sockets (the display's, sound's): Landlock lets them be
    // connected to.
    for s in &plan.sockets {
        if !policy.sockets.contains(s) {
            policy.sockets.push(s.clone());
        }
    }
    let policy = &policy;
    let job = Job {
        policy: policy.clone(),
        full,
        argv: argv.to_vec(),
        cwd: cwd.to_path_buf(),
        devices: plan.clone(),
    };
    let mut cmd = tokio::process::Command::new(exe);
    // A folder shown only inside (`shown_at`): the helper starts in the
    // project, the command in the folder it asked for.
    let start = if cwd.exists() { cwd } else { &policy.workspace };
    cmd.current_dir(start)
        .env_clear()
        .envs(policy.env(env))
        .envs(plan.env.iter().map(|(k, v)| (k, v)))
        .env(
            HELPER_ENV,
            serde_json::to_string(&job).map_err(|e| e.to_string())?,
        );
    Ok(cmd)
}

/// Tries the full sandbox, then the restricted one, for real.
pub fn probe(policy: &Policy, exe: &Path) -> Level {
    let mut quiet = policy.clone();
    quiet.net = Net::None;
    let try_level = |full: bool| -> Result<(), String> {
        let job = Job {
            policy: quiet.clone(),
            full,
            argv: vec!["/bin/sh".into(), "-c".into(), "exit 0".into()],
            cwd: policy.workspace.clone(),
            devices: Plan::default(),
        };
        let out = std::process::Command::new(exe)
            .current_dir(&policy.workspace)
            .env_clear()
            .envs(quiet.env(&[]))
            .env(HELPER_ENV, serde_json::to_string(&job).unwrap_or_default())
            .output()
            .map_err(|e| e.to_string())?;
        if out.status.success() {
            Ok(())
        } else {
            let err = String::from_utf8_lossy(&out.stderr);
            Err(err.lines().last().unwrap_or("it failed").trim().to_string())
        }
    };
    match try_level(true) {
        Ok(()) => Level::Full,
        Err(full_err) => {
            let why = userns_reason().unwrap_or(full_err);
            if landlock_abi() < 1 {
                return Level::Off(format!(
                    "no user namespaces ({why}) and no Landlock in this kernel"
                ));
            }
            match try_level(false) {
                Ok(()) => Level::Restricted(why),
                Err(e) => Level::Off(format!(
                    "no user namespaces ({why}), and Landlock failed: {e}"
                )),
            }
        }
    }
}

/// Why unprivileged user namespaces are off, if the kernel says.
pub fn userns_reason() -> Option<String> {
    let read = |p: &str| {
        std::fs::read_to_string(p)
            .ok()
            .map(|s| s.trim().to_string())
    };
    if read("/proc/sys/kernel/unprivileged_userns_clone").as_deref() == Some("0") {
        return Some(
            "unprivileged user namespaces are turned off: kernel.unprivileged_userns_clone=0"
                .into(),
        );
    }
    if read("/proc/sys/kernel/apparmor_restrict_unprivileged_userns").as_deref() == Some("1") {
        return Some("AppArmor restricts unprivileged user namespaces: kernel.apparmor_restrict_unprivileged_userns=1".into());
    }
    if read("/proc/sys/user/max_user_namespaces").as_deref() == Some("0") {
        return Some("user namespaces are turned off: user.max_user_namespaces=0".into());
    }
    None
}

/// Runs the helper when this process was started as one: call first thing
/// in `main` (before any threads). Returns only if it wasn't.
pub fn helper_main() {
    let Some(job) = std::env::var_os(HELPER_ENV) else {
        return;
    };
    // SAFETY: single-threaded: this runs before anything else in main.
    unsafe { std::env::remove_var(HELPER_ENV) };
    let job: Job = match serde_json::from_slice(job.as_bytes()) {
        Ok(j) => j,
        Err(e) => fail("reading the job", &e.to_string()),
    };
    if job.full {
        full(&job)
    } else {
        // (The full sandbox warns after the command instead.)
        disk_warning(&job.policy.workspace);
        restrict(&job.policy, false);
        exec(&job)
    }
}

/// Warns (on stderr, so the model and you see it) when the project's disk
/// is nearly full: writes there aren't limited.
fn disk_warning(path: &Path) {
    let c = cs(path);
    // SAFETY: statvfs into a zeroed struct.
    let mut s: libc::statvfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statvfs(c.as_ptr(), &mut s) } != 0 {
        return;
    }
    let free = s.f_bavail as u64 * s.f_frsize as u64;
    let total = s.f_blocks as u64 * s.f_frsize as u64;
    if total > 0 && (free < 1 << 30 || free < total / 50) {
        let _ = writeln!(
            std::io::stderr(),
            "cloak-code sandbox: warning: only {} MiB free on the project's disk",
            free >> 20
        );
    }
}

fn fail(step: &str, e: &str) -> ! {
    let _ = writeln!(std::io::stderr(), "cloak-code sandbox: {step}: {e}");
    std::process::exit(125)
}

fn errno() -> String {
    std::io::Error::last_os_error().to_string()
}

fn exec(job: &Job) -> ! {
    let Some((prog, args)) = job.argv.split_first() else {
        fail("starting", "no command")
    };
    let mut cmd = std::process::Command::new(prog);
    cmd.args(args).current_dir(&job.cwd);
    if job.full
        && let Some(r) = Remap::new(&job.policy)
    {
        // The paths in the home folder moved to the neutral one.
        cmd = std::process::Command::new(r.text(prog));
        cmd.args(args.iter().map(|a| r.text(a)))
            .current_dir(r.path(&job.cwd))
            .env_clear()
            .envs(std::env::vars_os().map(|(k, v)| {
                let v = match v.to_str() {
                    Some(t) => std::ffi::OsString::from(r.text(t)),
                    None => v,
                };
                (k, v)
            }));
    }
    let e = cmd.exec();
    fail(&format!("running {prog}"), &e.to_string())
}

/// The full sandbox's moved paths. The home folder: a neutral one
/// (`/home/user`, the persona's name) in place of yours, with what's shown
/// of yours (toolchains, settings) moved under it. The project, and
/// folders you made writable, stay where they are: cloak-code's own tools
/// and the commands must agree on their paths. And the policy's
/// [`Policy::shown_at`] folders, at their shown paths.
pub struct Remap {
    /// (real, shown), the most specific first.
    moved: Vec<(PathBuf, PathBuf)>,
    /// The neutral home.
    pub to: PathBuf,
    keep: Vec<PathBuf>,
}

impl Remap {
    /// For a policy (none when nothing moves: `real_home`, or a home
    /// already neutral, and nothing shown elsewhere).
    pub fn new(p: &Policy) -> Option<Remap> {
        let to = Path::new("/home").join(&p.persona.user);
        let mut moved = p.shown_at.clone();
        if !(p.real_home || p.home == to || !p.home.is_absolute() || p.home == Path::new("/")) {
            moved.push((p.home.clone(), to.clone()));
        }
        if moved.is_empty() {
            return None;
        }
        moved.sort_by_key(|(real, _)| std::cmp::Reverse(real.components().count()));

        let keep = std::iter::once(&p.workspace)
            .chain(&p.writable)
            .chain(&p.shared_git)
            .filter(|w| w.starts_with(&p.home) && **w != p.home)
            .cloned()
            .collect();
        Some(Remap { moved, to, keep })
    }

    /// Where `x` shows.
    pub fn path(&self, x: &Path) -> PathBuf {
        for (real, shown) in &self.moved {
            // A folder kept where it is, inside the moved one.
            if self
                .keep
                .iter()
                .any(|k| x.starts_with(k) && k.starts_with(real) && k != real)
            {
                return x.to_path_buf();
            }
            match x.strip_prefix(real) {
                Ok(rest) if rest.as_os_str().is_empty() => return shown.clone(),
                Ok(rest) => return shown.join(rest),
                Err(_) => {}
            }
        }
        x.to_path_buf()
    }

    /// A value (a path, or a `:` list of them, like `PATH`) with each
    /// path moved.
    pub fn text(&self, s: &str) -> String {
        s.split(':')
            .map(|part| {
                if part.starts_with('/') {
                    self.path(Path::new(part)).to_string_lossy().into_owned()
                } else {
                    part.to_string()
                }
            })
            .collect::<Vec<_>>()
            .join(":")
    }
}

/// The full sandbox: namespaces, then a child (PID 1 inside) that builds
/// the root view, locks itself down and runs the command; this process
/// relays the proxy and passes the exit code on.
fn full(job: &Job) -> ! {
    // SAFETY: plain system calls, single-threaded.
    let uid = unsafe { libc::getuid() };
    let gid = unsafe { libc::getgid() };
    // The mount namespace is the child's alone (below): this process keeps
    // the real file system, to reach the proxy's socket.
    let flags = libc::CLONE_NEWUSER
        | libc::CLONE_NEWPID
        | libc::CLONE_NEWIPC
        | libc::CLONE_NEWNET
        | libc::CLONE_NEWUTS;
    if unsafe { libc::unshare(flags) } != 0 {
        fail("creating namespaces", &errno());
    }
    let w = |p: &str, s: String| {
        std::fs::write(p, s).unwrap_or_else(|e| fail(&format!("writing {p}"), &e.to_string()))
    };
    w("/proc/self/setgroups", "deny".into());
    w("/proc/self/uid_map", format!("{uid} {uid} 1"));
    w("/proc/self/gid_map", format!("{gid} {gid} 1"));
    loopback_up();
    let listener = match &job.policy.net {
        Net::Proxy { port, .. } => Some(
            std::net::TcpListener::bind(("127.0.0.1", *port))
                .unwrap_or_else(|e| fail("listening for the proxy", &e.to_string())),
        ),
        Net::None => None,
    };
    // SAFETY: single-threaded, so fork is safe.
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        fail("fork", &errno());
    }
    if pid == 0 {
        drop(listener);
        // SAFETY: plain system calls in the child.
        unsafe {
            libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL);
            // A new session: no controlling terminal to push keys into.
            // (This process is PID 1 inside: everything it starts dies
            // with it, so cloak-code's process group kill still reaches it.)
            libc::setsid();
        }
        // This machine's name, before the namespace's own is set: taken
        // out of the files that hold it, below.
        let real_host = hostname();
        // SAFETY: plain system calls in the child.
        unsafe {
            let host = job.policy.persona.hostname.as_bytes();
            libc::sethostname(host.as_ptr().cast(), host.len());
            if libc::unshare(libc::CLONE_NEWNS) != 0 {
                fail("creating the mount namespace", &errno());
            }
        }
        if let Err(e) = build_root(&job.policy, &job.devices, real_host.as_deref()) {
            fail("building the sandbox's file system", &e);
        }
        // Landlock's rules name the paths as they show inside.
        let shown = match Remap::new(&job.policy) {
            Some(r) => {
                let mut q = job.policy.clone();
                q.home = r.to.clone();
                q.sockets = q.sockets.iter().map(|s| r.path(s)).collect();
                q
            }
            None => job.policy.clone(),
        };
        restrict(&shown, true);
        exec(job)
    }
    let relayed = match (listener, &job.policy.net) {
        (
            Some(l),
            Net::Proxy {
                socket: Some(sock), ..
            },
        ) => Some((l, sock.clone())),
        _ => None,
    };
    let status = relay_until_exit(relayed, pid);
    disk_warning(&job.policy.workspace);
    let code = if libc::WIFEXITED(status) {
        libc::WEXITSTATUS(status)
    } else if libc::WIFSIGNALED(status) {
        128 + libc::WTERMSIG(status)
    } else {
        1
    };
    std::process::exit(code)
}

/// One direction of a relayed connection.
struct Half {
    buf: Vec<u8>,
    eof: bool,
    shut: bool,
}

/// A relayed connection: inside (TCP) and outside (the proxy's socket).
struct Pair {
    inside: std::net::TcpStream,
    outside: std::os::unix::net::UnixStream,
    up: Half,
    down: Half,
}

/// Moves what `from` has into `half`, and `half` on to `to`. False when
/// the connection is broken.
fn pump(from: &mut impl Read, to: &mut impl Write, half: &mut Half, readable: bool) -> bool {
    if readable && !half.eof && half.buf.len() < 256 * 1024 {
        let mut chunk = [0u8; 32 * 1024];
        match from.read(&mut chunk) {
            Ok(0) => half.eof = true,
            Ok(n) => half.buf.extend_from_slice(&chunk[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
            Err(_) => return false,
        }
    }
    if !half.buf.is_empty() {
        match to.write(&half.buf) {
            Ok(n) => {
                half.buf.drain(..n);
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
            Err(_) => return false,
        }
    }
    true
}

/// Waits for the command (`pid`) while passing connections to
/// 127.0.0.1:PORT inside on to the proxy's socket outside. Single-threaded
/// (no threads can start after `unshare(CLONE_NEWPID)`): one `poll` loop.
/// Returns the command's wait status.
fn relay_until_exit(listener: Option<(std::net::TcpListener, PathBuf)>, pid: libc::pid_t) -> i32 {
    use std::os::fd::AsRawFd;
    let mut pairs: Vec<Pair> = Vec::new();
    if let Some((l, _)) = &listener {
        let _ = l.set_nonblocking(true);
    }
    loop {
        let mut status = 0;
        // SAFETY: checking on our child without blocking.
        let r = unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) };
        if r == pid {
            return status;
        }
        if r < 0 && std::io::Error::last_os_error().kind() != std::io::ErrorKind::Interrupted {
            fail("waiting", &errno());
        }
        let mut fds: Vec<libc::pollfd> = Vec::new();
        let pfd = |fd: i32, events: i16| libc::pollfd {
            fd,
            events,
            revents: 0,
        };
        if let Some((l, _)) = &listener {
            fds.push(pfd(l.as_raw_fd(), libc::POLLIN));
        }
        for p in &pairs {
            let ev = |reading: bool, writing: bool| {
                (if reading { libc::POLLIN } else { 0 }) | (if writing { libc::POLLOUT } else { 0 })
            };
            fds.push(pfd(
                p.inside.as_raw_fd(),
                ev(!p.up.eof, !p.down.buf.is_empty()),
            ));
            fds.push(pfd(
                p.outside.as_raw_fd(),
                ev(!p.down.eof, !p.up.buf.is_empty()),
            ));
        }
        // SAFETY: a valid array of pollfds; at most 200 ms, so the child's
        // exit is seen soon.
        unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, 200) };
        let mut i = 0;
        if let Some((l, socket)) = &listener {
            if fds[0].revents & libc::POLLIN != 0 {
                while let Ok((conn, _)) = l.accept() {
                    let c = std::os::unix::net::UnixStream::connect(socket);
                    if let Ok(out) = c {
                        let _ = conn.set_nonblocking(true);
                        let _ = out.set_nonblocking(true);
                        pairs.push(Pair {
                            inside: conn,
                            outside: out,
                            up: Half {
                                buf: Vec::new(),
                                eof: false,
                                shut: false,
                            },
                            down: Half {
                                buf: Vec::new(),
                                eof: false,
                                shut: false,
                            },
                        });
                    }
                }
            }
            i = 1;
        }
        let mut keep = Vec::with_capacity(pairs.len());
        let polled = (fds.len() - i) / 2;
        for (n, mut p) in pairs.drain(..).enumerate() {
            let (a, b) = if n < polled {
                (fds[i + 2 * n].revents, fds[i + 2 * n + 1].revents)
            } else {
                (0, 0)
            };
            let readable = |r: i16| r & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) != 0;
            let ok = pump(&mut p.inside, &mut p.outside, &mut p.up, readable(a))
                && pump(&mut p.outside, &mut p.inside, &mut p.down, readable(b));
            if !ok {
                continue;
            }
            if p.up.eof && p.up.buf.is_empty() && !p.up.shut {
                let _ = p.outside.shutdown(std::net::Shutdown::Write);
                p.up.shut = true;
            }
            if p.down.eof && p.down.buf.is_empty() && !p.down.shut {
                let _ = p.inside.shutdown(std::net::Shutdown::Write);
                p.down.shut = true;
            }
            if !(p.up.shut && p.down.shut) {
                keep.push(p);
            }
        }
        pairs = keep;
    }
}

/// Brings up `lo` in the new network namespace.
fn loopback_up() {
    // SAFETY: an ioctl on a socket we own, with a zeroed ifreq.
    unsafe {
        let fd = libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0);
        if fd < 0 {
            fail("network", &errno());
        }
        let mut ifr: libc::ifreq = std::mem::zeroed();
        for (i, b) in b"lo\0".iter().enumerate() {
            ifr.ifr_name[i] = *b as libc::c_char;
        }
        if libc::ioctl(fd, libc::SIOCGIFFLAGS, &mut ifr) < 0 {
            fail("network (lo)", &errno());
        }
        ifr.ifr_ifru.ifru_flags |= libc::IFF_UP as libc::c_short;
        if libc::ioctl(fd, libc::SIOCSIFFLAGS, &ifr) < 0 {
            fail("network (lo up)", &errno());
        }
        libc::close(fd);
    }
}

fn cs(p: &Path) -> CString {
    CString::new(p.as_os_str().as_bytes()).unwrap_or_default()
}

fn mount(
    src: Option<&Path>,
    dst: &Path,
    fstype: Option<&str>,
    flags: libc::c_ulong,
    data: Option<&str>,
) -> Result<(), String> {
    let src_c = src.map(cs);
    let dst_c = cs(dst);
    let fs_c = fstype.map(|f| CString::new(f).unwrap_or_default());
    let data_c = data.map(|d| CString::new(d).unwrap_or_default());
    // SAFETY: valid C strings or null.
    let r = unsafe {
        libc::mount(
            src_c.as_ref().map_or(std::ptr::null(), |c| c.as_ptr()),
            dst_c.as_ptr(),
            fs_c.as_ref().map_or(std::ptr::null(), |c| c.as_ptr()),
            flags,
            data_c
                .as_ref()
                .map_or(std::ptr::null(), |c| c.as_ptr().cast()),
        )
    };
    if r == 0 {
        Ok(())
    } else {
        Err(format!(
            "mount {} on {}: {}",
            src.map(|s| s.display().to_string())
                .unwrap_or_else(|| fstype.unwrap_or("").into()),
            dst.display(),
            errno()
        ))
    }
}

fn pivot(new: &str, old: &str) -> Result<(), String> {
    let (n, o) = (CString::new(new).unwrap(), CString::new(old).unwrap());
    // SAFETY: valid C strings.
    if unsafe { libc::syscall(libc::SYS_pivot_root, n.as_ptr(), o.as_ptr()) } != 0 {
        return Err(format!("pivot_root: {}", errno()));
    }
    Ok(())
}

/// The flags a bind mount of `p` must keep (a user namespace can't drop
/// nosuid, nodev, noexec or read-only from a mount it didn't make).
fn locked_flags(p: &Path) -> libc::c_ulong {
    let c = cs(p);
    // SAFETY: statvfs into a zeroed struct.
    let mut s: libc::statvfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statvfs(c.as_ptr(), &mut s) } != 0 {
        return 0;
    }
    let mut f = 0;
    for (st, ms) in [
        (libc::ST_NOSUID, libc::MS_NOSUID),
        (libc::ST_NODEV, libc::MS_NODEV),
        (libc::ST_NOEXEC, libc::MS_NOEXEC),
        (libc::ST_RDONLY, libc::MS_RDONLY),
    ] {
        if s.f_flag & st != 0 {
            f |= ms;
        }
    }
    f
}

/// Binds `src` (under the old root) at `dst` (under the new one),
/// read-only unless `writable`.
fn bind(src: &Path, dst: &Path, writable: bool) -> Result<(), String> {
    let meta = std::fs::symlink_metadata(src).map_err(|e| format!("{}: {e}", src.display()))?;
    if meta.file_type().is_symlink() && !writable {
        let target = std::fs::read_link(src).map_err(|e| e.to_string())?;
        if let Some(parent) = dst.parent() {
            std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        return std::os::unix::fs::symlink(target, dst).map_err(|e| e.to_string());
    }
    if src.is_dir() {
        std::fs::create_dir_all(dst).map_err(|e| format!("{}: {e}", dst.display()))?;
    } else if std::fs::symlink_metadata(dst).is_err() {
        // A mount point for a file: never over an existing one.
        if let Some(parent) = dst.parent() {
            std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(dst)
            .map_err(|e| format!("{}: {e}", dst.display()))?;
    }
    mount(Some(src), dst, None, libc::MS_BIND | libc::MS_REC, None)?;
    let mut flags = libc::MS_BIND | libc::MS_REMOUNT | libc::MS_NOSUID | locked_flags(src);
    if !writable {
        flags |= libc::MS_RDONLY | libc::MS_NODEV;
    }
    mount(None, dst, None, flags, None)
}

/// Shows the project at `w` in the new root as an overlay: the real one
/// underneath (read-only to the command), its changes in the overlay's
/// upper folder. The overlay's direct folders are bound over it as they
/// are, writable.
fn overlay(old: &Path, new: &Path, w: &Path, o: &super::Overlay) -> Result<(), String> {
    let dst = under(new, w);
    std::fs::create_dir_all(&dst).map_err(|e| format!("{}: {e}", dst.display()))?;
    let opts = format!(
        "lowerdir={},upperdir={},workdir={},userxattr",
        under(old, w).display(),
        under(old, &o.upper).display(),
        under(old, &o.work).display()
    );
    mount(
        Some(Path::new("overlay")),
        &dst,
        Some("overlay"),
        libc::MS_NOSUID | libc::MS_NODEV,
        Some(&opts),
    )
    .map_err(|e| format!("the overlay: {e}"))?;
    for d in &o.direct {
        let src = under(old, d);
        if std::fs::symlink_metadata(&src).is_ok_and(|m| m.is_dir()) {
            bind(&src, &under(new, d), true)?;
        }
    }
    Ok(())
}

/// Tries overlay rewind for real: a command over an overlay of a scratch
/// project (in `base`) writes, changes and removes files; the real one
/// must be untouched and the overlay must hold all three.
pub fn probe_overlay(policy: &Policy, exe: &Path, base: &Path) -> Result<(), String> {
    let t = std::time::Instant::now();
    let probe = base.join("probe");
    let (lower, upper, work) = (probe.join("lower"), probe.join("upper"), probe.join("work"));
    for d in [&lower, &upper, &work] {
        std::fs::create_dir_all(d).map_err(|e| format!("{}: {e}", d.display()))?;
    }
    std::fs::write(lower.join("a"), "a\n").map_err(|e| e.to_string())?;
    std::fs::write(lower.join("k"), "k\n").map_err(|e| e.to_string())?;
    let mut p = policy.clone();
    p.workspace = lower.clone();
    p.writable = Vec::new();
    p.protected = Vec::new();
    p.placeholders = Vec::new();
    p.shared_git = None;
    p.net = Net::None;
    p.overlay = Some(super::Overlay {
        upper: upper.clone(),
        work,
        direct: Vec::new(),
    });
    let job = Job {
        policy: p.clone(),
        full: true,
        argv: vec![
            "/bin/sh".into(),
            "-c".into(),
            "echo b > b && rm a && echo more >> k".into(),
        ],
        cwd: lower.clone(),
        devices: Plan::default(),
    };
    let out = std::process::Command::new(exe)
        .current_dir(&lower)
        .env_clear()
        .envs(p.env(&[]))
        .env(HELPER_ENV, serde_json::to_string(&job).unwrap_or_default())
        .output()
        .map_err(|e| e.to_string())?;
    let result = if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        Err(err.lines().last().unwrap_or("it failed").trim().to_string())
    } else if !lower.join("a").exists()
        || lower.join("b").exists()
        || std::fs::read_to_string(lower.join("k")).ok().as_deref() != Some("k\n")
    {
        Err("the command changed the real folder, not the overlay".into())
    } else if !upper.join("b").is_file()
        || super::overlay::whiteout(&upper.join("a")).is_none()
        || std::fs::read_to_string(upper.join("k")).ok().as_deref() != Some("k\nmore\n")
    {
        Err("the overlay didn't hold the command's changes".into())
    } else {
        Ok(())
    };
    super::remove_tree(&probe);
    tracing::debug!("overlay probe: {:?} in {:?}", result, t.elapsed());
    result
}

fn under(root: &Path, p: &Path) -> PathBuf {
    root.join(p.strip_prefix("/").unwrap_or(p))
}

/// Makes the policy's protected paths read-only in the new root, and pins
/// the project's `.git` (a mount point can't be renamed or removed, so it
/// can't be swapped for one with other hooks). Paths inside an explicitly
/// writable folder are left alone: that was asked for.
fn protect_all(p: &Policy, new: &Path) -> Result<(), String> {
    let explicit = |x: &Path| p.writable.iter().any(|w| x.starts_with(w));
    let git = p.workspace.join(".git");
    let git_new = under(new, &git);
    let git_is_dir = std::fs::symlink_metadata(&git_new).is_ok_and(|m| m.is_dir());
    // (A placeholder .git, made below, is held read-only whole.)
    if git_is_dir && !explicit(&git) && !p.placeholders.contains(&git) {
        // Hooks made when missing, so there's a folder to hold read-only.
        let hooks = git_new.join("hooks");
        if std::fs::symlink_metadata(&hooks).is_err() {
            let _ = std::fs::create_dir(&hooks);
        }
        protect(new, &git_new, true)?;
    }
    // A linked worktree's shared git folder: its hooks folder made when
    // missing too, to be held read-only below.
    if let Some(common) = &p.shared_git {
        let hooks = under(new, &common.join("hooks"));
        if std::fs::symlink_metadata(&hooks).is_err() {
            let _ = std::fs::create_dir(&hooks);
        }
    }
    // Protected folders that don't exist: an empty one each, held
    // read-only below, so no command can make it with something inside
    // (`.claude/settings.json`, `.vscode/tasks.json`, a hooks folder).
    // Not when the project is read-only here: nothing can be made then.
    for x in &p.placeholders {
        if explicit(x) {
            continue;
        }
        let dst = under(new, x);
        if std::fs::symlink_metadata(&dst).is_err() {
            // Made without following links on the way.
            let _ = crate::tools::nofollow::make_dir(&dst);
        }
    }
    for x in &p.protected {
        if !explicit(x) {
            protect(new, &under(new, x), false)?;
        }
    }
    Ok(())
}

/// Binds `dst` (in the new root) onto itself, read-only unless `writable`.
/// Opened once without following links, then mounted through that handle,
/// so a link swapped in meanwhile can't redirect the mount; links
/// themselves are skipped (the policy lists their targets).
fn protect(new: &Path, dst: &Path, writable: bool) -> Result<(), String> {
    let c = cs(dst);
    // SAFETY: an O_PATH open; closed below.
    let fd = unsafe {
        libc::open(
            c.as_ptr(),
            libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Ok(()); // not there: nothing to protect
    }
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: fstat of our fd into a zeroed struct.
    let ok = unsafe { libc::fstat(fd, &mut st) } == 0;
    let kind = st.st_mode & libc::S_IFMT;
    let r = if ok && (kind == libc::S_IFDIR || kind == libc::S_IFREG) {
        let link = new.join(format!("proc/self/fd/{fd}"));
        mount(Some(&link), &link, None, libc::MS_BIND, None).and_then(|()| {
            let mut flags = libc::MS_BIND
                | libc::MS_REMOUNT
                | libc::MS_NOSUID
                | libc::MS_NODEV
                | locked_flags(dst);
            if !writable {
                flags |= libc::MS_RDONLY;
            }
            mount(None, dst, None, flags, None)
        })
    } else {
        Ok(())
    };
    // SAFETY: our fd, closed once.
    unsafe { libc::close(fd) };
    r
}

/// The system folders shown read-only.
const SYSTEM: &[&str] = &[
    "/usr", "/bin", "/sbin", "/lib", "/lib32", "/lib64", "/libx32", "/etc", "/opt", "/nix", "/var",
    "/snap",
];

/// This machine's name (in this UTS namespace).
fn hostname() -> Option<String> {
    let mut buf = [0u8; 256];
    // SAFETY: gethostname into a buffer of the size given.
    if unsafe { libc::gethostname(buf.as_mut_ptr().cast(), buf.len()) } != 0 {
        return None;
    }
    let end = buf.iter().position(|b| *b == 0).unwrap_or(buf.len());
    let s = String::from_utf8_lossy(&buf[..end]).trim().to_string();
    (!s.is_empty()).then_some(s)
}

/// The machine ID commands see: the same for every sandbox, so it ties
/// nothing to this machine.
pub const NEUTRAL_MACHINE_ID: &str = "c10a4c0dec10a4c0dec10a4c0dec10a4";

/// `/etc/passwd` as commands see it: your entry as `user` (same ids and
/// shell; the home `home`, else yours), other people's left out, the
/// system's kept.
pub fn neutral_passwd(text: &str, uid: u32, user: &str, home: Option<&Path>) -> String {
    let mut out = String::new();
    for line in text.lines() {
        let f: Vec<&str> = line.split(':').collect();
        let Some(id) = f.get(2).and_then(|x| x.parse::<u32>().ok()) else {
            continue;
        };
        if id == uid && f.len() >= 7 {
            let home = home.map_or_else(|| f[5].to_string(), |h| h.display().to_string());
            out.push_str(&format!("{user}:x:{}:{}::{home}:{}\n", f[2], f[3], f[6]));
        } else if !(1000..65534).contains(&id) {
            out.push_str(line);
            out.push('\n');
        }
    }
    out
}

/// The people with accounts in `/etc/passwd` (ids 1000 to 65533, you
/// included): the names left out of `/etc/group`'s member lists.
pub fn people(passwd: &str) -> Vec<String> {
    passwd
        .lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split(':').collect();
            let id = f.get(2)?.parse::<u32>().ok()?;
            (1000..65534).contains(&id).then(|| f[0].to_string())
        })
        .collect()
}

/// `/etc/group` as commands see it: your group as `user`, other people's
/// left out, and `people` (you and everyone else with an account) out of
/// every member list.
pub fn neutral_group(text: &str, gid: u32, people: &[String], user: &str) -> String {
    let mut out = String::new();
    for line in text.lines() {
        let f: Vec<&str> = line.split(':').collect();
        let Some(id) = f.get(2).and_then(|x| x.parse::<u32>().ok()) else {
            continue;
        };
        if id == gid {
            out.push_str(&format!("{user}:x:{id}:\n"));
        } else if !(1000..65534).contains(&id) {
            let members: Vec<&str> = f
                .get(3)
                .map(|m| {
                    m.split(',')
                        .filter(|x| !x.is_empty() && !people.iter().any(|p| p == x))
                        .collect()
                })
                .unwrap_or_default();
            out.push_str(&format!("{}:{}:{id}:{}\n", f[0], f[1], members.join(",")));
        }
    }
    out
}

/// A time zone file for UTC (TZif version 1: one type, no transitions),
/// for systems without `/usr/share/zoneinfo`.
pub const UTC_TZIF: &[u8] = &[
    b'T', b'Z', b'i', b'f', 0, // magic, version 1
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // reserved
    0, 0, 0, 0, // isutcnt
    0, 0, 0, 0, // isstdcnt
    0, 0, 0, 0, // leapcnt
    0, 0, 0, 0, // timecnt
    0, 0, 0, 1, // typecnt
    0, 0, 0, 4, // charcnt
    0, 0, 0, 0, 0, 0, // UTC+0, not DST, name at 0
    b'U', b'T', b'C', 0,
];

/// The files in `/etc` that say who and where you are, as commands see
/// them: (name, contents), or a link for `localtime`. Your name and this
/// machine's are the persona's, the time zone and language too (unless
/// `real_locale`).
pub fn etc_files(
    p: &Policy,
    read: &dyn Fn(&str) -> String,
    zone_exists: &dyn Fn(&str) -> bool,
    real_host: Option<&str>,
    uid: u32,
    gid: u32,
) -> Vec<(&'static str, EtcFile)> {
    let persona = &p.persona;
    let passwd = read("/etc/passwd");
    let mut people = people(&passwd);
    people.extend(passwd.lines().find_map(|l| {
        let f: Vec<&str> = l.split(':').collect();
        (f.get(2).and_then(|x| x.parse::<u32>().ok()) == Some(uid)).then(|| f[0].to_string())
    }));
    let id = crate::privacy::Identity {
        host: real_host.map(str::to_string),
        ..Default::default()
    };
    let mut hosts = crate::privacy::mask(&read("/etc/hosts"), &id).0;
    if persona.hostname != super::NEUTRAL_HOST {
        hosts = hosts.replace(super::NEUTRAL_HOST, &persona.hostname);
    }
    let mut v = vec![
        ("hostname", EtcFile::Text(format!("{}\n", persona.hostname))),
        (
            "machine-id",
            EtcFile::Text(format!("{NEUTRAL_MACHINE_ID}\n")),
        ),
        ("hosts", EtcFile::Text(hosts)),
        (
            "passwd",
            EtcFile::Text(neutral_passwd(
                &passwd,
                uid,
                &persona.user,
                Remap::new(p).map(|r| r.to).as_deref(),
            )),
        ),
        (
            "group",
            EtcFile::Text(neutral_group(
                &read("/etc/group"),
                gid,
                &people,
                &persona.user,
            )),
        ),
    ];
    if !p.real_locale {
        let zone = format!("/usr/share/zoneinfo/{}", persona.timezone);
        v.push((
            "localtime",
            if zone_exists(&zone) {
                EtcFile::Link(zone)
            } else {
                EtcFile::Bytes(UTC_TZIF)
            },
        ));
        v.push(("timezone", EtcFile::Text(format!("{}\n", persona.timezone))));
        v.push((
            "locale.conf",
            EtcFile::Text(format!("LANG={}\n", persona.lang())),
        ));
    }
    v
}

/// A file [`etc_files`] makes.
#[derive(Debug, PartialEq, Eq)]
pub enum EtcFile {
    /// Text.
    Text(String),
    /// Bytes.
    Bytes(&'static [u8]),
    /// A symbolic link to this path.
    Link(String),
}

/// `/etc` in the new root: a memory-backed folder with the real one's
/// entries bound in (read-only), except the files that would say who and
/// where you are ([`etc_files`]), made here instead. Read-only once built.
fn build_etc(old: &Path, new: &Path, p: &Policy, real_host: Option<&str>) -> Result<(), String> {
    // SAFETY: plain calls.
    let (uid, gid) = unsafe { (libc::getuid(), libc::getgid()) };
    let src = old.join("etc");
    let dst = new.join("etc");
    std::fs::create_dir_all(&dst).map_err(|e| e.to_string())?;
    mount(
        None,
        &dst,
        Some("tmpfs"),
        libc::MS_NOSUID | libc::MS_NODEV,
        Some("mode=0755,size=4m"),
    )?;
    let read = |q: &str| std::fs::read_to_string(under(old, Path::new(q))).unwrap_or_default();
    let zone_exists = |q: &str| under(old, Path::new(q)).is_file();
    let files = etc_files(p, &read, &zone_exists, real_host, uid, gid);
    let entries = std::fs::read_dir(&src).map_err(|e| format!("{}: {e}", src.display()))?;
    for e in entries.flatten() {
        let name = e.file_name();
        if files.iter().any(|(n, _)| name.as_bytes() == n.as_bytes()) {
            continue;
        }
        // One odd entry (a socket, a file gone meanwhile) doesn't stop
        // the command.
        let _ = bind(&e.path(), &dst.join(&name), false);
    }
    for (name, file) in &files {
        let path = dst.join(name);
        match file {
            EtcFile::Text(t) => std::fs::write(&path, t),
            EtcFile::Bytes(b) => std::fs::write(&path, b),
            EtcFile::Link(to) => std::os::unix::fs::symlink(to, &path),
        }
        .map_err(|e| format!("{}: {e}", path.display()))?;
    }
    // Debian's locale file sits in a folder of its own.
    if !p.real_locale {
        show_as(
            &dst.join("default/locale"),
            "default-locale",
            &format!("LANG={}\n", p.persona.lang()),
        )?;
    }
    show_as(
        &new.join("var/lib/dbus/machine-id"),
        "dbus-machine-id",
        &format!("{NEUTRAL_MACHINE_ID}\n"),
    )?;
    mount(
        None,
        &dst,
        None,
        libc::MS_REMOUNT | libc::MS_RDONLY | libc::MS_NOSUID | libc::MS_NODEV,
        None,
    )
}

/// Shows `text` at `dst` (a file in the new root that exists), read-only,
/// through a file made in the scratch root (gone from view once the old
/// root is detached; the mount keeps it).
fn show_as(dst: &Path, name: &str, text: &str) -> Result<(), String> {
    if !std::fs::symlink_metadata(dst).is_ok_and(|m| m.is_file()) {
        return Ok(());
    }
    let dir = Path::new("/cloak-masks");
    std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let src = dir.join(name);
    std::fs::write(&src, text).map_err(|e| format!("{}: {e}", src.display()))?;
    mount(Some(&src), dst, None, libc::MS_BIND, None)?;
    mount(
        None,
        dst,
        None,
        libc::MS_BIND
            | libc::MS_REMOUNT
            | libc::MS_RDONLY
            | libc::MS_NOSUID
            | libc::MS_NODEV
            | locked_flags(dst),
        None,
    )
}

/// Binds a device node (or a folder of them) from the old root: usable
/// as a device (no `nodev`), otherwise read-only (its name and
/// permissions can't be changed; reading and writing the device itself
/// is what it's for).
fn bind_device(src: &Path, dst: &Path) -> Result<(), String> {
    let meta = std::fs::symlink_metadata(src).map_err(|e| format!("{}: {e}", src.display()))?;
    if meta.file_type().is_symlink() {
        let target = std::fs::read_link(src).map_err(|e| e.to_string())?;
        if let Some(parent) = dst.parent() {
            std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        return std::os::unix::fs::symlink(target, dst).map_err(|e| e.to_string());
    }
    if meta.is_dir() {
        std::fs::create_dir_all(dst).map_err(|e| format!("{}: {e}", dst.display()))?;
    } else {
        if let Some(parent) = dst.parent() {
            std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        if std::fs::symlink_metadata(dst).is_err() {
            std::fs::write(dst, b"").map_err(|e| format!("{}: {e}", dst.display()))?;
        }
    }
    mount(Some(src), dst, None, libc::MS_BIND | libc::MS_REC, None)?;
    mount(
        None,
        dst,
        None,
        libc::MS_BIND
            | libc::MS_REMOUNT
            | libc::MS_RDONLY
            | libc::MS_NOSUID
            | libc::MS_NOEXEC
            | (locked_flags(src) & !libc::MS_NODEV),
        None,
    )
}

/// The allowed devices ([`Plan`]): their nodes in `/dev`, their parts
/// of `/sys` (read-only, nothing else of it), sockets and files.
fn bind_devices(old: &Path, new: &Path, plan: &Plan) -> Result<(), String> {
    for n in &plan.nodes {
        let src = under(old, n);
        // Checked again here, as it's bound: a device, or a folder or link
        // of them, reached through no link (see `devices::node_ok`).
        devices::node_ok(old, n)?;
        if std::fs::symlink_metadata(&src).is_ok() {
            bind_device(&src, &under(new, n))?;
        }
    }
    if plan.sys {
        let sys = new.join("sys");
        std::fs::create_dir_all(&sys).map_err(|e| e.to_string())?;
        mount(
            None,
            &sys,
            Some("tmpfs"),
            libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
            Some("mode=0755,size=1m"),
        )?;
    }
    for (src, shown) in &plan.readonly {
        let from = under(old, src);
        if std::fs::symlink_metadata(&from).is_ok() {
            bind(&from, &under(new, shown), false)?;
        }
    }
    for (link, target) in &plan.links {
        let at = under(new, link);
        if let Some(parent) = at.parent() {
            std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        if std::fs::symlink_metadata(&at).is_err() {
            std::os::unix::fs::symlink(target, &at).map_err(|e| e.to_string())?;
        }
    }
    if plan.sys {
        mount(
            None,
            &new.join("sys"),
            None,
            libc::MS_REMOUNT | libc::MS_RDONLY | libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
            None,
        )?;
    }
    for s in &plan.sockets {
        let from = under(old, s);
        if std::fs::symlink_metadata(&from).is_ok() {
            bind(&from, &under(new, s), false)?;
        }
    }
    Ok(())
}

/// `/proc/cpuinfo` without what tells this machine apart: the CPU's
/// serial number (ARM, POWER) and microcode revision. The model, flags
/// and core count stay: builds need them.
pub fn neutral_cpuinfo(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for line in text.lines() {
        let key = line
            .split(':')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        if matches!(key.as_str(), "serial" | "microcode") {
            continue;
        }
        out.push_str(line);
        out.push('\n');
    }
    out
}

/// The boot ID commands see: the same everywhere (the real one is unique
/// to this machine's boot).
pub const NEUTRAL_BOOT_ID: &str = "c10a4c0d-ec10-4a4c-8dec-10a4c0dec10a";

/// Hides what in the new `/proc` tells this machine apart: the CPU's
/// serial and microcode lines, the boot ID, and (unless the GPU is
/// allowed) the GPU driver's files (model, UUID, PCI address). `/sys`,
/// with the DMI tables, disk serials and MAC addresses, isn't shown at
/// all (only the allowed GPU's own folders are, see [`bind_devices`]),
/// nor are `/dev/disk/by-id` and the like.
fn mask_proc(new: &Path, plan: &Plan) -> Result<(), String> {
    let proc_ = new.join("proc");
    let cpuinfo = std::fs::read_to_string(proc_.join("cpuinfo")).unwrap_or_default();
    show_as(
        &proc_.join("cpuinfo"),
        "cpuinfo",
        &neutral_cpuinfo(&cpuinfo),
    )?;
    show_as(
        &proc_.join("sys/kernel/random/boot_id"),
        "boot_id",
        &format!("{NEUTRAL_BOOT_ID}\n"),
    )?;
    if !plan.gpu {
        for d in ["driver/nvidia", "driver/nvidia-uvm", "driver/nvidia-nvlink"] {
            let d = proc_.join(d);
            if std::fs::symlink_metadata(&d).is_ok_and(|m| m.is_dir()) {
                mount(
                    None,
                    &d,
                    Some("tmpfs"),
                    libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC | libc::MS_RDONLY,
                    Some("mode=0555,size=4k"),
                )?;
            }
        }
    }
    Ok(())
}

/// Builds the new root and moves into it.
fn build_root(p: &Policy, plan: &Plan, real_host: Option<&str>) -> Result<(), String> {
    mount(
        None,
        Path::new("/"),
        None,
        libc::MS_REC | libc::MS_PRIVATE,
        None,
    )?;
    // A scratch root on /tmp, the old root kept at /oldroot while building.
    mount(
        None,
        Path::new("/tmp"),
        Some("tmpfs"),
        libc::MS_NOSUID | libc::MS_NODEV,
        Some("mode=0755"),
    )?;
    std::fs::create_dir_all("/tmp/oldroot").map_err(|e| e.to_string())?;
    pivot("/tmp", "/tmp/oldroot")?;
    std::env::set_current_dir("/").map_err(|e| e.to_string())?;
    let old = Path::new("/oldroot");
    let new = Path::new("/newroot");
    std::fs::create_dir_all(new).map_err(|e| e.to_string())?;
    mount(
        None,
        new,
        Some("tmpfs"),
        libc::MS_NOSUID | libc::MS_NODEV,
        Some("mode=0755"),
    )?;
    for d in SYSTEM.iter().filter(|d| **d != "/etc") {
        let src = under(old, Path::new(d));
        if std::fs::symlink_metadata(&src).is_ok() {
            bind(&src, &under(new, Path::new(d)), false)?;
        }
    }
    // Nothing in /etc that names you, this machine, or where you are.
    build_etc(old, new, p, real_host)?;
    // /run isn't shown (D-Bus, docker.sock, the agents' sockets live
    // there); /var/run neither, where it's a folder rather than a link.
    let var_run = new.join("var/run");
    if std::fs::symlink_metadata(&var_run).is_ok_and(|m| m.is_dir()) {
        mount(
            None,
            &var_run,
            Some("tmpfs"),
            libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC | libc::MS_RDONLY,
            Some("mode=0755,size=4k"),
        )?;
    }
    // /dev: a few devices.
    let dev = new.join("dev");
    std::fs::create_dir_all(&dev).map_err(|e| e.to_string())?;
    mount(
        None,
        &dev,
        Some("tmpfs"),
        libc::MS_NOSUID | libc::MS_NOEXEC,
        Some("mode=0755"),
    )?;
    for d in ["null", "zero", "full", "random", "urandom", "tty"] {
        let src = old.join("dev").join(d);
        if src.exists() {
            let dst = dev.join(d);
            std::fs::write(&dst, b"").map_err(|e| e.to_string())?;
            mount(Some(&src), &dst, None, libc::MS_BIND, None)?;
        }
    }
    for (link, target) in [
        ("fd", "/proc/self/fd"),
        ("stdin", "/proc/self/fd/0"),
        ("stdout", "/proc/self/fd/1"),
        ("stderr", "/proc/self/fd/2"),
    ] {
        let _ = std::os::unix::fs::symlink(target, dev.join(link));
    }
    std::fs::create_dir_all(dev.join("shm")).map_err(|e| e.to_string())?;
    // Memory-backed folders are capped, so filling them can't use up the
    // machine's memory.
    mount(
        None,
        &dev.join("shm"),
        Some("tmpfs"),
        libc::MS_NOSUID | libc::MS_NODEV,
        Some("mode=1777,size=10%"),
    )?;
    // /proc for the new PID namespace, without what tells this machine
    // apart.
    std::fs::create_dir_all(new.join("proc")).map_err(|e| e.to_string())?;
    mount(
        None,
        &new.join("proc"),
        Some("proc"),
        libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
        None,
    )?;
    mask_proc(new, plan)?;
    // A private /tmp and home.
    std::fs::create_dir_all(new.join("tmp")).map_err(|e| e.to_string())?;
    mount(
        None,
        &new.join("tmp"),
        Some("tmpfs"),
        libc::MS_NOSUID | libc::MS_NODEV,
        Some("mode=1777,size=25%"),
    )?;
    let remap = Remap::new(p);
    let shown = |x: &Path| {
        remap
            .as_ref()
            .map_or_else(|| x.to_path_buf(), |r| r.path(x))
    };
    let home = under(new, &shown(&p.home));
    if p.real_home {
        if under(old, &p.home).exists() {
            bind(&under(old, &p.home), &home, false)?;
        }
    } else {
        std::fs::create_dir_all(&home).map_err(|e| e.to_string())?;
        mount(
            None,
            &home,
            Some("tmpfs"),
            libc::MS_NOSUID | libc::MS_NODEV,
            Some("mode=0700,size=25%"),
        )?;
    }
    // Read-only extras: toolchains in the home folder, the programs' own
    // folders.
    for r in &p.home_readable {
        if p.real_home && r.starts_with(&p.home) {
            continue;
        }
        let src = under(old, r);
        if src.exists() {
            bind(&src, &under(new, &shown(r)), false)?;
        }
    }
    // The writable folders, parents first (a linked worktree's shared git
    // folder too).
    let mut writable: Vec<&PathBuf> = std::iter::once(&p.workspace)
        .chain(&p.writable)
        .chain(&p.shared_git)
        .collect();
    writable.sort_by_key(|w| w.components().count());
    for w in writable {
        let src = under(old, w);
        if !src.exists() {
            continue;
        }
        match &p.overlay {
            Some(o) if w == &p.workspace => overlay(old, new, w, o)?,
            _ => bind(&src, &under(new, w), true)?,
        }
    }
    // Folders shown elsewhere (a CLI agent's project), read-only.
    let mut elsewhere: Vec<&(PathBuf, PathBuf)> = p.shown_at.iter().collect();
    elsewhere.sort_by_key(|(_, at)| at.components().count());
    for (real, at) in elsewhere {
        let src = under(old, real);
        if src.exists() {
            bind(&src, &under(new, at), false)?;
        }
    }
    // Secrets stay out of sight wherever they'd show (the real home, a
    // toolchain folder's credentials).
    for h in &p.hidden {
        let dst = under(new, &shown(h));
        let Ok(meta) = std::fs::symlink_metadata(&dst) else {
            continue;
        };
        if meta.is_dir() {
            mount(
                None,
                &dst,
                Some("tmpfs"),
                libc::MS_NOSUID | libc::MS_NODEV | libc::MS_RDONLY,
                Some("mode=0500,size=4k"),
            )?;
        } else if meta.is_file() {
            mount(Some(&old.join("dev/null")), &dst, None, libc::MS_BIND, None)?;
        }
    }
    // The devices you allowed (none by default): after /tmp, where the X11
    // socket goes.
    bind_devices(old, new, plan)?;
    protect_all(p, new)?;
    // The proxy's socket outside isn't needed inside: the helper relays.
    std::env::set_current_dir(new).map_err(|e| e.to_string())?;
    pivot(".", ".")?;
    let dot = CString::new(".").unwrap();
    // SAFETY: detaching the old root we just stacked.
    if unsafe { libc::umount2(dot.as_ptr(), libc::MNT_DETACH) } != 0 {
        return Err(format!("detaching the old root: {}", errno()));
    }
    std::env::set_current_dir("/").map_err(|e| e.to_string())?;
    Ok(())
}

/// No new privileges, limits, no capabilities, no terminal, Landlock,
/// seccomp: for both levels.
fn restrict(p: &Policy, full: bool) {
    // SAFETY: a plain prctl call.
    if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0 {
        fail("no_new_privs", &errno());
    }
    limit(p, full);
    drop_capabilities();
    leave_terminal();
    let mut writable: Vec<PathBuf> = vec![p.workspace.clone(), PathBuf::from("/tmp")];
    writable.extend(p.writable.iter().cloned());
    writable.extend(p.shared_git.iter().cloned());
    if full && !p.real_home {
        writable.push(p.home.clone());
    }
    if !full && let Ok(t) = std::env::var("TMPDIR") {
        writable.push(PathBuf::from(t));
    }
    let port = match (&p.net, full) {
        (Net::Proxy { port, .. }, false) => Some(*port),
        _ => None,
    };
    let abi = landlock_abi();
    if abi >= 1 {
        let rules = Rules {
            writable: &writable,
            sockets: &p.sockets,
            proxy_port: port,
            limit_net: !full,
        };
        if let Err(e) = landlock(abi, &rules) {
            fail("Landlock", &e);
        }
    } else if !full {
        fail("Landlock", "not available in this kernel");
    }
    let filter = Filter {
        // Unix sockets: the namespaces hide the host's (but those in
        // folders shown), Landlock 9+ refuses outside ones; without
        // either, none at all, unless some are needed.
        unix: full || abi >= 9 || !p.sockets.is_empty(),
        // Without a network namespace: TCP only (Landlock limits it to the
        // proxy), no UDP, SCTP or MPTCP that Landlock wouldn't see.
        tcp_only: !full,
    };
    let prog = seccomp_program(native_arch(), &filter);
    if let Err(e) = install_seccomp(&prog) {
        fail("seccomp", &e);
    }
}

#[cfg(target_env = "musl")]
type Resource = libc::c_int;
#[cfg(not(target_env = "musl"))]
type Resource = libc::__rlimit_resource_t;

/// Sets an rlimit (soft and hard), never above what it is.
fn set_limit(resource: Resource, value: u64) {
    // SAFETY: getrlimit/setrlimit with valid structs.
    unsafe {
        let mut cur: libc::rlimit = std::mem::zeroed();
        libc::getrlimit(resource, &mut cur);
        let v = (value as libc::rlim_t).min(cur.rlim_max);
        let new = libc::rlimit {
            rlim_cur: v,
            rlim_max: v,
        };
        libc::setrlimit(resource, &new);
    }
}

/// No core files; processes, memory and file size limits.
fn limit(p: &Policy, full: bool) {
    set_limit(libc::RLIMIT_CORE, 0);
    if let Some(n) = p.limits.processes() {
        // In the full sandbox's user namespace this counts only the
        // sandbox's processes; without one, all of yours, so add those.
        let n = if full { n } else { n + your_tasks() };
        set_limit(libc::RLIMIT_NPROC, n);
    }
    if let Some(m) = p.limits.memory() {
        // Data (heap and private mappings), not address space: runtimes
        // that reserve large ranges (Go, V8, the JVM) still start.
        set_limit(libc::RLIMIT_DATA, m);
    }
    if let Some(f) = p.limits.file_size() {
        set_limit(libc::RLIMIT_FSIZE, f);
    }
}

/// How many tasks (threads) your user has running now.
fn your_tasks() -> u64 {
    // SAFETY: getuid can't fail.
    let uid = unsafe { libc::getuid() }.to_string();
    let Ok(rd) = std::fs::read_dir("/proc") else {
        return 0;
    };
    let mut n = 0;
    for e in rd.flatten() {
        let Ok(status) = std::fs::read_to_string(e.path().join("status")) else {
            continue;
        };
        let field = |name: &str| {
            status
                .lines()
                .find_map(|l| l.strip_prefix(name))
                .map(str::trim)
                .unwrap_or("")
                .to_string()
        };
        if field("Uid:").split_whitespace().next() == Some(uid.as_str()) {
            n += field("Threads:").parse::<u64>().unwrap_or(1);
        }
    }
    n
}

/// Drops every capability (they only matter if you run cloak-code as
/// root, or in the full sandbox's user namespace before `exec`).
fn drop_capabilities() {
    #[repr(C)]
    struct Header {
        version: u32,
        pid: i32,
    }
    #[repr(C)]
    struct Data {
        effective: u32,
        permitted: u32,
        inheritable: u32,
    }
    // SAFETY: prctl and capset with valid, correctly sized structs.
    unsafe {
        for cap in 0..64 {
            libc::prctl(libc::PR_CAPBSET_DROP, cap, 0, 0, 0);
        }
        libc::prctl(
            libc::PR_CAP_AMBIENT,
            libc::PR_CAP_AMBIENT_CLEAR_ALL,
            0,
            0,
            0,
        );
        let h = Header {
            version: 0x2008_0522, // _LINUX_CAPABILITY_VERSION_3
            pid: 0,
        };
        let d = [
            Data {
                effective: 0,
                permitted: 0,
                inheritable: 0,
            },
            Data {
                effective: 0,
                permitted: 0,
                inheritable: 0,
            },
        ];
        if libc::syscall(libc::SYS_capset, &h as *const Header, d.as_ptr()) != 0 {
            fail("dropping capabilities", &errno());
        }
    }
}

/// Gives up the controlling terminal, if any (the restricted sandbox can't
/// start a new session: the command leads its own process group).
fn leave_terminal() {
    let tty = CString::new("/dev/tty").unwrap();
    // SAFETY: open, ioctl and close on our own fd.
    unsafe {
        let fd = libc::open(
            tty.as_ptr(),
            libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC,
        );
        if fd >= 0 {
            libc::ioctl(fd, libc::TIOCNOTTY);
            libc::close(fd);
        }
    }
}

// --- Landlock ---------------------------------------------------------------

const LL_EXECUTE: u64 = 1 << 0;
const LL_WRITE_FILE: u64 = 1 << 1;
const LL_READ_FILE: u64 = 1 << 2;
const LL_READ_DIR: u64 = 1 << 3;
const LL_REFER: u64 = 1 << 13;
const LL_TRUNCATE: u64 = 1 << 14;
const LL_IOCTL_DEV: u64 = 1 << 15;
const LL_RESOLVE_UNIX: u64 = 1 << 16;
const LL_CONNECT_TCP: u64 = 1 << 1;
const LL_BIND_UDP: u64 = 1 << 2;
const LL_SEND_UDP: u64 = 1 << 3;
const LL_SCOPE_ABSTRACT_UNIX: u64 = 1 << 0;
const LL_SCOPE_SIGNAL: u64 = 1 << 1;

/// The Landlock ABI version (0: none).
pub fn landlock_abi() -> i64 {
    // SAFETY: the documented version query (null attr, size 0, flag 1).
    let v = unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            std::ptr::null::<u8>(),
            0usize,
            1u32,
        )
    };
    v.max(0)
}

/// The file-system accesses handled at an ABI version.
pub fn handled_fs(abi: i64) -> u64 {
    // Bits 0..=12 since ABI 1; REFER from 2, TRUNCATE from 3, IOCTL_DEV
    // from 5, RESOLVE_UNIX from 9.
    let mut a = (1u64 << 13) - 1;
    if abi >= 2 {
        a |= LL_REFER;
    }
    if abi >= 3 {
        a |= LL_TRUNCATE;
    }
    if abi >= 5 {
        a |= LL_IOCTL_DEV;
    }
    if abi >= 9 {
        a |= LL_RESOLVE_UNIX;
    }
    a
}

/// The scopes at an ABI version: no signals to, and no abstract Unix
/// sockets of, processes outside the sandbox (6+).
pub fn scopes(abi: i64) -> u64 {
    if abi >= 6 {
        LL_SCOPE_ABSTRACT_UNIX | LL_SCOPE_SIGNAL
    } else {
        0
    }
}

/// The network accesses handled without a network namespace: TCP
/// connections (4+; the proxy's port allowed), UDP (10+; none allowed).
pub fn handled_net(abi: i64, limit_net: bool) -> u64 {
    let mut n = 0;
    if limit_net && abi >= 4 {
        n |= LL_CONNECT_TCP;
    }
    if limit_net && abi >= 10 {
        n |= LL_BIND_UDP | LL_SEND_UDP;
    }
    n
}

/// What a writable folder allows: everything handled, but connecting to
/// Unix sockets made outside (only the policy's `sockets`).
fn write_access(abi: i64) -> u64 {
    handled_fs(abi) & !LL_RESOLVE_UNIX
}

/// What everywhere else allows: reading and running.
fn read_access() -> u64 {
    LL_EXECUTE | LL_READ_FILE | LL_READ_DIR
}

#[repr(C)]
struct RulesetAttr {
    handled_access_fs: u64,
    handled_access_net: u64,
    scoped: u64,
}

/// What Landlock allows.
struct Rules<'a> {
    writable: &'a [PathBuf],
    sockets: &'a [PathBuf],
    proxy_port: Option<u16>,
    limit_net: bool,
}

#[repr(C, packed)]
struct PathBeneath {
    allowed_access: u64,
    parent_fd: i32,
}

#[repr(C)]
struct NetPort {
    allowed_access: u64,
    port: u64,
}

fn landlock(abi: i64, rules: &Rules) -> Result<(), String> {
    let handled = handled_fs(abi);
    let net = handled_net(abi, rules.limit_net);
    let attr = RulesetAttr {
        handled_access_fs: handled,
        handled_access_net: net,
        scoped: scopes(abi),
    };
    let size = if abi >= 6 {
        24usize
    } else if abi >= 4 {
        16
    } else {
        8
    };
    // SAFETY: the attr struct outlives the call; size matches the ABI.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            &attr as *const RulesetAttr,
            size,
            0u32,
        )
    };
    if fd < 0 {
        return Err(format!("create_ruleset: {}", errno()));
    }
    let fd = fd as i32;
    let add_path = |path: &Path, access: u64| -> Result<(), String> {
        let c = cs(path);
        // SAFETY: O_PATH open of a path; closed below.
        let pfd = unsafe { libc::open(c.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
        if pfd < 0 {
            return Ok(()); // gone: nothing to allow
        }
        let is_dir = path.is_dir();
        let access = if is_dir {
            access
        } else {
            access
                & (LL_EXECUTE
                    | LL_WRITE_FILE
                    | LL_READ_FILE
                    | LL_TRUNCATE
                    | LL_IOCTL_DEV
                    | LL_RESOLVE_UNIX)
        } & handled;
        let rule = PathBeneath {
            allowed_access: access,
            parent_fd: pfd,
        };
        // SAFETY: valid rule struct and fds.
        let r = unsafe {
            libc::syscall(
                libc::SYS_landlock_add_rule,
                fd,
                1u32,
                &rule as *const PathBeneath,
                0u32,
            )
        };
        unsafe { libc::close(pfd) };
        if r != 0 {
            return Err(format!("add_rule {}: {}", path.display(), errno()));
        }
        Ok(())
    };
    add_path(Path::new("/"), read_access())?;
    for w in rules.writable {
        add_path(w, write_access(abi))?;
    }
    for s in rules.sockets {
        add_path(s, read_access() | LL_RESOLVE_UNIX)?;
    }
    add_path(
        Path::new("/dev"),
        read_access() | LL_WRITE_FILE | LL_TRUNCATE | LL_IOCTL_DEV,
    )?;
    if net & LL_CONNECT_TCP != 0
        && let Some(port) = rules.proxy_port
    {
        let rule = NetPort {
            allowed_access: LL_CONNECT_TCP,
            port: port as u64,
        };
        // SAFETY: valid rule struct.
        let r = unsafe {
            libc::syscall(
                libc::SYS_landlock_add_rule,
                fd,
                2u32,
                &rule as *const NetPort,
                0u32,
            )
        };
        if r != 0 {
            return Err(format!("add_rule (port): {}", errno()));
        }
    }
    // SAFETY: restricting ourselves with the ruleset.
    let r = unsafe { libc::syscall(libc::SYS_landlock_restrict_self, fd, 0u32) };
    unsafe { libc::close(fd) };
    if r != 0 {
        return Err(format!("restrict_self: {}", errno()));
    }
    Ok(())
}

// --- seccomp ----------------------------------------------------------------

/// A classic BPF instruction.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Insn {
    code: u16,
    jt: u8,
    jf: u8,
    k: u32,
}

const LD_W_ABS: u16 = 0x20;
const JEQ_K: u16 = 0x15;
const JGE_K: u16 = 0x35;
const JSET_K: u16 = 0x45;
const RET_K: u16 = 0x06;
/// Allow the call.
pub const RET_ALLOW: u32 = 0x7fff_0000;
/// Fail it with an errno.
pub const RET_ERRNO: u32 = 0x0005_0000;
/// Kill the process.
pub const RET_KILL: u32 = 0x8000_0000;
/// x86-64's audit architecture.
pub const ARCH_X86_64: u32 = 0xc000_003e;
/// AArch64's.
pub const ARCH_AARCH64: u32 = 0xc000_00b7;

/// This machine's audit architecture.
pub fn native_arch() -> u32 {
    if cfg!(target_arch = "aarch64") {
        ARCH_AARCH64
    } else {
        ARCH_X86_64
    }
}

/// The system calls refused (with EPERM).
pub fn denied() -> Vec<i64> {
    let mut v = vec![
        libc::SYS_mount,
        libc::SYS_umount2,
        libc::SYS_pivot_root,
        libc::SYS_unshare,
        libc::SYS_setns,
        libc::SYS_bpf,
        libc::SYS_perf_event_open,
        libc::SYS_init_module,
        libc::SYS_finit_module,
        libc::SYS_delete_module,
        libc::SYS_kexec_load,
        libc::SYS_kexec_file_load,
        libc::SYS_keyctl,
        libc::SYS_add_key,
        libc::SYS_request_key,
        libc::SYS_userfaultfd,
        libc::SYS_io_uring_setup,
        libc::SYS_io_uring_enter,
        libc::SYS_io_uring_register,
        libc::SYS_open_by_handle_at,
        libc::SYS_swapon,
        libc::SYS_swapoff,
        libc::SYS_reboot,
        libc::SYS_acct,
        libc::SYS_quotactl,
        libc::SYS_syslog,
        libc::SYS_fsopen,
        libc::SYS_fsmount,
        libc::SYS_fsconfig,
        libc::SYS_fspick,
        libc::SYS_move_mount,
        libc::SYS_open_tree,
        libc::SYS_mount_setattr,
        libc::SYS_chroot,
        libc::SYS_vhangup,
    ];
    #[cfg(target_arch = "x86_64")]
    v.extend([libc::SYS_iopl, libc::SYS_ioperm]);
    v
}

/// Namespace flags `clone` may not use.
const NS_FLAGS: u32 = (libc::CLONE_NEWUSER
    | libc::CLONE_NEWNS
    | libc::CLONE_NEWPID
    | libc::CLONE_NEWNET
    | libc::CLONE_NEWIPC
    | libc::CLONE_NEWUTS
    | libc::CLONE_NEWCGROUP) as u32;

/// What the filter allows beyond the basics.
#[derive(Clone, Copy, Debug, Default)]
pub struct Filter {
    /// Unix sockets (`socket(AF_UNIX)`; `socketpair` always works).
    pub unix: bool,
    /// IP sockets only for TCP (no UDP, raw, SCTP or MPTCP).
    pub tcp_only: bool,
}

/// `ioctl`s refused: pushing input into a terminal (TIOCSTI), and the
/// Linux console's paste and other tricks (TIOCLINUX).
pub const DENIED_IOCTLS: &[u32] = &[libc::TIOCSTI as u32, libc::TIOCLINUX as u32];

const ALU_AND_K: u16 = 0x54;

/// A small block of BPF, its jumps given as indexes within the block
/// (`None`: the next instruction). Must end with a return.
fn block(items: &[(u16, Option<usize>, Option<usize>, u32)]) -> Vec<Insn> {
    items
        .iter()
        .enumerate()
        .map(|(i, &(code, jt, jf, k))| {
            let rel = |t: Option<usize>| t.map_or(0, |t| (t - i - 1) as u8);
            Insn {
                code,
                jt: rel(jt),
                jf: rel(jf),
                k,
            }
        })
        .collect()
}

/// The offset of argument `n`'s low 32 bits in `seccomp_data` (both
/// architectures are little-endian; the kernel reads these as ints).
fn arg(n: u32) -> u32 {
    16 + 8 * n
}

/// The filter: other architectures killed, the denied calls failing with
/// EPERM, `clone` with namespace flags failing, `clone3` answering ENOSYS
/// (so libc falls back to `clone`, whose flags can be checked), TIOCSTI
/// and TIOCLINUX refused, sockets only of the families allowed.
pub fn seccomp_program(arch: u32, f: &Filter) -> Vec<Insn> {
    let ins = |code, jt, jf, k| Insn { code, jt, jf, k };
    let eperm = RET_ERRNO | libc::EPERM as u32;
    let eafnosupport = RET_ERRNO | libc::EAFNOSUPPORT as u32;
    let mut p = vec![
        ins(LD_W_ABS, 0, 0, 4),
        ins(JEQ_K, 1, 0, arch),
        ins(RET_K, 0, 0, RET_KILL),
        ins(LD_W_ABS, 0, 0, 0),
    ];
    if arch == ARCH_X86_64 {
        // The x32 ABI's numbers: refuse them all.
        p.push(ins(JGE_K, 0, 1, 0x4000_0000));
        p.push(ins(RET_K, 0, 0, RET_ERRNO | libc::EPERM as u32));
    }
    for nr in denied() {
        p.push(ins(JEQ_K, 0, 1, nr as u32));
        p.push(ins(RET_K, 0, 0, RET_ERRNO | libc::EPERM as u32));
    }
    p.push(ins(JEQ_K, 0, 1, libc::SYS_clone3 as u32));
    p.push(ins(RET_K, 0, 0, RET_ERRNO | libc::ENOSYS as u32));
    let mut case = |nr: i64, b: Vec<Insn>| {
        p.push(ins(JEQ_K, 0, b.len() as u8, nr as u32));
        p.extend(b);
    };
    // clone: its flags are the first argument on both architectures.
    case(
        libc::SYS_clone,
        block(&[
            (LD_W_ABS, None, None, arg(0)),
            (JSET_K, None, Some(3), NS_FLAGS),
            (RET_K, None, None, eperm),
            (RET_K, None, None, RET_ALLOW),
        ]),
    );
    // ioctl: the request is the second argument (an unsigned int: the
    // kernel ignores the high bits, so only the low ones are compared).
    let mut io = vec![(LD_W_ABS, None, None, arg(1))];
    let deny_at = 1 + DENIED_IOCTLS.len() + 1;
    for r in DENIED_IOCTLS {
        io.push((JEQ_K, Some(deny_at), None, *r));
    }
    io.push((RET_K, None, None, RET_ALLOW));
    io.push((RET_K, None, None, eperm));
    case(libc::SYS_ioctl, block(&io));
    // socket(domain, type, protocol).
    let unix_ret = if f.unix { RET_ALLOW } else { eperm };
    let sock = if f.tcp_only {
        block(&[
            (LD_W_ABS, None, None, arg(0)),
            (JEQ_K, Some(13), None, libc::AF_UNIX as u32),
            (JEQ_K, Some(14), None, libc::AF_NETLINK as u32),
            (JEQ_K, Some(6), None, libc::AF_INET as u32),
            (JEQ_K, Some(6), None, libc::AF_INET6 as u32),
            (RET_K, None, None, eafnosupport),
            // 6: IP: a stream (whatever SOCK_NONBLOCK/CLOEXEC), TCP.
            (LD_W_ABS, None, None, arg(1)),
            (ALU_AND_K, None, None, 0xf),
            (JEQ_K, None, Some(12), libc::SOCK_STREAM as u32),
            (LD_W_ABS, None, None, arg(2)),
            (JEQ_K, Some(14), None, 0),
            (JEQ_K, Some(14), None, libc::IPPROTO_TCP as u32),
            (RET_K, None, None, eperm),
            (RET_K, None, None, unix_ret),
            (RET_K, None, None, RET_ALLOW),
        ])
    } else {
        block(&[
            (LD_W_ABS, None, None, arg(0)),
            (JEQ_K, Some(6), None, libc::AF_UNIX as u32),
            (JEQ_K, Some(7), None, libc::AF_NETLINK as u32),
            (JEQ_K, Some(7), None, libc::AF_INET as u32),
            (JEQ_K, Some(7), None, libc::AF_INET6 as u32),
            (RET_K, None, None, eafnosupport),
            (RET_K, None, None, unix_ret),
            (RET_K, None, None, RET_ALLOW),
        ])
    };
    case(libc::SYS_socket, sock);
    // socketpair: Unix only (a connected pair reaches nothing outside).
    case(
        libc::SYS_socketpair,
        block(&[
            (LD_W_ABS, None, None, arg(0)),
            (JEQ_K, None, Some(3), libc::AF_UNIX as u32),
            (RET_K, None, None, RET_ALLOW),
            (RET_K, None, None, eafnosupport),
        ]),
    );
    p.push(ins(RET_K, 0, 0, RET_ALLOW));
    p
}

fn install_seccomp(prog: &[Insn]) -> Result<(), String> {
    #[repr(C)]
    struct Fprog {
        len: u16,
        filter: *const Insn,
    }
    let f = Fprog {
        len: prog.len() as u16,
        filter: prog.as_ptr(),
    };
    // SAFETY: the program outlives the call; no_new_privs is set.
    let r = unsafe {
        libc::prctl(
            libc::PR_SET_SECCOMP,
            libc::SECCOMP_MODE_FILTER as libc::c_ulong,
            &f as *const Fprog,
            0,
            0,
        )
    };
    if r != 0 {
        return Err(errno());
    }
    Ok(())
}

/// Runs a filter on (arch, nr, arguments), as the kernel would: for tests.
pub fn run_filter(prog: &[Insn], arch: u32, nr: u32, args: &[u64]) -> u32 {
    let mut data = [0u8; 64];
    data[0..4].copy_from_slice(&nr.to_le_bytes());
    data[4..8].copy_from_slice(&arch.to_le_bytes());
    for (n, a) in args.iter().take(6).enumerate() {
        data[16 + 8 * n..24 + 8 * n].copy_from_slice(&a.to_le_bytes());
    }
    let mut acc: u32 = 0;
    let mut pc = 0usize;
    while pc < prog.len() {
        let i = prog[pc];
        match i.code {
            LD_W_ABS => {
                let k = i.k as usize;
                acc = u32::from_le_bytes(data[k..k + 4].try_into().unwrap());
            }
            ALU_AND_K => acc &= i.k,
            JEQ_K | JGE_K | JSET_K => {
                let hit = match i.code {
                    JEQ_K => acc == i.k,
                    JGE_K => acc >= i.k,
                    _ => acc & i.k != 0,
                };
                pc += if hit { i.jt as usize } else { i.jf as usize };
            }
            RET_K => return i.k,
            _ => return RET_KILL,
        }
        pc += 1;
    }
    RET_KILL
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cpuinfo_without_serials() {
        let text = "processor\t: 0\nmodel name\t: AMD Ryzen\nmicrocode\t: 0xa201030\n\
                    flags\t\t: fpu sse2\nSerial\t\t: 00000000deadbeef\n";
        let n = neutral_cpuinfo(text);
        assert_eq!(
            n,
            "processor\t: 0\nmodel name\t: AMD Ryzen\nflags\t\t: fpu sse2\n"
        );
    }

    #[test]
    fn neutral_users_and_groups() {
        let passwd = "root:x:0:0:root:/root:/bin/bash\n\
                      zqxann:x:1000:1000:Ann Z:/home/zqxann:/bin/zsh\n\
                      bob:x:1001:1001::/home/bob:/bin/sh\n\
                      nobody:x:65534:65534::/:/usr/bin/nologin\n";
        let p = neutral_passwd(passwd, 1000, "user", None);
        assert_eq!(
            p,
            "root:x:0:0:root:/root:/bin/bash\nuser:x:1000:1000::/home/zqxann:/bin/zsh\n\
             nobody:x:65534:65534::/:/usr/bin/nologin\n"
        );
        assert!(!p.contains("Ann") && !p.contains("bob"));
        let group = "wheel:x:10:zqxann,root\nadm:x:4:bob\nzqxann:x:1000:\nbob:x:1001:\n";
        let g = neutral_group(group, 1000, &people(passwd), "user");
        assert_eq!(g, "wheel:x:10:root\nadm:x:4:\nuser:x:1000:\n");
    }

    /// The files /etc gets: the persona's names, zone and language; the
    /// real time zone and locale only with `real_locale`.
    #[test]
    fn etc_shows_the_persona() {
        let mut p = Policy::new(Path::new("/w"), Vec::new(), Net::None);
        p.persona = cloak_reqwest::persona::Persona {
            timezone: "Europe/Zurich".into(),
            locale: "de-CH".into(),
            user: "ann".into(),
            hostname: "box".into(),
        };
        let read = |f: &str| match f {
            "/etc/passwd" => "zqxann:x:1000:1000:Ann Z:/home/zqxann:/bin/zsh\n".to_string(),
            "/etc/group" => "zqxann:x:1000:\n".to_string(),
            "/etc/hosts" => "127.0.1.1 realbox\n".to_string(),
            _ => String::new(),
        };
        let files = etc_files(&p, &read, &|_| true, Some("realbox"), 1000, 1000);
        let get = |n: &str| &files.iter().find(|(m, _)| *m == n).unwrap().1;
        assert_eq!(get("hostname"), &EtcFile::Text("box\n".into()));
        assert_eq!(get("timezone"), &EtcFile::Text("Europe/Zurich\n".into()));
        assert_eq!(
            get("locale.conf"),
            &EtcFile::Text("LANG=de_CH.UTF-8\n".into())
        );
        assert_eq!(
            get("localtime"),
            &EtcFile::Link("/usr/share/zoneinfo/Europe/Zurich".into())
        );
        let all = format!("{files:?}");
        assert!(!all.contains("zqxann") && !all.contains("realbox"), "{all}");
        assert!(all.contains("ann:x:1000"), "{all}");
        // No zone files: a UTC one.
        let files = etc_files(&p, &read, &|_| false, None, 1000, 1000);
        assert!(files.contains(&("localtime", EtcFile::Bytes(UTC_TZIF))));
        p.real_locale = true;
        let files = etc_files(&p, &read, &|_| true, None, 1000, 1000);
        assert!(
            !files
                .iter()
                .any(|(n, _)| ["localtime", "timezone", "locale.conf"].contains(n))
        );
    }

    const EPERM: u32 = RET_ERRNO | libc::EPERM as u32;
    const EAFNOSUPPORT: u32 = RET_ERRNO | libc::EAFNOSUPPORT as u32;

    fn both_filters() -> [(Filter, Vec<Insn>); 2] {
        let arch = native_arch();
        let full = Filter {
            unix: true,
            tcp_only: false,
        };
        let restricted = Filter {
            unix: false,
            tcp_only: true,
        };
        [
            (full, seccomp_program(arch, &full)),
            (restricted, seccomp_program(arch, &restricted)),
        ]
    }

    #[test]
    fn filter_denies_what_it_should() {
        let arch = native_arch();
        for (_, p) in both_filters() {
            for nr in [
                libc::SYS_mount,
                libc::SYS_bpf,
                libc::SYS_unshare,
                libc::SYS_setns,
                libc::SYS_io_uring_setup,
                libc::SYS_keyctl,
                libc::SYS_add_key,
                libc::SYS_request_key,
                libc::SYS_chroot,
                libc::SYS_open_tree,
                libc::SYS_userfaultfd,
                libc::SYS_perf_event_open,
            ] {
                assert_eq!(run_filter(&p, arch, nr as u32, &[]), EPERM, "{nr}");
            }
            for nr in [
                libc::SYS_read,
                libc::SYS_write,
                libc::SYS_openat,
                libc::SYS_execve,
                libc::SYS_ptrace,
                libc::SYS_memfd_create,
            ] {
                assert_eq!(run_filter(&p, arch, nr as u32, &[]), RET_ALLOW, "{nr}");
            }
            // clone: threads and forks yes, new namespaces no.
            let clone = libc::SYS_clone as u32;
            let thread = (libc::CLONE_VM | libc::CLONE_THREAD | libc::CLONE_SIGHAND) as u64;
            assert_eq!(run_filter(&p, arch, clone, &[thread]), RET_ALLOW);
            assert_eq!(
                run_filter(&p, arch, clone, &[libc::SIGCHLD as u64]),
                RET_ALLOW
            );
            for ns in [
                libc::CLONE_NEWUSER,
                libc::CLONE_NEWNS,
                libc::CLONE_NEWNET,
                libc::CLONE_NEWPID,
            ] {
                assert_eq!(run_filter(&p, arch, clone, &[ns as u64]), EPERM);
            }
            assert_eq!(
                run_filter(&p, arch, libc::SYS_clone3 as u32, &[]),
                RET_ERRNO | libc::ENOSYS as u32
            );
            // Another architecture: killed.
            let other = if arch == ARCH_X86_64 {
                ARCH_AARCH64
            } else {
                ARCH_X86_64
            };
            assert_eq!(run_filter(&p, other, libc::SYS_read as u32, &[]), RET_KILL);
            if arch == ARCH_X86_64 {
                assert_eq!(
                    run_filter(&p, arch, 0x4000_0000 + libc::SYS_read as u32, &[]),
                    EPERM
                );
            }
        }
    }

    #[test]
    // (The ioctl numbers' type differs between targets.)
    #[allow(clippy::unnecessary_cast)]
    fn filter_refuses_terminal_injection() {
        let arch = native_arch();
        let ioctl = libc::SYS_ioctl as u32;
        for (_, p) in both_filters() {
            for r in [libc::TIOCSTI as u64, libc::TIOCLINUX as u64] {
                assert_eq!(run_filter(&p, arch, ioctl, &[0, r]), EPERM);
                // High bits set: the kernel ignores them, so must we.
                assert_eq!(run_filter(&p, arch, ioctl, &[0, r | 1 << 32]), EPERM);
            }
            for r in [
                libc::TIOCGWINSZ as u64,
                libc::FIONREAD as u64,
                libc::TCGETS as u64,
            ] {
                assert_eq!(run_filter(&p, arch, ioctl, &[1, r]), RET_ALLOW);
            }
        }
    }

    #[test]
    fn filter_limits_sockets() {
        let arch = native_arch();
        let socket = libc::SYS_socket as u32;
        let pair = libc::SYS_socketpair as u32;
        let (unix, inet, inet6, netlink) = (
            libc::AF_UNIX as u64,
            libc::AF_INET as u64,
            libc::AF_INET6 as u64,
            libc::AF_NETLINK as u64,
        );
        let stream = (libc::SOCK_STREAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK) as u64;
        let dgram = libc::SOCK_DGRAM as u64;
        for (f, p) in both_filters() {
            // Other families: refused, as if they didn't exist.
            for fam in [
                libc::AF_VSOCK,
                libc::AF_PACKET,
                libc::AF_BLUETOOTH,
                libc::AF_ALG,
                libc::AF_TIPC,
                libc::AF_RDS,
                libc::AF_XDP,
                libc::AF_CAN,
            ] {
                assert_eq!(
                    run_filter(&p, arch, socket, &[fam as u64, stream, 0]),
                    EAFNOSUPPORT,
                    "{fam}"
                );
            }
            assert_eq!(
                run_filter(&p, arch, socket, &[netlink, dgram, 0]),
                RET_ALLOW
            );
            assert_eq!(
                run_filter(&p, arch, socket, &[unix, stream, 0]),
                if f.unix { RET_ALLOW } else { EPERM }
            );
            assert_eq!(run_filter(&p, arch, pair, &[unix, stream, 0]), RET_ALLOW);
            assert_eq!(run_filter(&p, arch, pair, &[inet, stream, 0]), EAFNOSUPPORT);
            for fam in [inet, inet6] {
                assert_eq!(run_filter(&p, arch, socket, &[fam, stream, 0]), RET_ALLOW);
                assert_eq!(
                    run_filter(&p, arch, socket, &[fam, stream, libc::IPPROTO_TCP as u64]),
                    RET_ALLOW
                );
                let other = if f.tcp_only { EPERM } else { RET_ALLOW };
                assert_eq!(run_filter(&p, arch, socket, &[fam, dgram, 0]), other);
                assert_eq!(
                    run_filter(&p, arch, socket, &[fam, stream, libc::IPPROTO_SCTP as u64]),
                    other
                );
                assert_eq!(
                    run_filter(&p, arch, socket, &[fam, stream, libc::IPPROTO_MPTCP as u64]),
                    other
                );
                assert_eq!(
                    run_filter(&p, arch, socket, &[fam, libc::SOCK_RAW as u64, 1]),
                    other
                );
            }
        }
    }

    #[test]
    fn landlock_access_sets() {
        assert_eq!(handled_fs(1), (1 << 13) - 1);
        assert!(handled_fs(3) & LL_TRUNCATE != 0);
        assert!(handled_fs(2) & LL_TRUNCATE == 0);
        assert!(handled_fs(8) & LL_RESOLVE_UNIX == 0);
        assert!(handled_fs(9) & LL_RESOLVE_UNIX != 0);
        // Writable folders never allow connecting to outside sockets.
        assert_eq!(write_access(11) & LL_RESOLVE_UNIX, 0);
        assert_eq!(read_access() & LL_WRITE_FILE, 0);
        assert_eq!(scopes(5), 0);
        assert_eq!(scopes(6), LL_SCOPE_ABSTRACT_UNIX | LL_SCOPE_SIGNAL);
        assert_eq!(handled_net(11, false), 0);
        assert_eq!(handled_net(3, true), 0);
        assert_eq!(handled_net(4, true), LL_CONNECT_TCP);
        assert_eq!(
            handled_net(10, true),
            LL_CONNECT_TCP | LL_BIND_UDP | LL_SEND_UDP
        );
        assert_eq!(std::mem::size_of::<PathBeneath>(), 12);
        assert_eq!(std::mem::size_of::<RulesetAttr>(), 24);
    }

    #[test]
    fn jobs_round_trip() {
        let p = Policy::new(Path::new("/w"), vec![], Net::None);
        let j = Job {
            policy: p,
            full: true,
            argv: vec!["true".into()],
            cwd: "/w".into(),
            devices: Plan::default(),
        };
        let s = serde_json::to_string(&j).unwrap();
        let back: Job = serde_json::from_str(&s).unwrap();
        assert!(back.full && back.argv == ["true"]);
    }
}
