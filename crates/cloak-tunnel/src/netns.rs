//! Puts a program in its own network namespace whose only route is a TUN
//! device that we own.
//!
//! Without root this relies on unprivileged user namespaces: a helper (this
//! same binary, run as `cloak-tunnel __child`) creates a user + network +
//! mount namespace, sets up the TUN device inside it, hands the device's file
//! descriptor back over a Unix socket, points DNS at us, and then `exec`s the
//! program. Doing that work in a fresh single-threaded process, rather than in
//! a `pre_exec` hook of our multi-threaded runtime, keeps it simple and safe.
//!
//! Because the namespace has no other way out, if we stop, the program loses
//! its network: there is nothing to leak through.

use std::ffi::{CString, OsString};
use std::fs;
use std::io::{self, IoSlice, IoSliceMut};
use std::mem;
use std::net::Ipv4Addr;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command};

use nix::mount::{MsFlags, mount};
use nix::sched::{CloneFlags, unshare};
use nix::sys::socket::{ControlMessage, ControlMessageOwned, MsgFlags, recvmsg, sendmsg};

pub const TUN_NAME: &str = "tun0";
/// Our side of the TUN link, and the program's DNS server.
pub const GATEWAY: Ipv4Addr = Ipv4Addr::new(10, 89, 0, 1);
/// The program's address.
pub const CLIENT: Ipv4Addr = Ipv4Addr::new(10, 89, 0, 2);
pub const MTU: usize = 1500;

/// Unix sockets, and folders of them, that would let the program reach the
/// network around the tunnel through a program outside it: name lookups
/// (systemd-resolved, nscd, and resolved over the system D-Bus), the
/// system and session D-Bus (portals that open links in your browser, GVfs
/// and GIO fetching URLs), container engines that start containers on the
/// host's network, snapd, and systemd's user manager (`systemd-run --user`
/// starts programs outside). Hidden inside the namespace unless
/// `--allow-socket` names them. The display (X11, Wayland) and sound
/// (PulseAudio, PipeWire) stay. Abstract sockets need no hiding: they
/// belong to the network namespace.
const HIDE: &[&str] = &[
    "/run/systemd/resolve",
    "/run/nscd",
    "/run/dbus",
    "/var/run/dbus",
    "/run/docker.sock",
    "/var/run/docker.sock",
    "/run/docker",
    "/run/podman",
    "/run/containerd",
    "/run/snapd.socket",
    "/run/snapd-snap.socket",
];

/// The same in your runtime directory (/run/user/UID). gnupg: dirmngr
/// fetches keys; a fresh one starts inside the namespace instead.
const HIDE_RUNTIME: &[&str] = &["bus", "systemd", "podman", "docker.sock", "gnupg", "gvfsd"];

/// What's hidden from the program, and whether it may still use the
/// session and system D-Bus.
#[derive(Debug, PartialEq)]
struct Hidden {
    paths: Vec<PathBuf>,
    session_bus: bool,
    system_bus: bool,
}

/// Socket paths in a D-Bus address (`unix:path=/run/user/1000/bus,guid=…`,
/// several separated by `;`).
fn bus_paths(address: &str) -> Vec<PathBuf> {
    address
        .split(';')
        .filter_map(|a| a.strip_prefix("unix:"))
        .flat_map(|a| a.split(','))
        .filter_map(|kv| kv.strip_prefix("path="))
        .map(PathBuf::from)
        .collect()
}

/// What to hide, given your runtime directories, the session and system
/// bus addresses from the environment, and the paths you allowed.
fn to_hide(
    runtime_dirs: &[PathBuf],
    session_bus: Option<&str>,
    system_bus: Option<&str>,
    allowed: &[PathBuf],
) -> Hidden {
    let real = |p: &Path| p.canonicalize().unwrap_or_else(|_| p.to_path_buf());
    let allowed: Vec<PathBuf> = allowed.iter().map(|p| real(p)).collect();
    let session: Vec<PathBuf> = runtime_dirs
        .iter()
        .map(|d| d.join("bus"))
        .chain(session_bus.map(bus_paths).unwrap_or_default())
        .map(|p| real(&p))
        .collect();
    let system: Vec<PathBuf> = std::iter::once(PathBuf::from("/run/dbus/system_bus_socket"))
        .chain(system_bus.map(bus_paths).unwrap_or_default())
        .map(|p| real(&p))
        .collect();
    let mut paths: Vec<PathBuf> = Vec::new();
    let candidates = HIDE
        .iter()
        .map(PathBuf::from)
        .chain(
            runtime_dirs
                .iter()
                .flat_map(|d| HIDE_RUNTIME.iter().map(move |n| d.join(n))),
        )
        .chain(session.iter().cloned())
        .chain(system.iter().cloned());
    for p in candidates {
        let p = real(&p);
        // Allowing a socket keeps the folder it's in, and the reverse.
        let wanted = allowed
            .iter()
            .any(|a| a.starts_with(&p) || p.starts_with(a));
        if !wanted && !paths.contains(&p) {
            paths.push(p);
        }
    }
    // A bus stays usable only if every place it's reached through does.
    let usable = |bus: &[PathBuf]| bus.iter().all(|b| !paths.iter().any(|p| b.starts_with(p)));
    Hidden {
        session_bus: usable(&session),
        system_bus: usable(&system),
        paths,
    }
}

/// Config directories re-created with the user as owner. Inside the user
/// namespace, root-owned files appear to belong to `nobody`, and some programs
/// refuse such config files (OpenSSH: "Bad owner or permissions").
const REOWN: &[&str] = &["/etc/ssh"];

/// Starts `command` in a new namespace. Returns the running helper (which
/// becomes the program) and the TUN device carrying all of its traffic.
pub fn spawn(
    command: &[OsString],
    allow_socket: &[PathBuf],
) -> io::Result<(Child, OwnedFd, TempFile)> {
    let (ours, theirs) = UnixStream::pair()?;
    // The helper must inherit its end; Rust opens it close-on-exec.
    clear_cloexec(theirs.as_raw_fd())?;

    let resolv = TempFile::new(
        "resolv.conf",
        format!("# written by cloak-tunnel\nnameserver {GATEWAY}\n").as_bytes(),
    )?;
    let child = cloak_reqwest::envfile::scrub(&mut Command::new(std::env::current_exe()?))
        .args(crate::reexec_args())
        .arg("__child")
        .arg("--fd")
        .arg(theirs.as_raw_fd().to_string())
        .arg("--resolv")
        .arg(&resolv.path)
        .args(
            allow_socket
                .iter()
                .flat_map(|p| [OsString::from("--allow-socket"), p.into()]),
        )
        .arg("--")
        .args(command)
        .spawn()?;
    drop(theirs);

    let tun = receive_fd(&ours).map_err(|e| {
        io::Error::other(format!(
            "could not set up the network namespace ({e}); unprivileged user \
             namespaces must be enabled (sysctl kernel.unprivileged_userns_clone=1)"
        ))
    })?;
    Ok((child, tun, resolv))
}

/// The helper's side: never returns on success, because it becomes the
/// program.
pub fn child(
    fd: RawFd,
    resolv: &Path,
    allow_socket: &[PathBuf],
    command: &[OsString],
) -> io::Error {
    let result = (|| -> io::Result<io::Error> {
        // SAFETY: the parent passed us this descriptor for exactly this use.
        let socket = unsafe { UnixStream::from_raw_fd(fd) };
        let (uid, gid) = (nix::unistd::getuid(), nix::unistd::getgid());
        // Worked out before the mounts change what's there.
        let mut runtime_dirs = vec![PathBuf::from(format!("/run/user/{uid}"))];
        if let Some(d) = std::env::var_os("XDG_RUNTIME_DIR") {
            runtime_dirs.push(PathBuf::from(d));
        }
        let hidden = to_hide(
            &runtime_dirs,
            std::env::var("DBUS_SESSION_BUS_ADDRESS").ok().as_deref(),
            std::env::var("DBUS_SYSTEM_BUS_ADDRESS").ok().as_deref(),
            allow_socket,
        );

        unshare(CloneFlags::CLONE_NEWUSER | CloneFlags::CLONE_NEWNET | CloneFlags::CLONE_NEWNS)
            .map_err(|e| io::Error::other(format!("unshare: {e}")))?;
        // Map ourselves to ourselves, so files keep their owners and the
        // program runs as you, unprivileged.
        fs::write("/proc/self/setgroups", "deny")?;
        fs::write("/proc/self/uid_map", format!("{uid} {uid} 1"))?;
        fs::write("/proc/self/gid_map", format!("{gid} {gid} 1"))?;

        setup_dns(resolv, &hidden.paths)?;
        for dir in REOWN {
            // Best effort: a program that doesn't care still runs if this fails.
            if let Err(e) = reown(Path::new(dir)) {
                eprintln!("cloak-tunnel: warning: {dir}: {e}");
            }
        }
        let tun = create_tun()?;
        configure_network()?;
        send_fd(&socket, tun.as_raw_fd())?;
        drop(tun);
        drop(socket);

        let (program, args) = command
            .split_first()
            .ok_or_else(|| io::Error::other("no command"))?;
        let mut cmd = Command::new(program);
        cmd.args(args);
        if !hidden.session_bus {
            // Programs then don't look for the bus (or start their own).
            cmd.env("DBUS_SESSION_BUS_ADDRESS", "disabled:");
        }
        if !hidden.system_bus {
            cmd.env_remove("DBUS_SYSTEM_BUS_ADDRESS");
        }
        // `exec` only returns on failure.
        Ok(cmd.exec())
    })();
    match result {
        Ok(exec_error) => exec_error,
        Err(e) => e,
    }
}

fn setup_dns(resolv: &Path, hide: &[PathBuf]) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let none: Option<&str> = None;
    // Keep our mounts to ourselves.
    mount(none, "/", none, MsFlags::MS_REC | MsFlags::MS_PRIVATE, none)
        .map_err(|e| io::Error::other(format!("making mounts private: {e}")))?;
    for path in hide {
        // Folders get an empty one over them; a socket gets /dev/null,
        // which refuses connections. Gone already: inside a folder hidden
        // before it.
        let Ok(meta) = fs::symlink_metadata(path) else {
            continue;
        };
        let result = if meta.is_dir() {
            // Yours (gnupg wants its folder private), or the system's.
            let mode = if meta.permissions().mode() & 0o077 == 0 {
                "mode=700"
            } else {
                "mode=755"
            };
            mount(
                Some("tmpfs"),
                path,
                Some("tmpfs"),
                MsFlags::empty(),
                Some(mode),
            )
        } else {
            mount(Some("/dev/null"), path, none, MsFlags::MS_BIND, none)
        };
        result.map_err(|e| {
            io::Error::other(format!(
                "hiding {p}: {e} (to let the program use it, add --allow-socket {p})",
                p = path.display()
            ))
        })?;
    }
    // Point the resolver at us. /etc/resolv.conf is often a symlink into a
    // directory hidden above; then the link's target is recreated there.
    let target = Path::new("/etc/resolv.conf");
    let bind = |target: &Path| {
        mount(Some(resolv), target, none, MsFlags::MS_BIND, none)
            .map_err(|e| io::Error::other(format!("replacing {}: {e}", target.display())))
    };
    if bind(target).is_err() {
        let link = fs::read_link(target)?;
        let link = if link.is_absolute() {
            link
        } else {
            Path::new("/etc").join(link)
        };
        fs::write(&link, fs::read(resolv)?)?;
    }
    Ok(())
}

/// Replaces `dir` (inside our mount namespace only) with an in-memory copy
/// owned by us. Files we can't read, like SSH host private keys, are skipped.
fn reown(dir: &Path) -> io::Result<()> {
    if !dir.is_dir() {
        return Ok(());
    }
    enum Entry {
        Dir(PathBuf),
        File(PathBuf, Vec<u8>, u32),
        Link(PathBuf, PathBuf),
    }
    fn collect(root: &Path, rel: &Path, out: &mut Vec<Entry>) -> io::Result<()> {
        use std::os::unix::fs::PermissionsExt;
        for entry in fs::read_dir(root.join(rel))? {
            let entry = entry?;
            let rel = rel.join(entry.file_name());
            let path = root.join(&rel);
            let meta = fs::symlink_metadata(&path)?;
            // Links to files become copies: their targets are root-owned too.
            let target = fs::metadata(&path).ok();
            if meta.file_type().is_symlink() && !target.as_ref().is_some_and(|m| m.is_file()) {
                out.push(Entry::Link(rel, fs::read_link(&path)?));
            } else if meta.is_dir() {
                out.push(Entry::Dir(rel.clone()));
                collect(root, &rel, out)?;
            } else if let Some(target) = target.filter(|m| m.is_file())
                && let Ok(data) = fs::read(&path)
            {
                out.push(Entry::File(rel, data, target.permissions().mode() & 0o777));
            }
        }
        Ok(())
    }
    let mut entries = Vec::new();
    collect(dir, Path::new(""), &mut entries)?;

    mount(
        Some("tmpfs"),
        dir,
        Some("tmpfs"),
        MsFlags::empty(),
        Some("mode=755"),
    )
    .map_err(|e| io::Error::other(format!("mounting tmpfs: {e}")))?;
    for entry in entries {
        match entry {
            Entry::Dir(rel) => fs::create_dir_all(dir.join(rel))?,
            Entry::File(rel, data, mode) => {
                use std::os::unix::fs::PermissionsExt;
                let path = dir.join(rel);
                fs::write(&path, data)?;
                fs::set_permissions(&path, fs::Permissions::from_mode(mode))?;
            }
            Entry::Link(rel, target) => std::os::unix::fs::symlink(target, dir.join(rel))?,
        }
    }
    Ok(())
}

fn create_tun() -> io::Result<OwnedFd> {
    cloak_netstack::tun::open(TUN_NAME)
}

fn configure_network() -> io::Result<()> {
    let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: just opened.
    let sock = unsafe { OwnedFd::from_raw_fd(fd) };
    let sock = sock.as_raw_fd();

    set_up(sock, "lo")?;

    let mut req = ifreq(TUN_NAME);
    req.ifr_ifru.ifru_addr = sockaddr(CLIENT);
    ioctl(sock, libc::SIOCSIFADDR, &mut req, "setting tun address")?;
    let mut req = ifreq(TUN_NAME);
    req.ifr_ifru.ifru_netmask = sockaddr(Ipv4Addr::new(255, 255, 255, 0));
    ioctl(sock, libc::SIOCSIFNETMASK, &mut req, "setting tun netmask")?;
    let mut req = ifreq(TUN_NAME);
    req.ifr_ifru.ifru_mtu = MTU as libc::c_int;
    ioctl(sock, libc::SIOCSIFMTU, &mut req, "setting tun MTU")?;
    set_up(sock, TUN_NAME)?;

    // Default route: everything goes into the TUN device.
    let dev = CString::new(TUN_NAME).unwrap();
    let mut route: libc::rtentry = unsafe { mem::zeroed() };
    route.rt_dst = sockaddr(Ipv4Addr::UNSPECIFIED);
    route.rt_genmask = sockaddr(Ipv4Addr::UNSPECIFIED);
    route.rt_gateway = sockaddr(GATEWAY);
    route.rt_flags = libc::RTF_UP | libc::RTF_GATEWAY;
    route.rt_dev = dev.as_ptr() as *mut libc::c_char;
    ioctl(sock, libc::SIOCADDRT, &mut route, "adding default route")?;
    Ok(())
}

fn set_up(sock: RawFd, name: &str) -> io::Result<()> {
    let mut req = ifreq(name);
    ioctl(
        sock,
        libc::SIOCGIFFLAGS,
        &mut req,
        "reading interface flags",
    )?;
    unsafe { req.ifr_ifru.ifru_flags |= (libc::IFF_UP | libc::IFF_RUNNING) as libc::c_short };
    ioctl(sock, libc::SIOCSIFFLAGS, &mut req, "bringing interface up")
}

fn ifreq(name: &str) -> libc::ifreq {
    let mut req: libc::ifreq = unsafe { mem::zeroed() };
    for (dst, src) in req.ifr_name.iter_mut().zip(name.bytes()) {
        *dst = src as libc::c_char;
    }
    req
}

fn sockaddr(ip: Ipv4Addr) -> libc::sockaddr {
    let sin = libc::sockaddr_in {
        sin_family: libc::AF_INET as libc::sa_family_t,
        sin_port: 0,
        sin_addr: libc::in_addr {
            s_addr: u32::from_ne_bytes(ip.octets()),
        },
        sin_zero: [0; 8],
    };
    // SAFETY: sockaddr_in and sockaddr have the same size; this is how the
    // ioctl API expects IPv4 addresses.
    unsafe { mem::transmute(sin) }
}

fn ioctl<T>(fd: RawFd, request: libc::Ioctl, arg: &mut T, what: &str) -> io::Result<()> {
    if unsafe { libc::ioctl(fd, request, arg as *mut T) } < 0 {
        return Err(io::Error::other(format!(
            "{what}: {}",
            io::Error::last_os_error()
        )));
    }
    Ok(())
}

fn clear_cloexec(fd: RawFd) -> io::Result<()> {
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
    if flags < 0 || unsafe { libc::fcntl(fd, libc::F_SETFD, flags & !libc::FD_CLOEXEC) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn send_fd(socket: &UnixStream, fd: RawFd) -> io::Result<()> {
    let fds = [fd];
    sendmsg::<()>(
        socket.as_raw_fd(),
        &[IoSlice::new(b"t")],
        &[ControlMessage::ScmRights(&fds)],
        MsgFlags::empty(),
        None,
    )
    .map_err(io::Error::from)?;
    Ok(())
}

fn receive_fd(socket: &UnixStream) -> io::Result<OwnedFd> {
    let mut byte = [0u8; 1];
    let mut iov = [IoSliceMut::new(&mut byte)];
    let mut space = nix::cmsg_space!([RawFd; 1]);
    let msg = recvmsg::<()>(
        socket.as_raw_fd(),
        &mut iov,
        Some(&mut space),
        MsgFlags::empty(),
    )
    .map_err(io::Error::from)?;
    for cmsg in msg.cmsgs().map_err(io::Error::from)? {
        if let ControlMessageOwned::ScmRights(fds) = cmsg
            && let Some(&fd) = fds.first()
        {
            // SAFETY: the kernel just gave us this descriptor.
            return Ok(unsafe { OwnedFd::from_raw_fd(fd) });
        }
    }
    Err(io::Error::other(
        "the helper exited before handing over the TUN device",
    ))
}

/// A file in the user's runtime directory, removed on drop.
pub struct TempFile {
    pub path: PathBuf,
}

impl TempFile {
    fn new(name: &str, contents: &[u8]) -> io::Result<TempFile> {
        let dir = std::env::var_os("XDG_RUNTIME_DIR")
            .map(PathBuf::from)
            .filter(|d| d.is_dir())
            .unwrap_or_else(std::env::temp_dir);
        // A name nobody can guess, created fresh (never through a link
        // someone left in /tmp), readable only by us.
        let path = dir.join(format!(
            "cloak-tunnel-{}-{:016x}-{name}",
            std::process::id(),
            random()
        ));
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)?;
        // Removed again if writing fails.
        let temp = TempFile { path };
        io::Write::write_all(&mut file, contents)?;
        Ok(temp)
    }
}

/// 64 random bits (std seeds every `RandomState` from the OS).
fn random() -> u64 {
    use std::hash::{BuildHasher, Hasher};
    std::collections::hash_map::RandomState::new()
        .build_hasher()
        .finish()
}

impl Drop for TempFile {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn hides_sockets_that_reach_outside() {
        let rt = PathBuf::from("/nonexistent-cloak-test/run/user/1000");
        let h = to_hide(
            std::slice::from_ref(&rt),
            Some("unix:path=/nonexistent-cloak-test/tmp/dbus-x,guid=1;unix:abstract=/tmp/y"),
            None,
            &[],
        );
        for p in [
            "/run/dbus",
            "/run/podman",
            "/run/containerd",
            "/run/systemd/resolve",
            "/nonexistent-cloak-test/run/user/1000/bus",
            "/nonexistent-cloak-test/run/user/1000/systemd",
            "/nonexistent-cloak-test/run/user/1000/gnupg",
            "/nonexistent-cloak-test/tmp/dbus-x",
        ] {
            let p = Path::new(p).canonicalize().unwrap_or_else(|_| p.into());
            assert!(h.paths.contains(&p), "{p:?} not in {:?}", h.paths);
        }
        // Docker's socket, wherever /var/run leads.
        let docker = Path::new("/var/run/docker.sock");
        let docker = docker.canonicalize().unwrap_or_else(|_| docker.into());
        assert!(h.paths.contains(&docker));
        // The display and sound stay.
        for kept in ["wayland-0", "pulse", "pipewire-0"] {
            assert!(!h.paths.iter().any(|p| p.ends_with(kept)), "{kept}");
        }
        assert!(!h.session_bus && !h.system_bus);

        // Allowing the session bus keeps it (and its address).
        let h = to_hide(std::slice::from_ref(&rt), None, None, &[rt.join("bus")]);
        assert!(!h.paths.contains(&rt.join("bus")));
        assert!(h.session_bus && !h.system_bus);
        // Allowing the system bus's socket keeps its folder.
        let h = to_hide(
            &[],
            None,
            None,
            &[PathBuf::from("/run/dbus/system_bus_socket")],
        );
        let dbus = Path::new("/run/dbus");
        let dbus = dbus.canonicalize().unwrap_or_else(|_| dbus.into());
        assert!(!h.paths.contains(&dbus));
        assert!(h.system_bus);
    }

    #[test]
    fn reads_bus_addresses() {
        assert_eq!(
            bus_paths("unix:path=/run/user/1000/bus;unix:abstract=x,guid=2;tcp:host=a"),
            [PathBuf::from("/run/user/1000/bus")]
        );
        assert!(bus_paths("disabled:").is_empty());
    }

    #[test]
    fn temp_files_are_private_and_new() {
        let a = TempFile::new("t.conf", b"hi").unwrap();
        let b = TempFile::new("t.conf", b"there").unwrap();
        assert_ne!(a.path, b.path);
        assert_eq!(fs::read(&a.path).unwrap(), b"hi");
        let mode = fs::metadata(&a.path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        let path = a.path.clone();
        drop(a);
        assert!(!path.exists());
    }
}
