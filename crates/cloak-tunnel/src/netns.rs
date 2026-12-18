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

/// Directories whose Unix sockets would let name lookups bypass the tunnel
/// (systemd-resolved, nscd). They are hidden inside the namespace.
const HIDE: &[&str] = &["/run/systemd/resolve", "/run/nscd"];

/// Config directories re-created with the user as owner. Inside the user
/// namespace, root-owned files appear to belong to `nobody`, and some programs
/// refuse such config files (OpenSSH: "Bad owner or permissions").
const REOWN: &[&str] = &["/etc/ssh"];

/// Starts `command` in a new namespace. Returns the running helper (which
/// becomes the program) and the TUN device carrying all of its traffic.
pub fn spawn(command: &[OsString]) -> io::Result<(Child, OwnedFd, TempFile)> {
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
pub fn child(fd: RawFd, resolv: &Path, command: &[OsString]) -> io::Error {
    let result = (|| -> io::Result<io::Error> {
        // SAFETY: the parent passed us this descriptor for exactly this use.
        let socket = unsafe { UnixStream::from_raw_fd(fd) };
        let (uid, gid) = (nix::unistd::getuid(), nix::unistd::getgid());

        unshare(CloneFlags::CLONE_NEWUSER | CloneFlags::CLONE_NEWNET | CloneFlags::CLONE_NEWNS)
            .map_err(|e| io::Error::other(format!("unshare: {e}")))?;
        // Map ourselves to ourselves, so files keep their owners and the
        // program runs as you, unprivileged.
        fs::write("/proc/self/setgroups", "deny")?;
        fs::write("/proc/self/uid_map", format!("{uid} {uid} 1"))?;
        fs::write("/proc/self/gid_map", format!("{gid} {gid} 1"))?;

        setup_dns(resolv)?;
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
        // `exec` only returns on failure.
        Ok(Command::new(program).args(args).exec())
    })();
    match result {
        Ok(exec_error) => exec_error,
        Err(e) => e,
    }
}

fn setup_dns(resolv: &Path) -> io::Result<()> {
    let none: Option<&str> = None;
    // Keep our mounts to ourselves.
    mount(none, "/", none, MsFlags::MS_REC | MsFlags::MS_PRIVATE, none)
        .map_err(|e| io::Error::other(format!("making mounts private: {e}")))?;
    for dir in HIDE {
        if Path::new(dir).is_dir() {
            mount(
                Some("tmpfs"),
                *dir,
                Some("tmpfs"),
                MsFlags::empty(),
                Some("mode=755"),
            )
            .map_err(|e| io::Error::other(format!("hiding {dir}: {e}")))?;
        }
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
