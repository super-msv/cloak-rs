//! Finding which process opened a connection, from /proc.

use std::net::{Ipv4Addr, SocketAddrV4};

use cloak_policy::Owner;

/// A socket from /proc/net/tcp{,6}: its uid and inode.
#[derive(Debug, PartialEq, Eq)]
pub struct Socket {
    pub uid: u32,
    pub inode: u64,
}

/// Finds the socket connecting `local` to `remote`.
pub fn find_socket(local: SocketAddrV4, remote: SocketAddrV4) -> Option<Socket> {
    for file in ["/proc/net/tcp", "/proc/net/tcp6"] {
        if let Ok(text) = std::fs::read_to_string(file)
            && let Some(s) = find_in(&text, local, remote)
        {
            return Some(s);
        }
    }
    None
}

/// Looks for the socket in the text of /proc/net/tcp or tcp6.
pub fn find_in(text: &str, local: SocketAddrV4, remote: SocketAddrV4) -> Option<Socket> {
    for line in text.lines().skip(1) {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 10 {
            continue;
        }
        if parse_addr(f[1]) == Some(local) && parse_addr(f[2]) == Some(remote) {
            return Some(Socket {
                uid: f[7].parse().ok()?,
                inode: f[9].parse().ok()?,
            });
        }
    }
    None
}

/// `0200590A:D431` (IPv4) or a 32-digit IPv4-mapped IPv6 address and port.
fn parse_addr(s: &str) -> Option<SocketAddrV4> {
    let (addr, port) = s.split_once(':')?;
    let port = u16::from_str_radix(port, 16).ok()?;
    let word = |hex: &str| u32::from_str_radix(hex, 16).ok().map(u32::to_ne_bytes);
    let ip = match addr.len() {
        8 => Ipv4Addr::from(word(addr)?),
        32 => {
            // ::ffff:a.b.c.d is stored as four native-endian words.
            let (w0, w1, w2) = (
                word(&addr[0..8])?,
                word(&addr[8..16])?,
                word(&addr[16..24])?,
            );
            if w0 != [0; 4] || w1 != [0; 4] || w2 != [0, 0, 0xff, 0xff] {
                return None;
            }
            Ipv4Addr::from(word(&addr[24..32])?)
        }
        _ => return None,
    };
    Some(SocketAddrV4::new(ip, port))
}

/// The process holding socket `inode` (the first one found, when several
/// share it).
pub fn find_pid(inode: u64) -> Option<u32> {
    let target = format!("socket:[{inode}]");
    // Our own process first: cheap, and the daemon's own connections must
    // be recognised.
    if has_fd(std::path::Path::new("/proc/self/fd"), &target) {
        return Some(std::process::id());
    }
    for entry in std::fs::read_dir("/proc").ok()?.flatten() {
        let name = entry.file_name();
        let Some(pid) = name.to_str().and_then(|n| n.parse::<u32>().ok()) else {
            continue;
        };
        if has_fd(&entry.path().join("fd"), &target) {
            return Some(pid);
        }
    }
    None
}

fn has_fd(dir: &std::path::Path, target: &str) -> bool {
    let Ok(fds) = std::fs::read_dir(dir) else {
        return false;
    };
    fds.flatten().any(|fd| {
        std::fs::read_link(fd.path())
            .ok()
            .is_some_and(|l| l.as_os_str() == target)
    })
}

/// The systemd unit in a /proc/PID/cgroup file: the innermost `.service` or
/// `.scope`.
pub fn unit_from_cgroup(text: &str) -> Option<String> {
    let path = text.lines().find_map(|l| l.strip_prefix("0::"))?;
    path.rsplit('/')
        .find(|c| c.ends_with(".service") || c.ends_with(".scope"))
        .map(str::to_string)
}

/// Everything known about the owner of the connection `local` → `remote`.
/// `with_process`: also find the process (slower: scans /proc).
pub fn owner(local: SocketAddrV4, remote: SocketAddrV4, with_process: bool) -> Option<Owner> {
    let socket = find_socket(local, remote)?;
    let mut owner = Owner {
        uid: socket.uid,
        ..Default::default()
    };
    if with_process && let Some(pid) = find_pid(socket.inode) {
        owner.pid = Some(pid);
        owner.exe = std::fs::read_link(format!("/proc/{pid}/exe"))
            .ok()
            .map(|p| {
                p.to_string_lossy()
                    .trim_end_matches(" (deleted)")
                    .to_string()
            });
        owner.unit = std::fs::read_to_string(format!("/proc/{pid}/cgroup"))
            .ok()
            .and_then(|t| unit_from_cgroup(&t));
    }
    Some(owner)
}

/// A user's name, or the uid as text.
pub fn user_name(uid: u32) -> String {
    // SAFETY: getpwuid's result is read at once, before any other call.
    let pw = unsafe { libc::getpwuid(uid) };
    if pw.is_null() {
        return uid.to_string();
    }
    unsafe { std::ffi::CStr::from_ptr((*pw).pw_name) }
        .to_string_lossy()
        .into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_proc_net_tcp() {
        // 10.89.0.2:54321 -> 198.18.0.5:443, uid 1000, inode 4242 (x86).
        let local = SocketAddrV4::new(Ipv4Addr::new(10, 89, 0, 2), 54321);
        let remote = SocketAddrV4::new(Ipv4Addr::new(198, 18, 0, 5), 443);
        let hex = |a: SocketAddrV4| {
            format!(
                "{:08X}:{:04X}",
                u32::from_ne_bytes(a.ip().octets()),
                a.port()
            )
        };
        let text = format!(
            "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n   \
             0: 0100007F:0277 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 111 1 0 100 0 0 10 0\n   \
             1: {} {} 02 00000001:00000000 01:00000064 00000000  1000        0 4242 1 0 100 0 0 10 -1\n",
            hex(local),
            hex(remote)
        );
        assert_eq!(
            find_in(&text, local, remote),
            Some(Socket {
                uid: 1000,
                inode: 4242
            })
        );
        assert_eq!(find_in(&text, remote, local), None);

        let mapped = format!(
            "header\n 0: 0000000000000000{:08X}{:08X}:{:04X} 0000000000000000{:08X}{:08X}:{:04X} 01 0:0 0:0 0 7 0 99\n",
            u32::from_ne_bytes([0, 0, 0xff, 0xff]),
            u32::from_ne_bytes(local.ip().octets()),
            local.port(),
            u32::from_ne_bytes([0, 0, 0xff, 0xff]),
            u32::from_ne_bytes(remote.ip().octets()),
            remote.port()
        );
        assert_eq!(
            find_in(&mapped, local, remote),
            Some(Socket { uid: 7, inode: 99 })
        );
    }

    #[test]
    fn finds_our_own_sockets() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let client = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (std::net::SocketAddr::V4(local), std::net::SocketAddr::V4(remote)) =
            (client.local_addr().unwrap(), client.peer_addr().unwrap())
        else {
            unreachable!()
        };
        let owner = owner(local, remote, true).expect("socket found");
        assert_eq!(owner.uid, unsafe { libc::getuid() });
        assert_eq!(owner.pid, Some(std::process::id()));
        assert!(owner.exe.is_some());
    }

    #[test]
    fn units_from_cgroups() {
        let t =
            "0::/user.slice/user-1000.slice/user@1000.service/app.slice/app-firefox-1234.scope\n";
        assert_eq!(
            unit_from_cgroup(t).as_deref(),
            Some("app-firefox-1234.scope")
        );
        assert_eq!(
            unit_from_cgroup("0::/system.slice/sshd.service").as_deref(),
            Some("sshd.service")
        );
        assert_eq!(unit_from_cgroup("0::/\n"), None);
    }
}
