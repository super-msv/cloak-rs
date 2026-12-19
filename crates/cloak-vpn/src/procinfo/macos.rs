//! macOS: from libproc. The socket details come back as a C struct that
//! the libc crate doesn't describe, so the few fields needed are read from
//! the bytes at their offsets in `struct socket_fdinfo` (xnu's
//! `sys/proc_info.h`, 64-bit).

use std::net::{Ipv4Addr, SocketAddrV4};

use cloak_policy::Owner;

const PROC_PIDFDSOCKETINFO: libc::c_int = 3;
/// struct socket_fdinfo: proc_fileinfo (24 bytes), then socket_info, whose
/// protocol union starts 240 bytes in.
const SOI_KIND: usize = 24 + 232;
const SOI_PROTO: usize = 24 + 240;
const SOCKINFO_TCP: i32 = 2;
// struct in_sockinfo, inside the union (tcp_sockinfo starts with it).
const INSI_FPORT: usize = SOI_PROTO;
const INSI_LPORT: usize = SOI_PROTO + 4;
const INSI_VFLAG: usize = SOI_PROTO + 24;
/// The IPv4 address sits in the last 4 bytes of a 16-byte in4in6_addr.
const INSI_FADDR4: usize = SOI_PROTO + 32 + 12;
const INSI_LADDR4: usize = SOI_PROTO + 48 + 12;
const INI_IPV4: u8 = 0x1;

fn i32_at(b: &[u8], at: usize) -> i32 {
    i32::from_ne_bytes(b[at..at + 4].try_into().unwrap())
}

/// A port stored network order in the low half of an int.
fn port_at(b: &[u8], at: usize) -> u16 {
    u16::from_be(i32_at(b, at) as u16)
}

fn ip_at(b: &[u8], at: usize) -> Ipv4Addr {
    Ipv4Addr::new(b[at], b[at + 1], b[at + 2], b[at + 3])
}

/// Whether process `pid` holds a TCP socket from `local` to `remote`.
fn holds(pid: libc::c_int, local: SocketAddrV4, remote: SocketAddrV4) -> bool {
    let size = std::mem::size_of::<libc::proc_fdinfo>();
    let mut fds: Vec<libc::proc_fdinfo> = Vec::with_capacity(256);
    loop {
        let bytes = (fds.capacity() * size) as libc::c_int;
        // SAFETY: the buffer has room for `bytes` bytes.
        let n = unsafe {
            libc::proc_pidinfo(
                pid,
                libc::PROC_PIDLISTFDS,
                0,
                fds.as_mut_ptr().cast(),
                bytes,
            )
        };
        if n <= 0 {
            return false;
        }
        if (n as usize) < fds.capacity() * size || fds.capacity() >= 1 << 16 {
            // SAFETY: the kernel wrote n bytes of proc_fdinfo records.
            unsafe { fds.set_len(n as usize / size) };
            break;
        }
        fds.reserve(fds.capacity() * 3);
    }
    let mut info = [0u8; 2048];
    for fd in fds {
        if fd.proc_fdtype != libc::PROX_FDTYPE_SOCKET as u32 {
            continue;
        }
        // SAFETY: the buffer has room for its length.
        let n = unsafe {
            libc::proc_pidfdinfo(
                pid,
                fd.proc_fd,
                PROC_PIDFDSOCKETINFO,
                info.as_mut_ptr().cast(),
                info.len() as libc::c_int,
            )
        };
        if n < (INSI_LADDR4 + 4) as libc::c_int {
            continue;
        }
        if i32_at(&info, SOI_KIND) != SOCKINFO_TCP || info[INSI_VFLAG] & INI_IPV4 == 0 {
            continue;
        }
        if port_at(&info, INSI_LPORT) == local.port()
            && port_at(&info, INSI_FPORT) == remote.port()
            && ip_at(&info, INSI_LADDR4) == *local.ip()
            && ip_at(&info, INSI_FADDR4) == *remote.ip()
        {
            return true;
        }
    }
    false
}

fn all_pids() -> Vec<libc::c_int> {
    // SAFETY: a null buffer asks for the count.
    let count = unsafe { libc::proc_listallpids(std::ptr::null_mut(), 0) };
    if count <= 0 {
        return Vec::new();
    }
    let mut pids: Vec<libc::c_int> = vec![0; count as usize + 64];
    let bytes = (pids.len() * std::mem::size_of::<libc::c_int>()) as libc::c_int;
    // SAFETY: the buffer has room for `bytes` bytes.
    let n = unsafe { libc::proc_listallpids(pids.as_mut_ptr().cast(), bytes) };
    pids.truncate(n.max(0) as usize);
    pids
}

fn uid_of(pid: libc::c_int) -> Option<u32> {
    // SAFETY: zeroed proc_bsdinfo is valid; the call fills it.
    let mut info: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
    let size = std::mem::size_of::<libc::proc_bsdinfo>() as libc::c_int;
    let n = unsafe {
        libc::proc_pidinfo(
            pid,
            libc::PROC_PIDTBSDINFO,
            0,
            (&mut info as *mut libc::proc_bsdinfo).cast(),
            size,
        )
    };
    (n == size).then_some(info.pbi_uid)
}

fn exe_of(pid: libc::c_int) -> Option<String> {
    let mut buf = vec![0u8; libc::PROC_PIDPATHINFO_MAXSIZE as usize];
    // SAFETY: the buffer has room for its length.
    let n = unsafe { libc::proc_pidpath(pid, buf.as_mut_ptr().cast(), buf.len() as u32) };
    if n <= 0 {
        return None;
    }
    buf.truncate(n as usize);
    String::from_utf8(buf).ok()
}

/// Everything known about the owner of the connection `local` → `remote`.
/// Finding it means looking through every process's sockets, so it's done
/// only when something needs it; `with_process` makes no difference here.
pub fn owner(local: SocketAddrV4, remote: SocketAddrV4, _with_process: bool) -> Option<Owner> {
    let me = std::process::id() as libc::c_int;
    let pid = if holds(me, local, remote) {
        me
    } else {
        all_pids()
            .into_iter()
            .filter(|&p| p > 0 && p != me)
            .find(|&p| holds(p, local, remote))?
    };
    Some(Owner {
        uid: uid_of(pid).unwrap_or(super::NO_UID),
        pid: Some(pid as u32),
        exe: exe_of(pid),
        ..Default::default()
    })
}

/// Every process this user may look at: pid and executable (no units on
/// macOS).
pub fn processes() -> Vec<(u32, String, Option<String>)> {
    all_pids()
        .into_iter()
        .filter(|&p| p > 0)
        .filter_map(|p| Some((p as u32, exe_of(p)?, None)))
        .collect()
}
