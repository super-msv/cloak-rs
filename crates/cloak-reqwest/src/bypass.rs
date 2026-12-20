//! Keeping cloak's own sockets out of a system-wide VPN route.
//!
//! When `cloak-vpn` sends the whole system into its TUN device, the packets
//! cloak itself sends (WireGuard to the VPN servers, and connections a rule
//! sends direct) must go around it, out of the real network card:
//!
//! - Linux: the socket carries a firewall mark that policy routing skips.
//! - macOS and Windows: the socket is pinned to the physical interface
//!   (`IP_BOUND_IF`, `IP_UNICAST_IF`). The index is shared so it can follow
//!   the network when it changes (Wi-Fi to Ethernet, say).

use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

/// How a socket is sent around the VPN route.
#[derive(Clone, Debug)]
pub enum Bypass {
    /// Linux `SO_MARK` (needs `CAP_NET_ADMIN`).
    Mark(u32),
    /// The index of the interface to send from (macOS and Windows). Zero
    /// leaves the socket unbound.
    Interface(Arc<AtomicU32>),
}

/// A socket of the platform: anything with a raw descriptor or handle.
#[cfg(unix)]
pub trait AsSocket: std::os::fd::AsRawFd {}
#[cfg(unix)]
impl<T: std::os::fd::AsRawFd> AsSocket for T {}
#[cfg(windows)]
pub trait AsSocket: std::os::windows::io::AsRawSocket {}
#[cfg(windows)]
impl<T: std::os::windows::io::AsRawSocket> AsSocket for T {}

impl Bypass {
    /// Applies to a socket before it connects or sends. `v6` says whether
    /// it's an IPv6 socket.
    pub fn apply(&self, socket: &impl AsSocket, v6: bool) -> io::Result<()> {
        match self {
            Bypass::Mark(mark) => set_mark(socket, *mark),
            Bypass::Interface(index) => match index.load(Ordering::Relaxed) {
                0 => Ok(()),
                index => bind_interface(socket, index, v6),
            },
        }
    }
}

/// Sets Linux's `SO_MARK` on a socket (needs `CAP_NET_ADMIN`).
#[cfg(target_os = "linux")]
pub fn set_mark(socket: &impl AsSocket, mark: u32) -> io::Result<()> {
    setsockopt(socket, libc::SOL_SOCKET, libc::SO_MARK, mark as libc::c_int)
}

/// Sets Linux's `SO_MARK` on a socket: unsupported on this system.
#[cfg(not(target_os = "linux"))]
pub fn set_mark(_socket: &impl AsSocket, _mark: u32) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "SO_MARK is Linux only",
    ))
}

#[cfg(target_os = "macos")]
fn bind_interface(socket: &impl AsSocket, index: u32, v6: bool) -> io::Result<()> {
    if v6 {
        setsockopt(
            socket,
            libc::IPPROTO_IPV6,
            libc::IPV6_BOUND_IF,
            index as libc::c_int,
        )
    } else {
        setsockopt(
            socket,
            libc::IPPROTO_IP,
            libc::IP_BOUND_IF,
            index as libc::c_int,
        )
    }
}

#[cfg(windows)]
fn bind_interface(socket: &impl AsSocket, index: u32, v6: bool) -> io::Result<()> {
    use windows_sys::Win32::Networking::WinSock::{
        IP_UNICAST_IF, IPPROTO_IP, IPPROTO_IPV6, IPV6_UNICAST_IF, SOCKET_ERROR, WSAGetLastError,
        setsockopt,
    };
    // IPv4 wants the index in network byte order, IPv6 in host order.
    let (level, name, value) = if v6 {
        (IPPROTO_IPV6, IPV6_UNICAST_IF, index)
    } else {
        (IPPROTO_IP, IP_UNICAST_IF, index.to_be())
    };
    // SAFETY: a valid socket and a pointer to a u32 of the given size.
    let r = unsafe {
        setsockopt(
            socket.as_raw_socket() as _,
            level,
            name,
            (&value as *const u32).cast(),
            std::mem::size_of::<u32>() as i32,
        )
    };
    if r == SOCKET_ERROR {
        // SAFETY: plain call.
        Err(io::Error::from_raw_os_error(unsafe { WSAGetLastError() }))
    } else {
        Ok(())
    }
}

#[cfg(not(any(target_os = "macos", windows)))]
fn bind_interface(_socket: &impl AsSocket, _index: u32, _v6: bool) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "binding to an interface index is for macOS and Windows; Linux uses a mark",
    ))
}

#[cfg(unix)]
#[allow(dead_code)]
fn setsockopt(
    socket: &impl AsSocket,
    level: libc::c_int,
    name: libc::c_int,
    value: libc::c_int,
) -> io::Result<()> {
    // SAFETY: a valid socket and a pointer to an int of the given size.
    let r = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            level,
            name,
            (&value as *const libc::c_int).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if r == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}
