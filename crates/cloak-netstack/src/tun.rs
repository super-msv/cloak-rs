//! Opening a Linux TUN device.

use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

/// Creates (or attaches to) the TUN device `name`: IP packets, no extra
/// header. Needs `CAP_NET_ADMIN` in the current network namespace.
pub fn open(name: &str) -> io::Result<OwnedFd> {
    if name.is_empty() || name.len() >= libc::IFNAMSIZ {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("bad interface name `{name}`"),
        ));
    }
    // SAFETY: a plain open of a path we pass as a C string.
    let fd = unsafe { libc::open(c"/dev/net/tun".as_ptr(), libc::O_RDWR | libc::O_CLOEXEC) };
    if fd < 0 {
        return Err(io::Error::other(format!(
            "opening /dev/net/tun: {}",
            io::Error::last_os_error()
        )));
    }
    // SAFETY: just opened.
    let tun = unsafe { OwnedFd::from_raw_fd(fd) };
    // SAFETY: zeroed ifreq is a valid value; the name fits (checked above).
    let mut req: libc::ifreq = unsafe { std::mem::zeroed() };
    for (dst, src) in req.ifr_name.iter_mut().zip(name.bytes()) {
        *dst = src as libc::c_char;
    }
    req.ifr_ifru.ifru_flags = (libc::IFF_TUN | libc::IFF_NO_PI) as libc::c_short;
    // SAFETY: TUNSETIFF reads an ifreq.
    if unsafe { libc::ioctl(tun.as_raw_fd(), libc::TUNSETIFF as _, &mut req) } < 0 {
        return Err(io::Error::other(format!(
            "creating TUN device {name}: {}",
            io::Error::last_os_error()
        )));
    }
    Ok(tun)
}
