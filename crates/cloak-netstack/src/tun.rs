//! TUN devices: the virtual network card the stack reads programs' packets
//! from and writes its replies to.
//!
//! - Linux: `/dev/net/tun`.
//! - macOS: a `utun` interface (the kernel picks its number).
//! - Windows: a Wintun adapter. `wintun.dll` must sit next to the program
//!   (from <https://www.wintun.net>, unmodified).
//!
//! Packets are plain IP packets in both directions on every platform.

use std::io;

/// An open TUN device. Dropping it removes the interface (on Linux, unless
/// it was made persistent).
pub struct Tun {
    inner: imp::Tun,
    name: String,
}

impl Tun {
    /// Creates a TUN device. `name` is used as is on Linux and Windows; on
    /// macOS the system names it `utunN`, see [`Tun::name`]. Needs root
    /// (Administrator on Windows, `CAP_NET_ADMIN` on Linux).
    pub fn create(name: &str) -> io::Result<Tun> {
        let (inner, name) = imp::Tun::create(name)?;
        Ok(Tun { inner, name })
    }

    /// Wraps an already open Linux TUN descriptor (see [`open`]).
    #[cfg(target_os = "linux")]
    pub fn from_fd(fd: std::os::fd::OwnedFd, name: &str) -> io::Result<Tun> {
        Ok(Tun {
            inner: imp::Tun::from_fd(fd)?,
            name: name.into(),
        })
    }

    /// The interface's name, such as `cloak0` or `utun5`.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The interface index (Windows only, for routes and firewall rules).
    #[cfg(windows)]
    pub fn index(&self) -> io::Result<u32> {
        self.inner.index()
    }

    /// The adapter's LUID (Windows only, for firewall rules).
    #[cfg(windows)]
    pub fn luid(&self) -> u64 {
        self.inner.luid()
    }

    /// Waits for the next packet and copies it into `buf`. Cancel safe.
    pub async fn recv(&self, buf: &mut [u8]) -> io::Result<usize> {
        self.inner.recv(buf).await
    }

    /// The next packet if one is already waiting.
    pub fn try_recv(&self, buf: &mut [u8]) -> io::Result<Option<usize>> {
        self.inner.try_recv(buf)
    }

    /// Sends a packet to the system. Never blocks: when the device's queue
    /// is full the packet is dropped, as a network card would (TCP resends).
    pub fn send(&self, packet: &[u8]) -> io::Result<()> {
        self.inner.send(packet)
    }
}

/// Creates (or attaches to) the Linux TUN device `name` and returns its
/// descriptor, which [`Tun::from_fd`] wraps. Kept separate because
/// `cloak-tunnel` opens the device inside a namespace and passes the
/// descriptor out.
#[cfg(target_os = "linux")]
pub fn open(name: &str) -> io::Result<std::os::fd::OwnedFd> {
    imp::open(name)
}

#[cfg(unix)]
mod unix {
    use std::io;
    use std::os::fd::{AsRawFd, OwnedFd};

    use tokio::io::unix::AsyncFd;

    /// A TUN descriptor in non-blocking mode. On macOS every packet carries
    /// a 4-byte address family header, added and removed here.
    pub struct Fd {
        fd: AsyncFd<OwnedFd>,
        family_header: bool,
    }

    impl Fd {
        pub fn new(fd: OwnedFd, family_header: bool) -> io::Result<Fd> {
            set_nonblocking(&fd)?;
            // SAFETY: we own the descriptor; it stays open and unreplaced for
            // as long as the AsyncFd holding it.
            let fd = unsafe { AsyncFd::register(fd)? };
            Ok(Fd { fd, family_header })
        }

        pub async fn recv(&self, buf: &mut [u8]) -> io::Result<usize> {
            loop {
                let mut guard = self.fd.readable().await?;
                match guard.try_io(|fd| self.read(fd.get_ref(), buf)) {
                    Ok(result) => return result,
                    Err(_would_block) => continue,
                }
            }
        }

        pub fn try_recv(&self, buf: &mut [u8]) -> io::Result<Option<usize>> {
            match self.read(self.fd.get_ref(), buf) {
                Ok(n) => Ok(Some(n)),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => Ok(None),
                Err(e) => Err(e),
            }
        }

        fn read(&self, fd: &OwnedFd, buf: &mut [u8]) -> io::Result<usize> {
            let mut header = [0u8; 4];
            let mut iov = [
                libc::iovec {
                    iov_base: header.as_mut_ptr().cast(),
                    iov_len: 4,
                },
                libc::iovec {
                    iov_base: buf.as_mut_ptr().cast(),
                    iov_len: buf.len(),
                },
            ];
            let iov = if self.family_header {
                &mut iov[..]
            } else {
                &mut iov[1..]
            };
            // SAFETY: the iovecs point at live buffers of the given lengths.
            let n = unsafe { libc::readv(fd.as_raw_fd(), iov.as_ptr(), iov.len() as _) };
            if n < 0 {
                return Err(io::Error::last_os_error());
            }
            let n = n as usize;
            Ok(if self.family_header {
                n.saturating_sub(4)
            } else {
                n
            })
        }

        pub fn send(&self, packet: &[u8]) -> io::Result<()> {
            let family: u32 = match packet.first().map(|b| b >> 4) {
                Some(6) => libc::AF_INET6 as u32,
                _ => libc::AF_INET as u32,
            };
            let header = family.to_be_bytes();
            let iov = [
                libc::iovec {
                    iov_base: header.as_ptr() as *mut _,
                    iov_len: 4,
                },
                libc::iovec {
                    iov_base: packet.as_ptr() as *mut _,
                    iov_len: packet.len(),
                },
            ];
            let iov = if self.family_header {
                &iov[..]
            } else {
                &iov[1..]
            };
            // SAFETY: as in read; writev only reads the buffers.
            let n = unsafe {
                libc::writev(self.fd.get_ref().as_raw_fd(), iov.as_ptr(), iov.len() as _)
            };
            if n < 0 {
                let e = io::Error::last_os_error();
                if e.kind() == io::ErrorKind::WouldBlock || e.raw_os_error() == Some(libc::ENOBUFS)
                {
                    return Ok(()); // queue full: dropped
                }
                return Err(e);
            }
            Ok(())
        }
    }

    fn set_nonblocking(fd: &OwnedFd) -> io::Result<()> {
        let raw = fd.as_raw_fd();
        // SAFETY: fcntl on a descriptor we own.
        let flags = unsafe { libc::fcntl(raw, libc::F_GETFL) };
        if flags < 0 || unsafe { libc::fcntl(raw, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

#[cfg(target_os = "linux")]
mod imp {
    use std::io;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

    pub struct Tun(super::unix::Fd);

    impl Tun {
        pub fn create(name: &str) -> io::Result<(Tun, String)> {
            Ok((Tun::from_fd(open(name)?)?, name.into()))
        }

        pub fn from_fd(fd: OwnedFd) -> io::Result<Tun> {
            Ok(Tun(super::unix::Fd::new(fd, false)?))
        }

        pub async fn recv(&self, buf: &mut [u8]) -> io::Result<usize> {
            self.0.recv(buf).await
        }

        pub fn try_recv(&self, buf: &mut [u8]) -> io::Result<Option<usize>> {
            self.0.try_recv(buf)
        }

        pub fn send(&self, packet: &[u8]) -> io::Result<()> {
            self.0.send(packet)
        }
    }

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
}

#[cfg(target_os = "macos")]
mod imp {
    use std::io;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

    pub struct Tun(super::unix::Fd);

    impl Tun {
        /// Opens a utun control socket. A name of the form `utunN` asks for
        /// that number; anything else lets the kernel choose.
        pub fn create(name: &str) -> io::Result<(Tun, String)> {
            let unit: u32 = name
                .strip_prefix("utun")
                .and_then(|n| n.parse::<u32>().ok())
                .map_or(0, |n| n + 1);
            // SAFETY: plain socket call.
            let fd =
                unsafe { libc::socket(libc::PF_SYSTEM, libc::SOCK_DGRAM, libc::SYSPROTO_CONTROL) };
            if fd < 0 {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: just created.
            let fd = unsafe { OwnedFd::from_raw_fd(fd) };
            // SAFETY: fcntl on our descriptor.
            unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) };

            // SAFETY: zeroed ctl_info is valid; CTLIOCGINFO fills ctl_id.
            let mut info: libc::ctl_info = unsafe { std::mem::zeroed() };
            for (dst, src) in info
                .ctl_name
                .iter_mut()
                .zip(b"com.apple.net.utun_control".iter())
            {
                *dst = *src as libc::c_char;
            }
            if unsafe { libc::ioctl(fd.as_raw_fd(), libc::CTLIOCGINFO, &mut info) } < 0 {
                return Err(io::Error::other(format!(
                    "looking up the utun control: {}",
                    io::Error::last_os_error()
                )));
            }

            // SAFETY: zeroed sockaddr_ctl is valid; fields set below.
            let mut addr: libc::sockaddr_ctl = unsafe { std::mem::zeroed() };
            addr.sc_len = std::mem::size_of::<libc::sockaddr_ctl>() as u8;
            addr.sc_family = libc::AF_SYSTEM as u8;
            addr.ss_sysaddr = libc::AF_SYS_CONTROL as u16;
            addr.sc_id = info.ctl_id;
            addr.sc_unit = unit;
            // SAFETY: addr is a properly sized sockaddr_ctl.
            let rc = unsafe {
                libc::connect(
                    fd.as_raw_fd(),
                    (&addr as *const libc::sockaddr_ctl).cast(),
                    std::mem::size_of::<libc::sockaddr_ctl>() as libc::socklen_t,
                )
            };
            if rc < 0 {
                return Err(io::Error::other(format!(
                    "creating a utun interface (are you root?): {}",
                    io::Error::last_os_error()
                )));
            }

            let mut name = [0u8; libc::IFNAMSIZ];
            let mut len = name.len() as libc::socklen_t;
            // SAFETY: getsockopt writes at most len bytes into name.
            let rc = unsafe {
                libc::getsockopt(
                    fd.as_raw_fd(),
                    libc::SYSPROTO_CONTROL,
                    libc::UTUN_OPT_IFNAME,
                    name.as_mut_ptr().cast(),
                    &mut len,
                )
            };
            if rc < 0 {
                return Err(io::Error::last_os_error());
            }
            let end = name.iter().position(|&b| b == 0).unwrap_or(len as usize);
            let name = String::from_utf8_lossy(&name[..end]).into_owned();
            Ok((Tun(super::unix::Fd::new(fd, true)?), name))
        }

        pub async fn recv(&self, buf: &mut [u8]) -> io::Result<usize> {
            self.0.recv(buf).await
        }

        pub fn try_recv(&self, buf: &mut [u8]) -> io::Result<Option<usize>> {
            self.0.try_recv(buf)
        }

        pub fn send(&self, packet: &[u8]) -> io::Result<()> {
            self.0.send(packet)
        }
    }
}

#[cfg(windows)]
mod imp {
    use std::io;
    use std::sync::Arc;

    use tokio::sync::{Mutex, mpsc};

    pub struct Tun {
        session: Arc<wintun::Session>,
        adapter: Arc<wintun::Adapter>,
        rx: Mutex<mpsc::Receiver<wintun::Packet>>,
    }

    fn err(e: wintun::Error) -> io::Error {
        io::Error::other(e.to_string())
    }

    impl Tun {
        pub fn create(name: &str) -> io::Result<(Tun, String)> {
            let dll = std::env::current_exe()?
                .parent()
                .map(|dir| dir.join("wintun.dll"))
                .ok_or_else(|| io::Error::other("can't tell where this program is"))?;
            // SAFETY: wintun.dll from the program's own folder: the official,
            // signed DLL is expected there (see the module docs).
            let wintun = unsafe { wintun::load_from_path(&dll) }.map_err(|e| {
                io::Error::other(format!(
                    "loading {}: {e} (download Wintun from https://www.wintun.net and put \
                     wintun.dll for your architecture next to cloak.exe)",
                    dll.display()
                ))
            })?;
            // A leftover adapter from a crash is reused.
            let adapter = match wintun::Adapter::open(&wintun, name) {
                Ok(adapter) => adapter,
                Err(_) => wintun::Adapter::create(&wintun, name, "cloak", None).map_err(|e| {
                    io::Error::other(format!(
                        "creating the Wintun adapter {name} (run as Administrator): {e}"
                    ))
                })?,
            };
            let session = Arc::new(
                adapter
                    .start_session(wintun::MAX_RING_CAPACITY)
                    .map_err(err)?,
            );

            // Wintun's reads block; a thread feeds them to the async side.
            let (tx, rx) = mpsc::channel(1024);
            let reader = session.clone();
            std::thread::Builder::new()
                .name("wintun-rx".into())
                .spawn(move || {
                    // Ends when the session shuts down (receive fails) or
                    // the Tun is dropped (send fails).
                    while let Ok(packet) = reader.receive_blocking() {
                        if tx.blocking_send(packet).is_err() {
                            break;
                        }
                    }
                })?;
            Ok((
                Tun {
                    session,
                    adapter,
                    rx: Mutex::new(rx),
                },
                name.into(),
            ))
        }

        pub fn index(&self) -> io::Result<u32> {
            self.adapter.get_adapter_index().map_err(err)
        }

        pub fn luid(&self) -> u64 {
            // SAFETY: NET_LUID_LH is a union whose Value covers all of it.
            unsafe { self.adapter.get_luid().Value }
        }

        fn copy(packet: wintun::Packet, buf: &mut [u8]) -> usize {
            let bytes = packet.bytes();
            let n = bytes.len().min(buf.len());
            buf[..n].copy_from_slice(&bytes[..n]);
            n
        }

        pub async fn recv(&self, buf: &mut [u8]) -> io::Result<usize> {
            let packet = self
                .rx
                .lock()
                .await
                .recv()
                .await
                .ok_or_else(|| io::Error::other("the Wintun session ended"))?;
            Ok(Self::copy(packet, buf))
        }

        pub fn try_recv(&self, buf: &mut [u8]) -> io::Result<Option<usize>> {
            let Ok(mut rx) = self.rx.try_lock() else {
                return Ok(None);
            };
            match rx.try_recv() {
                Ok(packet) => Ok(Some(Self::copy(packet, buf))),
                Err(mpsc::error::TryRecvError::Empty) => Ok(None),
                Err(mpsc::error::TryRecvError::Disconnected) => {
                    Err(io::Error::other("the Wintun session ended"))
                }
            }
        }

        pub fn send(&self, packet: &[u8]) -> io::Result<()> {
            let Ok(len) = u16::try_from(packet.len()) else {
                return Ok(()); // larger than any MTU: dropped
            };
            match self.session.allocate_send_packet(len) {
                Ok(mut out) => {
                    out.bytes_mut().copy_from_slice(packet);
                    self.session.send_packet(out);
                    Ok(())
                }
                Err(_) => Ok(()), // ring full: dropped
            }
        }
    }

    impl Drop for Tun {
        fn drop(&mut self) {
            let _ = self.session.shutdown();
        }
    }
}
