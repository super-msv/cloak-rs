//! A virtual X display for the sandboxed desktop: Xvfb (no window; the
//! usual), or Xephyr (a window on your screen you can watch), if one is
//! installed. Nothing is needed to build cloak; at run time, without
//! either, [`find`] says how to install Xvfb.
//!
//! The server picks a free display number itself (`-displayfd`), listens
//! only on its local socket (`-nolisten tcp`), and takes only clients
//! that show a fresh random cookie ([`crate::xauth`]), kept in a folder
//! only you can open. It's stopped (by its process id) when the
//! [`VirtualDisplay`] is dropped.

use std::ffi::OsString;
use std::io::Read;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use crate::xauth::Cookie;

/// Which X server.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Server {
    /// Xvfb: in memory, no window.
    Xvfb,
    /// Xephyr: in a window on your display (to watch it).
    Xephyr,
}

impl Server {
    /// Its program's name.
    pub fn program(self) -> &'static str {
        match self {
            Server::Xvfb => "Xvfb",
            Server::Xephyr => "Xephyr",
        }
    }

    /// By name (`xvfb`, `xephyr`).
    pub fn parse(s: &str) -> Option<Server> {
        match s.to_ascii_lowercase().as_str() {
            "xvfb" => Some(Server::Xvfb),
            "xephyr" => Some(Server::Xephyr),
            _ => None,
        }
    }
}

/// How to install Xvfb, for errors.
pub const INSTALL: &str = "the sandboxed desktop runs on a virtual X display, and neither Xvfb \
     nor Xephyr is installed. Install Xvfb: Arch `sudo pacman -S xorg-server-xvfb`, Debian and \
     Ubuntu `sudo apt install xvfb`, Fedora `sudo dnf install xorg-x11-server-Xvfb`, openSUSE \
     `sudo zypper install xorg-x11-server-Xvfb`. Or, in cloak code, use the browser-only \
     sandbox (`cloak code --computer browser`), which needs only Chrome or Chromium";

/// An X server found on this machine.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Found {
    /// Which.
    pub server: Server,
    /// Where.
    pub path: PathBuf,
}

/// The X server to use: `preferred` if given (and installed), else Xvfb,
/// else Xephyr, looked for on `path` (`$PATH` if none).
pub fn find(preferred: Option<Server>, path: Option<OsString>) -> Result<Found, String> {
    let path = path
        .or_else(|| std::env::var_os("PATH"))
        .unwrap_or_default();
    let look = |s: Server| {
        std::env::split_paths(&path)
            .map(|d| d.join(s.program()))
            .find(|p| p.is_file())
            .map(|p| Found { server: s, path: p })
    };
    match preferred {
        Some(s) => look(s).ok_or_else(|| match s {
            Server::Xvfb => INSTALL.to_string(),
            Server::Xephyr => "Xephyr isn't installed (Arch `xorg-server-xephyr`, Debian and \
                               Ubuntu `xserver-xephyr`, Fedora `xorg-x11-server-Xephyr`); or \
                               leave `server` unset to use Xvfb"
                .to_string(),
        }),
        None => look(Server::Xvfb)
            .or_else(|| look(Server::Xephyr))
            .ok_or_else(|| INSTALL.to_string()),
    }
}

/// The server's command line (after the program), for a display of
/// `size` with the cookie in `auth`, telling its number on `fd`.
pub fn args(server: Server, size: (u32, u32), auth: &Path, fd: i32) -> Vec<String> {
    let mut a = vec!["-displayfd".to_string(), fd.to_string()];
    match server {
        Server::Xvfb => a.extend([
            "-screen".into(),
            "0".into(),
            format!("{}x{}x24", size.0, size.1),
        ]),
        Server::Xephyr => a.extend([
            "-screen".into(),
            format!("{}x{}x24", size.0, size.1),
            "-no-host-grab".into(),
            "-title".into(),
            "cloak computer (sandboxed)".into(),
        ]),
    }
    a.extend([
        "-nolisten".into(),
        "tcp".into(),
        "-auth".into(),
        auth.display().to_string(),
        "-noreset".into(),
    ]);
    a
}

/// A running virtual display.
pub struct VirtualDisplay {
    number: u32,
    cookie: Cookie,
    dir: PathBuf,
    child: Child,
    server: Server,
}

impl VirtualDisplay {
    /// Starts `found` with a screen of `size`, keeping its cookie and log
    /// in `dir` (made, only you can open it; removed when it stops).
    /// Blocks until the server is ready (10 seconds at most).
    pub fn start(found: &Found, size: (u32, u32), dir: &Path) -> Result<VirtualDisplay, String> {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
            .map_err(|e| format!("{}: {e}", dir.display()))?;
        let cookie = Cookie::random();
        let auth = dir.join("Xauthority");
        {
            use std::io::Write;
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .open(&auth)
                .map_err(|e| format!("{}: {e}", auth.display()))?;
            f.write_all(&cookie.xauthority())
                .map_err(|e| format!("{}: {e}", auth.display()))?;
        }
        let log = dir.join("server.log");
        let log_file =
            std::fs::File::create(&log).map_err(|e| format!("{}: {e}", log.display()))?;
        let (read, write) = pipe()?;
        let wfd = write.as_raw_fd();
        let mut cmd = Command::new(&found.path);
        cmd.args(args(found.server, size, &auth, wfd))
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(log_file)
            .current_dir(dir);
        // SAFETY: only async-signal-safe calls between fork and exec.
        unsafe {
            cmd.pre_exec(move || {
                // Its own session: no signals from the terminal.
                libc::setsid();
                // The pipe's end survives exec.
                if libc::fcntl(wfd, libc::F_SETFD, 0) == -1 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let child = cmd
            .spawn()
            .map_err(|e| format!("starting {}: {e}", found.path.display()))?;
        drop(write);
        let mut vd = VirtualDisplay {
            number: 0,
            cookie,
            dir: dir.to_path_buf(),
            child,
            server: found.server,
        };
        match read_number(read, Duration::from_secs(10)) {
            Ok(n) => vd.number = n,
            Err(e) => {
                let said = std::fs::read_to_string(&log).unwrap_or_default();
                let tail: Vec<&str> = said.lines().rev().take(5).collect();
                let tail: Vec<&str> = tail.into_iter().rev().collect();
                return Err(format!(
                    "{} didn't start ({e}){}",
                    found.server.program(),
                    if tail.is_empty() {
                        String::new()
                    } else {
                        format!(": {}", tail.join(" / "))
                    }
                ));
            }
        }
        // The socket appears with the number; wait for it to be there.
        let socket = vd.socket();
        let until = Instant::now() + Duration::from_secs(5);
        while !socket.exists() && Instant::now() < until {
            std::thread::sleep(Duration::from_millis(20));
        }
        Ok(vd)
    }

    /// `:N`.
    pub fn display(&self) -> String {
        format!(":{}", self.number)
    }

    /// Its number.
    pub fn number(&self) -> u32 {
        self.number
    }

    /// Which server it is.
    pub fn server(&self) -> Server {
        self.server
    }

    /// Its socket (what sandboxed apps are let connect to).
    pub fn socket(&self) -> PathBuf {
        PathBuf::from(format!("/tmp/.X11-unix/X{}", self.number))
    }

    /// The Xauthority file with its cookie.
    pub fn auth_file(&self) -> PathBuf {
        self.dir.join("Xauthority")
    }

    /// Its cookie.
    pub fn cookie(&self) -> &Cookie {
        &self.cookie
    }

    /// The server's process id.
    pub fn pid(&self) -> u32 {
        self.child.id()
    }

    /// The variables an app needs to show its windows there.
    pub fn env(&self) -> Vec<(String, String)> {
        vec![
            ("DISPLAY".into(), self.display()),
            ("XAUTHORITY".into(), self.auth_file().display().to_string()),
            // Not your Wayland session.
            ("WAYLAND_DISPLAY".into(), String::new()),
            ("XDG_SESSION_TYPE".into(), "x11".into()),
        ]
    }

    /// Connects to it (as the sandbox's screen).
    #[cfg(feature = "x11")]
    pub fn screen(&self) -> Result<crate::x11::X11Screen, String> {
        crate::x11::X11Screen::connect(
            &self.display(),
            Some(&self.cookie),
            crate::screen::Kind::Sandbox,
            &format!(
                "a sandboxed desktop ({} {})",
                self.server.program(),
                self.display()
            ),
        )
    }
}

impl Drop for VirtualDisplay {
    fn drop(&mut self) {
        let pid = self.child.id() as libc::pid_t;
        // SAFETY: signalling our own child by its id.
        unsafe {
            libc::kill(pid, libc::SIGTERM);
        }
        let until = Instant::now() + Duration::from_secs(2);
        loop {
            match self.child.try_wait() {
                Ok(Some(_)) | Err(_) => break,
                Ok(None) if Instant::now() >= until => {
                    let _ = self.child.kill();
                    let _ = self.child.wait();
                    break;
                }
                Ok(None) => std::thread::sleep(Duration::from_millis(20)),
            }
        }
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn pipe() -> Result<(OwnedFd, OwnedFd), String> {
    let mut fds = [0; 2];
    // SAFETY: fds is two ints; the fds returned are ours.
    let r = unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) };
    if r != 0 {
        return Err(format!("pipe: {}", std::io::Error::last_os_error()));
    }
    // SAFETY: just made, owned by nothing else.
    Ok(unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) })
}

/// Reads the display number the server writes (`5\n`), within `wait`.
fn read_number(fd: OwnedFd, wait: Duration) -> Result<u32, String> {
    let until = Instant::now() + wait;
    let mut file = std::fs::File::from(fd);
    let mut got = Vec::new();
    loop {
        let left = until.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err("it didn't say its display number in time".into());
        }
        let mut p = libc::pollfd {
            fd: file.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: one valid pollfd.
        let r = unsafe { libc::poll(&mut p, 1, left.as_millis().min(i32::MAX as u128) as i32) };
        if r < 0 {
            let e = std::io::Error::last_os_error();
            if e.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(e.to_string());
        }
        if r == 0 {
            continue;
        }
        let mut buf = [0u8; 32];
        let n = file.read(&mut buf).map_err(|e| e.to_string())?;
        if n == 0 {
            return parse_number(&got).ok_or_else(|| "it stopped".to_string());
        }
        got.extend_from_slice(&buf[..n]);
        if got.contains(&b'\n') {
            return parse_number(&got).ok_or_else(|| "it said something odd".into());
        }
    }
}

fn parse_number(b: &[u8]) -> Option<u32> {
    std::str::from_utf8(b).ok()?.trim().parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_servers_on_the_path() {
        let dir = std::env::temp_dir().join(format!("cloak-computer-find-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let none = find(None, Some(dir.clone().into_os_string())).unwrap_err();
        assert!(none.contains("pacman -S xorg-server-xvfb"), "{none}");
        assert!(none.contains("--computer browser"));
        std::fs::write(dir.join("Xephyr"), "").unwrap();
        let f = find(None, Some(dir.clone().into_os_string())).unwrap();
        assert_eq!(f.server, Server::Xephyr);
        assert!(find(Some(Server::Xvfb), Some(dir.clone().into_os_string())).is_err());
        std::fs::write(dir.join("Xvfb"), "").unwrap();
        let f = find(None, Some(dir.clone().into_os_string())).unwrap();
        assert_eq!(f.server, Server::Xvfb);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn command_lines() {
        let a = args(Server::Xvfb, (1280, 800), Path::new("/x/auth"), 5);
        let s = a.join(" ");
        assert!(s.starts_with("-displayfd 5 -screen 0 1280x800x24"), "{s}");
        assert!(s.contains("-nolisten tcp") && s.contains("-auth /x/auth"));
        let e = args(Server::Xephyr, (800, 600), Path::new("/a"), 3).join(" ");
        assert!(e.contains("-screen 800x600x24") && e.contains("-no-host-grab"));
        assert_eq!(Server::parse("XVFB"), Some(Server::Xvfb));
    }

    #[test]
    fn reads_the_number() {
        let (r, w) = pipe().unwrap();
        let mut wf = std::fs::File::from(w);
        std::io::Write::write_all(&mut wf, b"42\n").unwrap();
        assert_eq!(read_number(r, Duration::from_secs(1)).unwrap(), 42);
        let (r, w) = pipe().unwrap();
        drop(w);
        assert!(read_number(r, Duration::from_secs(1)).is_err());
        let (r, _w) = pipe().unwrap();
        assert!(
            read_number(r, Duration::from_millis(50))
                .unwrap_err()
                .contains("in time")
        );
    }

    /// Starts a real Xvfb, if there is one, and drives it.
    #[cfg(feature = "x11")]
    #[tokio::test]
    #[ignore = "needs Xvfb installed: run with --ignored where it is"]
    async fn a_real_virtual_display() {
        use crate::screen::{Input, Screen};
        let Ok(found) = find(Some(Server::Xvfb), None) else {
            eprintln!("no Xvfb here: skipped");
            return;
        };
        let dir = std::env::temp_dir().join(format!("cloak-computer-xvfb-{}", std::process::id()));
        let vd = VirtualDisplay::start(&found, (640, 400), &dir).unwrap();
        let screen = vd.screen().unwrap();
        assert_eq!(screen.size().await.unwrap(), (640, 400));
        let f = screen.capture().await.unwrap();
        assert_eq!(f.rgb.len(), 640 * 400 * 3);
        screen
            .send(&[
                Input::Move(crate::Point::new(100, 50)),
                Input::Text("héllo".into()),
            ])
            .await
            .unwrap();
        assert_eq!(screen.pointer().await.unwrap(), crate::Point::new(100, 50));
        drop(vd);
        assert!(!dir.exists());
    }
}
