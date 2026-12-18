//! The control channel's transport: a Unix socket in the runtime directory
//! (Linux, macOS), or a named pipe (Windows).

use std::io;
use std::path::Path;

use tokio::io::{AsyncRead, AsyncWrite};

/// One connection, either side.
pub trait Conn: AsyncRead + AsyncWrite + Unpin + Send + 'static {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send + 'static> Conn for T {}

pub use imp::{Listener, connect, endpoint, remove};

#[cfg(unix)]
mod imp {
    use super::*;
    use tokio::net::{UnixListener, UnixStream};

    pub const SOCKET: &str = "control.sock";

    /// Where clients connect, for messages.
    pub fn endpoint(runtime_dir: &Path) -> String {
        runtime_dir.join(SOCKET).display().to_string()
    }

    pub async fn connect(runtime_dir: &Path) -> io::Result<UnixStream> {
        UnixStream::connect(runtime_dir.join(SOCKET)).await
    }

    pub struct Listener(UnixListener);

    impl Listener {
        /// Listens; only root (and `group`, and `user`, if given) may
        /// connect.
        pub fn bind(
            runtime_dir: &Path,
            group: Option<&str>,
            user: Option<&str>,
        ) -> Result<Listener, String> {
            let sock = runtime_dir.join(SOCKET);
            let _ = std::fs::remove_file(&sock);
            let listener =
                UnixListener::bind(&sock).map_err(|e| format!("{}: {e}", sock.display()))?;
            restrict(&sock, group, user)?;
            Ok(Listener(listener))
        }

        pub async fn accept(&mut self) -> io::Result<UnixStream> {
            self.0.accept().await.map(|(s, _)| s)
        }
    }

    /// Removes the socket after the daemon stops.
    pub fn remove(runtime_dir: &Path) {
        let _ = std::fs::remove_file(runtime_dir.join(SOCKET));
    }

    fn restrict(path: &Path, group: Option<&str>, user: Option<&str>) -> Result<(), String> {
        use std::os::unix::fs::PermissionsExt;
        let mode = if group.is_some() { 0o660 } else { 0o600 };
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
            .map_err(|e| e.to_string())?;
        if let Some(user) = user {
            let c = std::ffi::CString::new(user).map_err(|_| "bad control user".to_string())?;
            // SAFETY: getpwnam with a valid C string; read at once.
            let pw = unsafe { libc::getpwnam(c.as_ptr()) };
            if pw.is_null() {
                return Err(format!("--control-user: no user named `{user}`"));
            }
            let uid = unsafe { (*pw).pw_uid };
            std::os::unix::fs::chown(path, Some(uid), None).map_err(|e| e.to_string())?;
            if let Some(parent) = path.parent() {
                let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o755));
            }
        }
        if let Some(group) = group {
            let c = std::ffi::CString::new(group).map_err(|_| "bad control_group".to_string())?;
            // SAFETY: getgrnam with a valid C string; read at once.
            let gr = unsafe { libc::getgrnam(c.as_ptr()) };
            if gr.is_null() {
                return Err(format!("control_group: no group named `{group}`"));
            }
            let gid = unsafe { (*gr).gr_gid };
            std::os::unix::fs::chown(path, Some(0), Some(gid)).map_err(|e| e.to_string())?;
            // The directory must be reachable too.
            if let Some(parent) = path.parent() {
                let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o755));
            }
        }
        Ok(())
    }
}

#[cfg(windows)]
mod imp {
    use super::*;
    use tokio::net::windows::named_pipe::{
        ClientOptions, NamedPipeClient, NamedPipeServer, ServerOptions,
    };

    /// The pipe's name: fixed for the default runtime directory, so every
    /// `cloak` finds the daemon; derived from any other directory, so tests
    /// and second instances don't collide.
    pub fn endpoint(runtime_dir: &Path) -> String {
        let default = crate::config::default_runtime_dir();
        if runtime_dir == default {
            r"\\.\pipe\cloak-vpn".into()
        } else {
            let mut h: u32 = 0x811c9dc5;
            for b in runtime_dir.to_string_lossy().bytes() {
                h = (h ^ b as u32).wrapping_mul(0x01000193);
            }
            format!(r"\\.\pipe\cloak-vpn-{h:08x}")
        }
    }

    pub async fn connect(runtime_dir: &Path) -> io::Result<NamedPipeClient> {
        const ERROR_PIPE_BUSY: i32 = 231;
        let name = endpoint(runtime_dir);
        for _ in 0..50 {
            match ClientOptions::new().open(&name) {
                Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY) => {
                    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                }
                other => return other,
            }
        }
        ClientOptions::new().open(&name)
    }

    /// Named pipes take one client per instance: a fresh instance waits
    /// for the next client while the last one is served.
    pub struct Listener {
        name: String,
        next: NamedPipeServer,
    }

    impl Listener {
        /// Listens. The pipe's default security lets only Administrators
        /// and SYSTEM write to it, so only they can send requests.
        pub fn bind(
            runtime_dir: &Path,
            group: Option<&str>,
            user: Option<&str>,
        ) -> Result<Listener, String> {
            if group.is_some() || user.is_some() {
                tracing::warn!(
                    "control_group and --control-user aren't supported on Windows; ignored"
                );
            }
            let name = endpoint(runtime_dir);
            // first_pipe_instance: fails if anyone else already made a pipe
            // with this name, so it can't be squatted.
            let next = ServerOptions::new()
                .first_pipe_instance(true)
                .reject_remote_clients(true)
                .create(&name)
                .map_err(|e| format!("{name}: {e}"))?;
            Ok(Listener { name, next })
        }

        pub async fn accept(&mut self) -> io::Result<NamedPipeServer> {
            self.next.connect().await?;
            let fresh = ServerOptions::new()
                .reject_remote_clients(true)
                .create(&self.name)?;
            Ok(std::mem::replace(&mut self.next, fresh))
        }
    }

    pub fn remove(_runtime_dir: &Path) {}
}
