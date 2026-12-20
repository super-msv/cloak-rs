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
            // Before the socket: one without it is an older daemon's.
            crate::notice::record_pid(runtime_dir);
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
        let _ = std::fs::remove_file(runtime_dir.join(crate::notice::PID_FILE));
    }

    fn restrict(path: &Path, group: Option<&str>, user: Option<&str>) -> Result<(), String> {
        use std::os::unix::fs::PermissionsExt;
        let mode = if group.is_some() { 0o660 } else { 0o600 };
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
            .map_err(|e| e.to_string())?;
        if let Some(user) = user {
            let uid = crate::folders::find_user(user)?
                .ok_or_else(|| format!("--control-user: no user named `{user}`"))?;
            std::os::unix::fs::chown(path, Some(uid), None).map_err(|e| e.to_string())?;
            if let Some(parent) = path.parent() {
                let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o755));
            }
        }
        if let Some(group) = group {
            let gid = crate::folders::group_id(group)?;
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
                other => return other.and_then(trusted),
            }
        }
        ClientOptions::new().open(&name).and_then(trusted)
    }

    /// Refuses a pipe someone else made under cloak-vpn's name (while it
    /// wasn't running) to pass off fake status or collect requests: it
    /// must belong to SYSTEM or an administrator, and so must the process
    /// serving it, as far as this user may look.
    fn trusted(pipe: NamedPipeClient) -> io::Result<NamedPipeClient> {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::Foundation::{HANDLE, LocalFree};
        use windows_sys::Win32::Security::Authorization::{GetSecurityInfo, SE_KERNEL_OBJECT};
        use windows_sys::Win32::Security::{
            OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
        };
        use windows_sys::Win32::System::Pipes::GetNamedPipeServerProcessId;

        let handle = pipe.as_raw_handle() as HANDLE;
        let mut owner: PSID = std::ptr::null_mut();
        let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        // SAFETY: an open pipe handle and valid out pointers; `sd` is freed
        // below and `owner` points into it.
        let err = unsafe {
            GetSecurityInfo(
                handle,
                SE_KERNEL_OBJECT,
                OWNER_SECURITY_INFORMATION,
                &mut owner,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &mut sd,
            )
        };
        if err != 0 {
            return Err(io::Error::from_raw_os_error(err as i32));
        }
        let owner_ok = crate::folders::privileged(owner);
        // SAFETY: allocated by GetSecurityInfo.
        unsafe { LocalFree(sd) };

        let mut pid = 0u32;
        // SAFETY: an open pipe handle.
        if unsafe { GetNamedPipeServerProcessId(handle, &mut pid) } == 0 {
            return Err(io::Error::last_os_error());
        }
        if !owner_ok || server_privileged(pid) == Some(false) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "the control pipe wasn't made by cloak-vpn (an ordinary program holds its \
                 name): not trusting it. Restart the computer so cloak-vpn's service \
                 gets the name first",
            ));
        }
        Ok(pipe)
    }

    /// Whether process `pid` runs as SYSTEM or elevated; `None` if this
    /// user can't look (other users' processes, SYSTEM's own token).
    fn server_privileged(pid: u32) -> Option<bool> {
        use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
        use windows_sys::Win32::Security::{
            GetTokenInformation, IsWellKnownSid, TOKEN_ELEVATION, TOKEN_QUERY, TOKEN_USER,
            TokenElevation, TokenUser, WinLocalSystemSid,
        };
        use windows_sys::Win32::System::Threading::{
            OpenProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION,
        };
        // SAFETY: plain calls; every handle opened is closed below.
        unsafe {
            let process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if process.is_null() {
                return None;
            }
            let mut token: HANDLE = std::ptr::null_mut();
            let opened = OpenProcessToken(process, TOKEN_QUERY, &mut token) != 0;
            CloseHandle(process);
            if !opened {
                return None;
            }
            // Room for a TOKEN_USER and its SID, aligned for it.
            let mut user = [0u64; 16];
            let mut len = 0u32;
            let system = GetTokenInformation(
                token,
                TokenUser,
                user.as_mut_ptr().cast(),
                std::mem::size_of_val(&user) as u32,
                &mut len,
            ) != 0
                && IsWellKnownSid(
                    (*user.as_ptr().cast::<TOKEN_USER>()).User.Sid,
                    WinLocalSystemSid,
                ) != 0;
            let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
            let elevated = GetTokenInformation(
                token,
                TokenElevation,
                (&mut elevation as *mut TOKEN_ELEVATION).cast(),
                std::mem::size_of::<TOKEN_ELEVATION>() as u32,
                &mut len,
            ) != 0
                && elevation.TokenIsElevated != 0;
            CloseHandle(token);
            Some(system || elevated)
        }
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
