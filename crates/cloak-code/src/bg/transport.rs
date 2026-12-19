//! Where the daemon listens, and how `cloak code` reaches it: a Unix
//! socket (mode 0600, in a folder only you can enter) or, on Windows, a
//! named pipe with a random name (kept in that folder), made first by the
//! daemon, that refuses remote clients; the client checks the pipe is
//! served by your own account before it sends anything. Each connection
//! is checked to come from you (the same user id, or the same Windows
//! account); others are dropped before a byte is read. There is no
//! network listener.
//!
//! The folder: `$CLOAK_CODE_RUNTIME_DIR` if set (tests), else
//! `$XDG_RUNTIME_DIR/cloak`, else `cloak-UID` in the temporary folder.

use std::path::{Path, PathBuf};
use std::pin::Pin;

use tokio::io::{AsyncRead, AsyncWrite};

/// A connection: any byte stream both ways.
pub trait Duplex: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Duplex for T {}

/// A connection to or from the daemon.
pub type Stream = Pin<Box<dyn Duplex>>;

/// The socket's name in the folder.
#[cfg(not(windows))]
const SOCKET: &str = "code.sock";

/// The folder for the socket (made, private, if it isn't there).
pub fn dir() -> Result<PathBuf, String> {
    let d = if let Some(d) = std::env::var_os("CLOAK_CODE_RUNTIME_DIR").filter(|d| !d.is_empty()) {
        PathBuf::from(d)
    } else if let Some(d) = std::env::var_os("XDG_RUNTIME_DIR").filter(|d| !d.is_empty()) {
        PathBuf::from(d).join("cloak")
    } else {
        std::env::temp_dir().join(format!("cloak-{}", user_tag()))
    };
    private_dir(&d)?;
    Ok(d)
}

/// The socket's path. On Windows, the file in the private folder that
/// holds the pipe's name: the name is random, chosen by the daemon, so
/// nobody else can guess it to take it first.
pub fn address() -> Result<PathBuf, String> {
    #[cfg(windows)]
    {
        Ok(dir()?.join(windows::NAME_FILE))
    }
    #[cfg(not(windows))]
    {
        Ok(dir()?.join(SOCKET))
    }
}

/// A pipe's name: random, per daemon, hard to guess (128 bits).
#[cfg_attr(not(windows), allow(dead_code))]
fn random_pipe_name() -> String {
    format!(
        r"\\.\pipe\cloak-code-{}-{:032x}",
        user_tag(),
        rand::random::<u128>()
    )
}

#[cfg(unix)]
fn user_tag() -> String {
    // SAFETY: geteuid can't fail.
    unsafe { libc::geteuid() }.to_string()
}

#[cfg(not(unix))]
fn user_tag() -> String {
    std::env::var("USERNAME")
        .unwrap_or_default()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect()
}

/// Makes `d` (0700), and checks it's a folder of yours that nobody else
/// can enter: the socket's safety rests on it.
pub fn private_dir(d: &Path) -> Result<(), String> {
    #[allow(unused_mut)] // set only on Unix
    let mut b = std::fs::DirBuilder::new();
    b.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut b, 0o700);
    b.create(d).map_err(|e| format!("{}: {e}", d.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let m = std::fs::symlink_metadata(d).map_err(|e| format!("{}: {e}", d.display()))?;
        // SAFETY: geteuid can't fail.
        let me = unsafe { libc::geteuid() };
        if !m.is_dir() || m.uid() != me || m.mode() & 0o077 != 0 {
            return Err(format!(
                "{} isn't a private folder of yours (it must be yours, mode 0700, not a link): \
                 remove it, or set CLOAK_CODE_RUNTIME_DIR to another",
                d.display()
            ));
        }
    }
    Ok(())
}

/// Whether a connection from `peer` may talk to a daemon run by `me`:
/// only the same user.
pub fn same_user(peer: u32, me: u32) -> bool {
    peer == me
}

/// Listens for `cloak code` on this machine only.
pub struct Listener {
    #[cfg(unix)]
    inner: tokio::net::UnixListener,
    #[cfg(windows)]
    inner: windows::Pipes,
    path: PathBuf,
}

impl Listener {
    /// Starts listening. Err: another daemon is (or the folder isn't
    /// safe).
    pub async fn bind() -> Result<Listener, String> {
        let path = address()?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if std::fs::symlink_metadata(&path).is_ok() {
                if tokio::net::UnixStream::connect(&path).await.is_ok() {
                    return Err("a daemon is running already".into());
                }
                // Left by one that ended.
                let _ = std::fs::remove_file(&path);
            }
            let inner = tokio::net::UnixListener::bind(&path)
                .map_err(|e| format!("{}: {e}", path.display()))?;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
                .map_err(|e| format!("{}: {e}", path.display()))?;
            Ok(Listener { inner, path })
        }
        #[cfg(windows)]
        {
            let inner = windows::Pipes::new(&path)?;
            Ok(Listener { inner, path })
        }
    }

    /// Where it listens.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The next connection from you (others are dropped).
    pub async fn accept(&mut self) -> std::io::Result<Stream> {
        loop {
            #[cfg(unix)]
            {
                let (s, _) = self.inner.accept().await?;
                let me = unsafe { libc::geteuid() };
                match s.peer_cred() {
                    Ok(c) if same_user(c.uid(), me) => return Ok(Box::pin(s)),
                    Ok(c) => {
                        tracing::warn!("refused a connection from uid {}", c.uid());
                    }
                    Err(e) => tracing::warn!("refused a connection: {e}"),
                }
            }
            #[cfg(windows)]
            {
                if let Some(s) = self.inner.accept().await? {
                    return Ok(s);
                }
            }
        }
    }
}

impl Drop for Listener {
    fn drop(&mut self) {
        // The socket, or the file with the pipe's name.
        let _ = std::fs::remove_file(&self.path);
    }
}

/// Connects to the daemon. Err: none is running.
pub async fn connect() -> std::io::Result<Stream> {
    let path = address().map_err(std::io::Error::other)?;
    #[cfg(unix)]
    {
        let s = tokio::net::UnixStream::connect(&path).await?;
        Ok(Box::pin(s))
    }
    #[cfg(windows)]
    {
        windows::connect(&path)
    }
}

#[cfg(test)]
#[test]
fn pipe_names_are_unguessable() {
    let (a, b) = (random_pipe_name(), random_pipe_name());
    assert_ne!(a, b);
    assert!(
        a.starts_with(r"\\.\pipe\cloak-code-") && a.len() > 50,
        "{a}"
    );
}

#[cfg(windows)]
mod windows {
    //! The named pipe: its name random (kept in the private folder, where
    //! only you can read it), its first instance ours (so nobody holds the
    //! name before us), remote clients refused, each client's account
    //! compared with ours, and the server's checked by the client: a pipe
    //! of someone else's is never talked to.

    use std::path::Path;

    use tokio::net::windows::named_pipe::{
        ClientOptions, NamedPipeClient, NamedPipeServer, ServerOptions,
    };
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::Security::{
        EqualSid, GetTokenInformation, TOKEN_QUERY, TOKEN_USER, TokenUser,
    };
    use windows_sys::Win32::System::Pipes::{
        GetNamedPipeClientProcessId, GetNamedPipeServerProcessId,
    };
    use windows_sys::Win32::System::Threading::{
        GetCurrentProcess, OpenProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION,
    };

    use super::Stream;

    /// The file in the private folder with the running daemon's pipe name.
    pub const NAME_FILE: &str = "code.pipe";

    /// The server's instances: one waits for the next client.
    pub struct Pipes {
        name: String,
        next: NamedPipeServer,
    }

    impl Pipes {
        /// `file`: where the pipe's name is written ([`NAME_FILE`]).
        pub fn new(file: &Path) -> Result<Pipes, String> {
            // A daemon answering already (its own pipe, checked): don't
            // start another.
            if connect(file).is_ok() {
                return Err("a daemon is running already".into());
            }
            let name = super::random_pipe_name();
            let next = ServerOptions::new()
                .first_pipe_instance(true)
                .reject_remote_clients(true)
                .create(&name)
                .map_err(|e| format!("{name}: {e}"))?;
            // Written once the pipe is ours: a client finds a name only
            // when there's a pipe of ours behind it.
            let tmp = file.with_extension("tmp");
            std::fs::write(&tmp, &name)
                .and_then(|_| std::fs::rename(&tmp, file))
                .map_err(|e| format!("{}: {e}", file.display()))?;
            Ok(Pipes { name, next })
        }

        /// The next client: None if it isn't you.
        pub async fn accept(&mut self) -> std::io::Result<Option<Stream>> {
            self.next.connect().await?;
            let fresh = ServerOptions::new()
                .reject_remote_clients(true)
                .create(&self.name)?;
            let s = std::mem::replace(&mut self.next, fresh);
            let raw = std::os::windows::io::AsRawHandle::as_raw_handle(&s) as HANDLE;
            if !peer_is_us(raw, true) {
                tracing::warn!("refused a pipe client of another account");
                return Ok(None);
            }
            Ok(Some(Box::pin(s)))
        }
    }

    /// Connects to the daemon whose pipe name is in `file`, if that pipe
    /// is served by your own account.
    pub fn connect(file: &Path) -> std::io::Result<Stream> {
        let name = std::fs::read_to_string(file)?;
        let name = name.trim();
        if !name.starts_with(r"\\.\pipe\cloak-code-") {
            return Err(std::io::Error::other("not a pipe name of cloak-code's"));
        }
        let c: NamedPipeClient = ClientOptions::new().open(name)?;
        let raw = std::os::windows::io::AsRawHandle::as_raw_handle(&c) as HANDLE;
        if !peer_is_us(raw, false) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "the pipe isn't served by your own account",
            ));
        }
        Ok(Box::pin(c))
    }

    /// A token's user SID, as bytes (copied out of the buffer).
    unsafe fn token_user(token: HANDLE) -> Option<Vec<u8>> {
        let mut len = 0u32;
        unsafe { GetTokenInformation(token, TokenUser, std::ptr::null_mut(), 0, &mut len) };
        if len == 0 {
            return None;
        }
        let mut buf = vec![0u8; len as usize];
        let ok = unsafe {
            GetTokenInformation(token, TokenUser, buf.as_mut_ptr().cast(), len, &mut len)
        };
        (ok != 0).then_some(buf)
    }

    /// Whether the other end of the pipe (its client, or with `client`
    /// false its server) runs as the same account as this process.
    fn peer_is_us(pipe: HANDLE, client: bool) -> bool {
        // SAFETY: plain Win32 calls on handles we own, each closed; the
        // SID pointers point into buffers alive until compared.
        unsafe {
            let mut pid = 0u32;
            let got = if client {
                GetNamedPipeClientProcessId(pipe, &mut pid)
            } else {
                GetNamedPipeServerProcessId(pipe, &mut pid)
            };
            if got == 0 {
                return false;
            }
            let proc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if proc.is_null() {
                return false;
            }
            let mut theirs: HANDLE = std::ptr::null_mut();
            let opened = OpenProcessToken(proc, TOKEN_QUERY, &mut theirs);
            CloseHandle(proc);
            if opened == 0 {
                return false;
            }
            let them = token_user(theirs);
            CloseHandle(theirs);
            let mut ours: HANDLE = std::ptr::null_mut();
            if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut ours) == 0 {
                return false;
            }
            let us = token_user(ours);
            CloseHandle(ours);
            match (them, us) {
                (Some(a), Some(b)) => {
                    let a = &*(a.as_ptr() as *const TOKEN_USER);
                    let b = &*(b.as_ptr() as *const TOKEN_USER);
                    EqualSid(a.User.Sid, b.User.Sid) != 0
                }
                _ => false,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_same_user() {
        assert!(same_user(1000, 1000));
        assert!(!same_user(1001, 1000));
        assert!(!same_user(0, 1000));
    }

    #[cfg(unix)]
    #[test]
    fn a_shared_folder_is_refused() {
        use std::os::unix::fs::PermissionsExt;
        let t = tempfile::tempdir().unwrap();
        let d = t.path().join("rt");
        private_dir(&d).unwrap();
        let mode = std::fs::metadata(&d).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o700);
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o755)).unwrap();
        let e = private_dir(&d).unwrap_err();
        assert!(e.contains("private"), "{e}");
        // A link to a private folder isn't one either.
        let real = t.path().join("real");
        private_dir(&real).unwrap();
        let link = t.path().join("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        assert!(private_dir(&link).is_err());
    }
}
