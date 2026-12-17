//! Finding which process opened a connection.

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
pub use linux::*;

#[cfg(target_os = "macos")]
mod macos;
#[cfg(target_os = "macos")]
pub use macos::owner;

#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub use windows::owner;

/// Stands for "no uid" where the system has none (Windows).
pub const NO_UID: u32 = u32::MAX;

/// A user's name, or the uid as text.
#[cfg(unix)]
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

#[cfg(windows)]
pub fn user_name(uid: u32) -> String {
    if uid == NO_UID {
        String::new()
    } else {
        uid.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
        #[cfg(unix)]
        assert_eq!(owner.uid, unsafe { libc::getuid() });
        assert_eq!(owner.pid, Some(std::process::id()));
        let exe = owner.exe.expect("exe");
        let me = std::env::current_exe().unwrap();
        assert_eq!(
            std::path::Path::new(&exe).file_name(),
            me.file_name(),
            "{exe}"
        );
    }
}
