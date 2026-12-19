//! Reading and writing a file without following links on the way.
//!
//! The edit and write tools run outside the sandbox. They decide whether a
//! path is protected or outside the project on where it really leads
//! ([`crate::permissions::resolve_links`]), then write to exactly that
//! place: every folder on the way is opened without following a link
//! (`O_NOFOLLOW`, one component at a time from `/`), and so is the file.
//! A link swapped in between the check and the write makes the write fail
//! instead of landing somewhere else. Missing folders are made the same
//! way. Windows has no such calls: there the path is checked for links
//! just before writing (a narrower race remains).

use std::io;
use std::path::Path;

/// Why it failed, for people: a link in the way is named as one.
pub fn explain(path: &Path, e: &io::Error) -> String {
    #[cfg(unix)]
    if matches!(e.raw_os_error(), Some(libc::ELOOP) | Some(libc::ENOTDIR)) {
        return format!(
            "{}: a link is in the way (it changed since it was checked); cloak-code doesn't \
             read or write through links it didn't check: try again",
            path.display()
        );
    }
    format!("{}: {e}", path.display())
}

#[cfg(unix)]
mod imp {
    use std::ffi::CString;
    use std::fs::File;
    use std::io::{self, Read, Write};
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::ffi::OsStrExt;
    use std::path::{Component, Path};

    #[cfg(any(target_os = "linux", target_os = "android"))]
    const DIR_FLAGS: libc::c_int = libc::O_PATH | libc::O_DIRECTORY;
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    const DIR_FLAGS: libc::c_int = libc::O_RDONLY | libc::O_DIRECTORY;

    fn cstr(b: &[u8]) -> io::Result<CString> {
        CString::new(b)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "a NUL in the path"))
    }

    fn openat(dir: &OwnedFd, name: &CString, flags: libc::c_int) -> io::Result<OwnedFd> {
        openat_mode(dir, name, flags, 0o666)
    }

    fn openat_mode(
        dir: &OwnedFd,
        name: &CString,
        flags: libc::c_int,
        mode: libc::c_uint,
    ) -> io::Result<OwnedFd> {
        // SAFETY: a valid fd and C string; the result is owned below.
        let fd = unsafe {
            libc::openat(
                dir.as_raw_fd(),
                name.as_ptr(),
                flags | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                mode,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: a fresh fd we own.
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    }

    /// The folder `path` (absolute, no `..`), opened one component at a
    /// time without following links; missing ones made when `create`.
    pub fn open_dir(path: &Path, create: bool) -> io::Result<OwnedFd> {
        let root = cstr(b"/")?;
        // SAFETY: a valid C string; owned below.
        let fd = unsafe { libc::open(root.as_ptr(), DIR_FLAGS | libc::O_CLOEXEC) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: a fresh fd we own.
        let mut dir = unsafe { OwnedFd::from_raw_fd(fd) };
        for c in path.components() {
            match c {
                Component::RootDir => {}
                Component::Normal(n) => {
                    let name = cstr(n.as_bytes())?;
                    dir = match openat(&dir, &name, DIR_FLAGS) {
                        Err(e) if create && e.raw_os_error() == Some(libc::ENOENT) => {
                            // SAFETY: a valid fd and C string.
                            let r = unsafe { libc::mkdirat(dir.as_raw_fd(), name.as_ptr(), 0o777) };
                            if r != 0 {
                                let e = io::Error::last_os_error();
                                if e.raw_os_error() != Some(libc::EEXIST) {
                                    return Err(e);
                                }
                            }
                            openat(&dir, &name, DIR_FLAGS)?
                        }
                        other => other?,
                    };
                }
                _ => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "not a plain absolute path",
                    ));
                }
            }
        }
        Ok(dir)
    }

    fn split(path: &Path) -> io::Result<(&Path, CString)> {
        match (path.parent(), path.file_name()) {
            (Some(p), Some(n)) => Ok((p, cstr(n.as_bytes())?)),
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "not a file path",
            )),
        }
    }

    pub fn read(path: &Path) -> io::Result<Vec<u8>> {
        let (parent, name) = split(path)?;
        let dir = open_dir(parent, false)?;
        let mut f = File::from(openat(&dir, &name, libc::O_RDONLY)?);
        let mut v = Vec::new();
        f.read_to_end(&mut v)?;
        Ok(v)
    }

    pub fn write(path: &Path, bytes: &[u8]) -> io::Result<()> {
        create(path)?.write_all(bytes)
    }

    pub fn write_private(path: &Path, bytes: &[u8]) -> io::Result<()> {
        use std::os::unix::fs::PermissionsExt;
        let (parent, name) = split(path)?;
        let dir = open_dir(parent, true)?;
        let mut f = File::from(openat_mode(
            &dir,
            &name,
            libc::O_WRONLY | libc::O_CREAT | libc::O_TRUNC,
            0o600,
        )?);
        // A file that was there keeps its mode through O_TRUNC: narrow it
        // before anything is written.
        f.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        f.write_all(bytes)
    }

    pub fn create(path: &Path) -> io::Result<File> {
        let (parent, name) = split(path)?;
        let dir = open_dir(parent, true)?;
        Ok(File::from(openat(
            &dir,
            &name,
            libc::O_WRONLY | libc::O_CREAT | libc::O_TRUNC,
        )?))
    }

    pub fn symlink(target: &Path, path: &Path) -> io::Result<()> {
        let (parent, name) = split(path)?;
        let dir = open_dir(parent, true)?;
        let t = cstr(target.as_os_str().as_bytes())?;
        // SAFETY: a valid fd and C strings.
        if unsafe { libc::symlinkat(t.as_ptr(), dir.as_raw_fd(), name.as_ptr()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    pub fn remove(path: &Path) -> io::Result<()> {
        let (parent, name) = split(path)?;
        let dir = open_dir(parent, false)?;
        // SAFETY: a zeroed stat filled by fstatat on a valid fd and name.
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        let r = unsafe {
            libc::fstatat(
                dir.as_raw_fd(),
                name.as_ptr(),
                &mut st,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        };
        if r != 0 {
            return Err(io::Error::last_os_error());
        }
        let is_dir = st.st_mode & libc::S_IFMT == libc::S_IFDIR;
        if is_dir {
            for e in std::fs::read_dir(path)?.flatten() {
                remove(&path.join(e.file_name()))?;
            }
        }
        let flags = if is_dir { libc::AT_REMOVEDIR } else { 0 };
        // SAFETY: a valid fd and C string.
        if unsafe { libc::unlinkat(dir.as_raw_fd(), name.as_ptr(), flags) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

#[cfg(not(unix))]
mod imp {
    use std::io;
    use std::path::Path;

    fn no_links(path: &Path) -> io::Result<()> {
        let mut p = std::path::PathBuf::new();
        for c in path.components() {
            p.push(c);
            if std::fs::symlink_metadata(&p).is_ok_and(|m| m.file_type().is_symlink()) {
                return Err(io::Error::other(format!(
                    "{} is a link: cloak-code doesn't write through links it didn't check",
                    p.display()
                )));
            }
        }
        Ok(())
    }

    pub fn read(path: &Path) -> io::Result<Vec<u8>> {
        no_links(path)?;
        std::fs::read(path)
    }

    pub fn write(path: &Path, bytes: &[u8]) -> io::Result<()> {
        no_links(path)?;
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        no_links(path)?;
        std::fs::write(path, bytes)
    }

    pub fn write_private(path: &Path, bytes: &[u8]) -> io::Result<()> {
        // Files under the user's profile are private by its ACL.
        write(path, bytes)
    }
}

/// Makes the folder `path` (and those above it), following no link on
/// the way. `path` must be absolute.
pub fn make_dir(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        imp::open_dir(path, true).map(drop)
    }
    #[cfg(not(unix))]
    {
        std::fs::create_dir_all(path)
    }
}

/// `path`'s bytes, read without following any link on the way. `path`
/// must be absolute with links already resolved.
pub fn read(path: &Path) -> io::Result<Vec<u8>> {
    imp::read(path)
}

/// Writes `bytes` to `path` (made or replaced), its missing folders made,
/// without following any link on the way: one there fails the write.
/// `path` must be absolute with links already resolved.
pub fn write(path: &Path, bytes: &[u8]) -> io::Result<()> {
    imp::write(path, bytes)
}

/// As [`write()`], readable and writable by the owner alone (0600 on Unix,
/// an existing file narrowed too): for conversations written out.
pub fn write_private(path: &Path, bytes: &[u8]) -> io::Result<()> {
    imp::write_private(path, bytes)
}

/// Opens `path` for writing (made or emptied), its missing folders made,
/// following no link on the way.
#[cfg(unix)]
pub fn create(path: &Path) -> io::Result<std::fs::File> {
    imp::create(path)
}

/// Makes the link `path` leading to `target`, following no link on the
/// way to it.
#[cfg(unix)]
pub fn symlink(target: &Path, path: &Path) -> io::Result<()> {
    imp::symlink(target, path)
}

/// Removes `path` (a folder with all that's in it), following no link on
/// the way: a link is removed itself, never what it leads to.
#[cfg(unix)]
pub fn remove(path: &Path) -> io::Result<()> {
    imp::remove(path)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn links_on_the_way_fail() {
        let d = tempfile::tempdir().unwrap();
        let base = crate::permissions::resolve_links(d.path());
        let outside = base.join("outside");
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(outside.join("rc"), "safe").unwrap();
        let proj = base.join("proj");
        std::fs::create_dir_all(&proj).unwrap();
        // A plain write, folders made.
        write(&proj.join("a/b/c.txt"), b"hi").unwrap();
        assert_eq!(read(&proj.join("a/b/c.txt")).unwrap(), b"hi");
        // The file swapped for a link: refused, the target untouched.
        std::os::unix::fs::symlink(outside.join("rc"), proj.join("out")).unwrap();
        let e = write(&proj.join("out"), b"pwned").unwrap_err();
        assert!(explain(&proj.join("out"), &e).contains("link"));
        // A folder on the way swapped for a link: refused too.
        std::os::unix::fs::symlink(&outside, proj.join("dir")).unwrap();
        assert!(write(&proj.join("dir/rc"), b"pwned").is_err());
        assert!(write(&proj.join("dir/new"), b"pwned").is_err());
        assert!(read(&proj.join("dir/rc")).is_err());
        assert_eq!(std::fs::read_to_string(outside.join("rc")).unwrap(), "safe");
        assert!(!outside.join("new").exists());
    }

    #[test]
    fn private_writes_are_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir().unwrap();
        let base = crate::permissions::resolve_links(d.path());
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        // A new file.
        let new = base.join("a/new.md");
        write_private(&new, b"talk").unwrap();
        assert_eq!(mode(&new), 0o600);
        assert_eq!(std::fs::read(&new).unwrap(), b"talk");
        // One that was there, readable by all: narrowed.
        let old = base.join("old.md");
        std::fs::write(&old, "before").unwrap();
        std::fs::set_permissions(&old, std::fs::Permissions::from_mode(0o644)).unwrap();
        write_private(&old, b"after").unwrap();
        assert_eq!(mode(&old), 0o600);
        assert_eq!(std::fs::read(&old).unwrap(), b"after");
        // Links are still refused.
        std::os::unix::fs::symlink(&old, base.join("ln")).unwrap();
        assert!(write_private(&base.join("ln"), b"x").is_err());
    }
}
