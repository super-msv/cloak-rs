//! Reading what a command left in its overlay's upper folder (Linux,
//! unprivileged overlayfs with `userxattr`): new and changed files and
//! folders as they are, removed ones as whiteouts (character devices
//! 0:0), and folders replaced whole marked opaque (`user.overlay.opaque`).
//! Applying them is [`crate::checkpoint::Journal::apply_overlay`].

use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::{Path, PathBuf};

/// One thing the command did, by path within the project.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Entry {
    /// Removed.
    Removed(PathBuf),
    /// A folder made or changed; `opaque`: what was there before is
    /// gone, but for what the overlay holds.
    Dir {
        /// The folder.
        rel: PathBuf,
        /// Replaced whole.
        opaque: bool,
        /// Its permissions.
        mode: u32,
    },
    /// A file written (its new content is in the upper folder).
    File {
        /// The file.
        rel: PathBuf,
        /// Its permissions.
        mode: u32,
    },
    /// A link made.
    Link {
        /// The link.
        rel: PathBuf,
        /// Where it leads.
        target: PathBuf,
    },
}

/// `Some` when `p` is an overlayfs whiteout (a character device 0:0).
pub fn whiteout(p: &Path) -> Option<()> {
    let m = std::fs::symlink_metadata(p).ok()?;
    (m.file_type().is_char_device() && m.rdev() == 0).then_some(())
}

/// Whether the folder `p` is marked opaque.
fn opaque(p: &Path) -> bool {
    let Ok(c) = std::ffi::CString::new(p.as_os_str().as_bytes()) else {
        return false;
    };
    let mut buf = [0u8; 4];
    for name in [c"user.overlay.opaque", c"trusted.overlay.opaque"] {
        // SAFETY: valid C strings and a buffer of the size given.
        let n = unsafe {
            libc::lgetxattr(
                c.as_ptr(),
                name.as_ptr(),
                buf.as_mut_ptr().cast(),
                buf.len(),
            )
        };
        if n >= 1 && buf[0] == b'y' {
            return true;
        }
    }
    false
}

/// Everything in `upper`, parents before what's in them, in name order.
pub fn entries(upper: &Path) -> Vec<Entry> {
    let mut out = Vec::new();
    walk(upper, Path::new(""), &mut out);
    out
}

fn walk(upper: &Path, rel: &Path, out: &mut Vec<Entry>) {
    let dir = upper.join(rel);
    let Ok(rd) = std::fs::read_dir(&dir) else {
        return;
    };
    let mut names: Vec<_> = rd.flatten().map(|e| e.file_name()).collect();
    names.sort();
    for name in names {
        let r = rel.join(&name);
        let p = upper.join(&r);
        let Ok(m) = std::fs::symlink_metadata(&p) else {
            continue;
        };
        let t = m.file_type();
        let mode = m.mode() & 0o777;
        if whiteout(&p).is_some() {
            out.push(Entry::Removed(r));
        } else if t.is_dir() {
            out.push(Entry::Dir {
                rel: r.clone(),
                opaque: opaque(&p),
                mode,
            });
            walk(upper, &r, out);
        } else if t.is_file() {
            out.push(Entry::File { rel: r, mode });
        } else if t.is_symlink()
            && let Ok(target) = std::fs::read_link(&p)
        {
            out.push(Entry::Link { rel: r, target });
        }
        // (Devices, fifos and sockets made inside aren't carried out.)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lists_parents_first() {
        let d = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(d.path().join("b/c")).unwrap();
        std::fs::write(d.path().join("a"), "x").unwrap();
        std::fs::write(d.path().join("b/c/f"), "y").unwrap();
        std::os::unix::fs::symlink("a", d.path().join("l")).unwrap();
        let rels: Vec<String> = entries(d.path())
            .iter()
            .map(|e| match e {
                Entry::Removed(r) | Entry::File { rel: r, .. } | Entry::Link { rel: r, .. } => {
                    r.display().to_string()
                }
                Entry::Dir { rel, .. } => format!("{}/", rel.display()),
            })
            .collect();
        assert_eq!(rels, ["a", "b/", "b/c/", "b/c/f", "l"]);
    }
}
