//! The folders the VPN reads and writes as root (or SYSTEM): made so only
//! administrators can change them, and refused if someone else could.

#[cfg(unix)]
use std::path::Path;

/// Makes `dir` (and its parents) a folder only this user can use (mode
/// 0700), or refuses it: not a folder of this user's, or reachable through
/// a folder others can change. For the root VPN's cache, whose contents it
/// trusts.
#[cfg(unix)]
pub fn private_dir(dir: &Path) -> Result<(), String> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
    let me = unsafe { libc::geteuid() };
    let shown = dir.display();
    // Parents first: a folder others can write to lets them swap ours out.
    parents_trusted(dir).map_err(|e| format!("{e}; choose another block.cache_dir"))?;
    match std::fs::symlink_metadata(dir) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(dir)
                .map_err(|e| format!("{shown}: {e}"))?;
        }
        Err(e) => return Err(format!("{shown}: {e}")),
        Ok(m) if !m.is_dir() => return Err(format!("{shown}: not a folder")),
        Ok(m) if m.uid() != me => {
            return Err(format!(
                "{shown} belongs to another user: remove it, and cloak-vpn makes it again"
            ));
        }
        Ok(_) => {}
    }
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
        .map_err(|e| format!("{shown}: {e}"))
}

/// A new, empty file at `path` (whatever was there is removed first, so no
/// one keeps an old one open) that only its owner can read, or its owner
/// and `group` (mode 0640): logs and state that name the sites you visit.
#[cfg(unix)]
pub fn private_file(path: &Path, group: Option<&str>) -> Result<std::fs::File, String> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let shown = path.display();
    let gid = group.map(group_id).transpose()?;
    match std::fs::remove_file(path) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
            return Err(format!("{shown}: {e}"));
        }
        _ => {}
    }
    let file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| format!("{shown}: {e}"))?;
    if let Some(gid) = gid {
        std::os::unix::fs::fchown(&file, None, Some(gid)).map_err(|e| format!("{shown}: {e}"))?;
        file.set_permissions(std::fs::Permissions::from_mode(0o640))
            .map_err(|e| format!("{shown}: {e}"))?;
    }
    Ok(file)
}

/// Writes `bytes` to `path` through [`private_file`] and a rename, so the
/// file is never readable by others, even for a moment.
#[cfg(unix)]
pub fn write_private(path: &Path, bytes: &[u8], group: Option<&str>) -> Result<(), String> {
    use std::io::Write;
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    let tmp = std::path::PathBuf::from(tmp);
    let result = private_file(&tmp, group).and_then(|mut f| {
        f.write_all(bytes)
            .and_then(|()| std::fs::rename(&tmp, path))
            .map_err(|e| format!("{}: {e}", path.display()))
    });
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
}

/// The id of the group named `name`.
#[cfg(unix)]
pub fn group_id(name: &str) -> Result<u32, String> {
    find_group(name)?.ok_or_else(|| format!("control_group: no group named `{name}`"))
}

/// Calls a `get*_r` lookup with a buffer that grows while it's too small.
/// The daemon's threads look users and groups up at the same time: the
/// `_r` forms keep each call's result in its own buffer.
#[cfg(unix)]
fn with_buffer(
    what: &str,
    mut call: impl FnMut(&mut [libc::c_char]) -> libc::c_int,
) -> Result<(), String> {
    let mut buf = vec![0 as libc::c_char; 1024];
    loop {
        match call(&mut buf) {
            0 => return Ok(()),
            libc::ERANGE if buf.len() < 1 << 20 => buf.resize(buf.len() * 2, 0),
            e => {
                return Err(format!(
                    "looking up {what}: {}",
                    std::io::Error::from_raw_os_error(e)
                ));
            }
        }
    }
}

/// The id of the user named `name`, if there is one (getpwnam_r).
#[cfg(unix)]
pub fn find_user(name: &str) -> Result<Option<u32>, String> {
    let c = std::ffi::CString::new(name).map_err(|_| format!("bad user name `{name}`"))?;
    let mut uid = None;
    with_buffer(&format!("the user `{name}`"), |buf| {
        // SAFETY: a zeroed passwd, a buffer of buf.len() bytes and a
        // result pointer, all ours; the result is read before they go.
        let mut pw: libc::passwd = unsafe { std::mem::zeroed() };
        let mut out: *mut libc::passwd = std::ptr::null_mut();
        let r =
            unsafe { libc::getpwnam_r(c.as_ptr(), &mut pw, buf.as_mut_ptr(), buf.len(), &mut out) };
        uid = (r == 0 && !out.is_null()).then_some(pw.pw_uid);
        r
    })?;
    Ok(uid)
}

/// The id of the group named `name`, if there is one (getgrnam_r).
#[cfg(unix)]
pub fn find_group(name: &str) -> Result<Option<u32>, String> {
    let c = std::ffi::CString::new(name).map_err(|_| format!("bad group name `{name}`"))?;
    let mut gid = None;
    with_buffer(&format!("the group `{name}`"), |buf| {
        // SAFETY: as in find_user, with a group.
        let mut gr: libc::group = unsafe { std::mem::zeroed() };
        let mut out: *mut libc::group = std::ptr::null_mut();
        let r =
            unsafe { libc::getgrnam_r(c.as_ptr(), &mut gr, buf.as_mut_ptr(), buf.len(), &mut out) };
        gid = (r == 0 && !out.is_null()).then_some(gr.gr_gid);
        r
    })?;
    Ok(gid)
}

/// The name of the user with id `uid`, if there is one (getpwuid_r).
#[cfg(unix)]
pub fn user_name_of(uid: u32) -> Option<String> {
    let mut name = None;
    with_buffer("a user", |buf| {
        // SAFETY: as in find_user; the name is copied out before the
        // buffer goes.
        let mut pw: libc::passwd = unsafe { std::mem::zeroed() };
        let mut out: *mut libc::passwd = std::ptr::null_mut();
        let r = unsafe { libc::getpwuid_r(uid, &mut pw, buf.as_mut_ptr(), buf.len(), &mut out) };
        if r == 0 && !out.is_null() {
            name = Some(
                unsafe { std::ffi::CStr::from_ptr(pw.pw_name) }
                    .to_string_lossy()
                    .into_owned(),
            );
        }
        r
    })
    .ok()?;
    name
}

/// Whether only root can change `path`'s parents: each owned by root (or
/// this user) and not writable by others, unless sticky.
#[cfg(unix)]
fn parents_trusted(path: &Path) -> Result<(), String> {
    use std::os::unix::fs::MetadataExt;
    let me = unsafe { libc::geteuid() };
    for parent in path.ancestors().skip(1) {
        let Ok(m) = std::fs::metadata(parent) else {
            continue;
        };
        let mode = m.mode();
        let trusted = m.uid() == 0 || m.uid() == me || outside_namespace(m.uid());
        if !trusted || (mode & 0o022 != 0 && mode & 0o1000 == 0) {
            return Err(format!(
                "{}: {} can be changed by other users",
                path.display(),
                parent.display()
            ));
        }
    }
    Ok(())
}

/// Copies the program `from` into `dir`, a folder only root can change
/// (made if missing, mode 0755), and returns the copy (mode 0755). The
/// root service runs the copy: run from where its user can write
/// (~/.cargo/bin), that user could swap in their own program.
#[cfg(unix)]
pub fn install_program(from: &Path, dir: &Path) -> Result<std::path::PathBuf, String> {
    use std::io::Write;
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
    let shown = dir.display();
    parents_trusted(dir)?;
    match std::fs::symlink_metadata(dir) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o755)
                .create(dir)
                .map_err(|e| format!("{shown}: {e}"))?;
        }
        Err(e) => return Err(format!("{shown}: {e}")),
        Ok(m) if !m.is_dir() => return Err(format!("{shown}: not a folder")),
        Ok(m) if m.uid() != unsafe { libc::geteuid() } && !outside_namespace(m.uid()) => {
            return Err(format!(
                "{shown} belongs to another user: remove it, and cloak makes it again"
            ));
        }
        Ok(_) => {}
    }
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o755))
        .map_err(|e| format!("{shown}: {e}"))?;
    let name = from.file_name().ok_or("no file name")?;
    let to = dir.join(name);
    if from.canonicalize().ok() == to.canonicalize().ok() {
        // Already the installed copy.
        return Ok(to);
    }
    let bytes = std::fs::read(from).map_err(|e| format!("{}: {e}", from.display()))?;
    let tmp = dir.join(format!(".{}.new", name.to_string_lossy()));
    let _ = std::fs::remove_file(&tmp);
    let written = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o755)
        .open(&tmp)
        .and_then(|mut f| {
            f.write_all(&bytes)?;
            f.set_permissions(std::fs::Permissions::from_mode(0o755))?;
            f.sync_all()
        })
        .and_then(|()| std::fs::rename(&tmp, &to));
    if let Err(e) = written {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!("copying {} to {shown}: {e}", from.display()));
    }
    Ok(to)
}

/// Whether `uid` is the owner shown for files owned outside the user
/// namespace this runs in (such as the host's root, in a container): no
/// one in here can change them.
#[cfg(unix)]
fn outside_namespace(uid: u32) -> bool {
    #[cfg(target_os = "linux")]
    {
        let read = |p: &str| std::fs::read_to_string(p).unwrap_or_default();
        let overflow = read("/proc/sys/kernel/overflowuid").trim().parse::<u32>();
        let map = read("/proc/self/uid_map");
        let in_namespace = map.split_whitespace().collect::<Vec<_>>() != ["0", "0", "4294967295"];
        in_namespace && overflow == Ok(uid)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = uid;
        false
    }
}

#[cfg(windows)]
pub use windows::{READABLE, privileged, program_files, secure_program_data, secure_tree};

#[cfg(windows)]
mod windows {
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::fs::MetadataExt;
    use std::path::{Path, PathBuf};

    use windows_sys::Win32::Foundation::{ERROR_SUCCESS, LocalFree};
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, GetNamedSecurityInfoW,
        SDDL_REVISION_1, SE_FILE_OBJECT, SetNamedSecurityInfoW,
    };
    use windows_sys::Win32::Security::{
        ACL, DACL_SECURITY_INFORMATION, GetSecurityDescriptorDacl, GetSecurityDescriptorOwner,
        IsWellKnownSid, OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION,
        PSECURITY_DESCRIPTOR, PSID, SECURITY_ATTRIBUTES, WinBuiltinAdministratorsSid,
        WinLocalSystemSid,
    };
    use windows_sys::Win32::Storage::FileSystem::CreateDirectoryW;

    /// Owned by Administrators; SYSTEM and Administrators may do anything,
    /// users may read (the desktop app reads vpn.toml). Not inherited from
    /// the folder above. Credential files get their own, narrower access
    /// when written (`cloak_reqwest::vault::write_private`).
    pub const READABLE: &str = "O:BAG:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)";
    /// The same without users: logs, the blocklist cache.
    pub const PRIVATE: &str = "O:BAG:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";

    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;

    fn wide(path: &Path) -> Vec<u16> {
        path.as_os_str().encode_wide().chain([0]).collect()
    }

    /// A security descriptor from SDDL, freed on drop.
    struct Descriptor(PSECURITY_DESCRIPTOR);

    impl Descriptor {
        fn new(sddl: &str) -> Result<Descriptor, String> {
            let text: Vec<u16> = sddl.encode_utf16().chain([0]).collect();
            let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
            // SAFETY: a valid wide string and out pointer.
            let ok = unsafe {
                ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    text.as_ptr(),
                    SDDL_REVISION_1,
                    &mut sd,
                    std::ptr::null_mut(),
                )
            };
            if ok == 0 {
                return Err(format!("{sddl}: {}", std::io::Error::last_os_error()));
            }
            Ok(Descriptor(sd))
        }

        fn owner(&self) -> PSID {
            let mut owner: PSID = std::ptr::null_mut();
            let mut defaulted = 0;
            // SAFETY: a valid descriptor; the SID points into it.
            unsafe { GetSecurityDescriptorOwner(self.0, &mut owner, &mut defaulted) };
            owner
        }

        fn dacl(&self) -> *mut ACL {
            let (mut present, mut defaulted) = (0, 0);
            let mut dacl: *mut ACL = std::ptr::null_mut();
            // SAFETY: as above.
            unsafe { GetSecurityDescriptorDacl(self.0, &mut present, &mut dacl, &mut defaulted) };
            dacl
        }
    }

    impl Drop for Descriptor {
        fn drop(&mut self) {
            // SAFETY: allocated by ConvertStringSecurityDescriptor…W.
            unsafe { LocalFree(self.0) };
        }
    }

    /// Whether SYSTEM or Administrators own `path` (not following links).
    fn owned_by_admins(path: &Path) -> Result<bool, String> {
        let name = wide(path);
        let mut owner: PSID = std::ptr::null_mut();
        let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        // SAFETY: valid pointers; `sd` is freed below and `owner` points
        // into it.
        let err = unsafe {
            GetNamedSecurityInfoW(
                name.as_ptr(),
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION,
                &mut owner,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &mut sd,
            )
        };
        if err != ERROR_SUCCESS {
            return Err(format!(
                "{}: {}",
                path.display(),
                std::io::Error::from_raw_os_error(err as i32)
            ));
        }
        let ok = privileged(owner);
        // SAFETY: allocated by GetNamedSecurityInfoW.
        unsafe { LocalFree(sd) };
        Ok(ok)
    }

    /// Whether `sid` (a valid SID) is SYSTEM, Administrators or an
    /// administrator's account.
    pub fn privileged(sid: PSID) -> bool {
        // SAFETY: the caller passes a valid SID.
        let known = unsafe {
            IsWellKnownSid(sid, WinLocalSystemSid) != 0
                || IsWellKnownSid(sid, WinBuiltinAdministratorsSid) != 0
        };
        known || an_administrator(sid)
    }

    /// Whether `sid` is a member of the local Administrators group: what an
    /// administrator makes (`cloak setup` run as one, a config edited in an
    /// elevated editor) belongs to their own account, not to the group.
    fn an_administrator(sid: PSID) -> bool {
        use windows_sys::Win32::NetworkManagement::NetManagement::{
            LOCALGROUP_MEMBERS_INFO_0, NetApiBufferFree, NetLocalGroupGetMembers,
        };
        use windows_sys::Win32::Security::{
            CreateWellKnownSid, EqualSid, LookupAccountSidW, SID_NAME_USE,
        };
        // The group's name (it differs by language), from its SID.
        let mut admins = [0u8; 68];
        let mut size = admins.len() as u32;
        let mut name = [0u16; 256];
        let mut name_len = name.len() as u32;
        let mut domain = [0u16; 256];
        let mut domain_len = domain.len() as u32;
        let mut kind: SID_NAME_USE = 0;
        // SAFETY: buffers and their sizes as the calls expect.
        let named = unsafe {
            CreateWellKnownSid(
                WinBuiltinAdministratorsSid,
                std::ptr::null_mut(),
                admins.as_mut_ptr().cast(),
                &mut size,
            ) != 0
                && LookupAccountSidW(
                    std::ptr::null(),
                    admins.as_mut_ptr().cast(),
                    name.as_mut_ptr(),
                    &mut name_len,
                    domain.as_mut_ptr(),
                    &mut domain_len,
                    &mut kind,
                ) != 0
        };
        if !named {
            return false;
        }
        let mut buf: *mut u8 = std::ptr::null_mut();
        let (mut read, mut total, mut resume) = (0u32, 0u32, 0usize);
        // SAFETY: a NUL-terminated name; the buffer is freed below.
        let err = unsafe {
            NetLocalGroupGetMembers(
                std::ptr::null(),
                name.as_ptr(),
                0,
                &mut buf,
                u32::MAX,
                &mut read,
                &mut total,
                &mut resume,
            )
        };
        if err != 0 || buf.is_null() {
            return false;
        }
        // SAFETY: `read` entries of level 0, as asked.
        let members = unsafe {
            std::slice::from_raw_parts(buf as *const LOCALGROUP_MEMBERS_INFO_0, read as usize)
        };
        // SAFETY: valid SIDs.
        let found = members
            .iter()
            .any(|m| unsafe { EqualSid(m.lgrmi0_sid, sid) } != 0);
        // SAFETY: allocated by NetLocalGroupGetMembers.
        unsafe { NetApiBufferFree(buf.cast()) };
        found
    }

    /// Refuses `path` and everything in it unless SYSTEM or Administrators
    /// own it, and anything that leads elsewhere (a link or junction).
    fn check_tree(path: &Path) -> Result<(), String> {
        let m = std::fs::symlink_metadata(path).map_err(|e| format!("{}: {e}", path.display()))?;
        if m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(format!(
                "{} is a link: remove it, and cloak-vpn makes a folder there",
                path.display()
            ));
        }
        if !owned_by_admins(path)? {
            return Err(format!(
                "{} doesn't belong to an administrator, so someone else may have changed it: \
                 check it and remove it (or `takeown /a /r /f` it) as an administrator",
                path.display()
            ));
        }
        if m.is_dir() {
            let entries =
                std::fs::read_dir(path).map_err(|e| format!("{}: {e}", path.display()))?;
            for e in entries {
                let e = e.map_err(|e| format!("{}: {e}", path.display()))?;
                check_tree(&e.path())?;
            }
        }
        Ok(())
    }

    /// Makes `dir` with this access, or, if it's there, checks it and
    /// everything in it belongs to administrators and gives it this access.
    pub fn secure_tree(dir: &Path, sddl: &str) -> Result<(), String> {
        let sd = Descriptor::new(sddl)?;
        if !dir.exists() {
            if let Some(parent) = dir.parent() {
                std::fs::create_dir_all(parent)
                    .map_err(|e| format!("{}: {e}", parent.display()))?;
            }
            let attrs = SECURITY_ATTRIBUTES {
                nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor: sd.0,
                bInheritHandle: 0,
            };
            let name = wide(dir);
            // SAFETY: a valid wide string and attributes.
            if unsafe { CreateDirectoryW(name.as_ptr(), &attrs) } != 0 {
                return Ok(());
            }
            let e = std::io::Error::last_os_error();
            // Made meanwhile: checked as any other.
            if e.kind() != std::io::ErrorKind::AlreadyExists {
                return Err(format!("{}: {e}", dir.display()));
            }
        }
        check_tree(dir)?;
        let name = wide(dir);
        // SAFETY: a valid wide string; owner and DACL point into `sd`.
        let err = unsafe {
            SetNamedSecurityInfoW(
                name.as_ptr(),
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION
                    | DACL_SECURITY_INFORMATION
                    | PROTECTED_DACL_SECURITY_INFORMATION,
                sd.owner(),
                std::ptr::null_mut(),
                sd.dacl(),
                std::ptr::null(),
            )
        };
        if err != ERROR_SUCCESS {
            return Err(format!(
                "{}: setting who may use it: {}",
                dir.display(),
                std::io::Error::from_raw_os_error(err as i32)
            ));
        }
        // Anything slipped in before the access changed is refused now.
        check_tree(dir)
    }

    /// %ProgramData%\cloak and its state, run and cache folders: what the
    /// service reads (settings, credentials) and writes (logs). Folders
    /// configured elsewhere are left as they are.
    pub fn secure_program_data(config: &crate::config::Config) -> Result<(), String> {
        let root = crate::config::program_data();
        secure_tree(&root, READABLE)?;
        let net = &config.network;
        for (dir, sddl) in [
            (&net.state_dir, READABLE),
            (&net.runtime_dir, PRIVATE),
            (&config.block.cache_dir, PRIVATE),
        ] {
            if dir.starts_with(&root) {
                secure_tree(dir, sddl)?;
            }
        }
        // Credentials put here by hand (not written by cloak) would keep
        // the folder's read access for Users: only their owner, SYSTEM and
        // administrators may read them.
        let mut secrets = Vec::new();
        let mut look = |dir: &std::path::Path, ext: &str| {
            for e in std::fs::read_dir(dir).into_iter().flatten().flatten() {
                let p = e.path();
                if p.is_file() && p.extension().is_some_and(|x| x.eq_ignore_ascii_case(ext)) {
                    secrets.push(p);
                }
            }
        };
        look(&root, "env");
        look(&root, "key");
        for e in std::fs::read_dir(root.join("wireguard"))
            .into_iter()
            .flatten()
            .flatten()
        {
            look(&e.path(), "conf");
        }
        for f in secrets {
            cloak_reqwest::vault::restrict(&f).map_err(|e| format!("{}: {e}", f.display()))?;
        }
        Ok(())
    }

    /// %ProgramFiles%\cloak, where the service's program is copied to.
    pub fn program_files() -> PathBuf {
        std::env::var_os("ProgramFiles")
            .map(PathBuf::from)
            .unwrap_or_else(|| r"C:\Program Files".into())
            .join("cloak")
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    /// The thread-safe lookups, from many threads at once.
    #[cfg(unix)]
    #[test]
    fn users_and_groups_looked_up() {
        let threads: Vec<_> = (0..8)
            .map(|_| {
                std::thread::spawn(|| {
                    for _ in 0..200 {
                        assert_eq!(find_user("root").unwrap(), Some(0));
                        assert_eq!(user_name_of(0).as_deref(), Some("root"));
                        assert_eq!(find_user("no-such-user-cloak").unwrap(), None);
                        assert_eq!(find_group("no-such-group-cloak").unwrap(), None);
                    }
                })
            })
            .collect();
        for t in threads {
            t.join().unwrap();
        }
        let root_group = if cfg!(target_os = "macos") {
            "wheel"
        } else {
            "root"
        };
        assert_eq!(group_id(root_group).unwrap(), 0);
        assert!(
            group_id("no-such-group-cloak")
                .unwrap_err()
                .contains("no group")
        );
        assert!(find_user("a\0b").is_err());
    }
    use std::os::unix::fs::PermissionsExt;

    fn temp(name: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("cloak-folders-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        d
    }

    fn mode(p: &Path) -> u32 {
        std::fs::metadata(p).unwrap().permissions().mode() & 0o7777
    }

    #[test]
    fn makes_and_tightens_a_private_folder() {
        let d = temp("make");
        let cache = d.join("a/cache");
        private_dir(&cache).unwrap();
        assert_eq!(mode(&cache), 0o700);
        std::fs::set_permissions(&cache, std::fs::Permissions::from_mode(0o755)).unwrap();
        private_dir(&cache).unwrap();
        assert_eq!(mode(&cache), 0o700);
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn refuses_links_and_open_parents() {
        let d = temp("refuse");
        std::fs::create_dir_all(d.join("real")).unwrap();
        std::os::unix::fs::symlink(d.join("real"), d.join("link")).unwrap();
        assert!(private_dir(&d.join("link")).is_err());
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o777)).unwrap();
        let err = private_dir(&d.join("cache")).unwrap_err();
        assert!(err.contains("other users"), "{err}");
        assert!(!d.join("cache").exists());
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn copies_the_program_where_only_its_owner_can_change_it() {
        let d = temp("program");
        std::fs::create_dir_all(&d).unwrap();
        let exe = d.join("cloak");
        std::fs::write(&exe, b"program").unwrap();
        std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(0o777)).unwrap();
        let dir = d.join("libexec/cloak");
        let copy = install_program(&exe, &dir).unwrap();
        assert_eq!(copy, dir.join("cloak"));
        assert_eq!(std::fs::read(&copy).unwrap(), b"program");
        assert_eq!(mode(&copy), 0o755);
        assert_eq!(mode(&dir), 0o755);
        // Again (an upgrade): replaced.
        std::fs::write(&exe, b"newer").unwrap();
        install_program(&exe, &dir).unwrap();
        assert_eq!(std::fs::read(&copy).unwrap(), b"newer");
        // The copy itself is already installed.
        assert_eq!(install_program(&copy, &dir).unwrap(), copy);
        // Refused below a folder others can change.
        std::fs::set_permissions(d.join("libexec"), std::fs::Permissions::from_mode(0o777))
            .unwrap();
        let err = install_program(&exe, &dir).unwrap_err();
        assert!(err.contains("other users"), "{err}");
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn private_files_are_new_and_unreadable_by_others() {
        let d = temp("private-file");
        std::fs::create_dir_all(&d).unwrap();
        let f = d.join("log");
        std::fs::write(&f, b"old").unwrap();
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o644)).unwrap();
        drop(private_file(&f, None).unwrap());
        assert_eq!(mode(&f), 0o600);
        assert_eq!(std::fs::read(&f).unwrap(), b"");
        write_private(&d.join("state.json"), b"{}", None).unwrap();
        assert_eq!(mode(&d.join("state.json")), 0o600);
        assert!(private_file(&f, Some("no-such-group-here")).is_err());
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn refuses_someone_elses_folder() {
        if unsafe { libc::geteuid() } == 0 {
            return;
        }
        // Owned by root, not us.
        let err = private_dir(Path::new("/usr")).unwrap_err();
        assert!(err.contains("another user"), "{err}");
    }
}
