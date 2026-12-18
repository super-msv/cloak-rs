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
    for parent in dir.ancestors().skip(1) {
        let Ok(m) = std::fs::metadata(parent) else {
            continue;
        };
        let mode = m.mode();
        let trusted = m.uid() == 0 || m.uid() == me || outside_namespace(m.uid());
        if !trusted || (mode & 0o022 != 0 && mode & 0o1000 == 0) {
            return Err(format!(
                "{shown}: {} can be changed by other users; choose another block.cache_dir",
                parent.display()
            ));
        }
    }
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
pub use windows::{READABLE, program_files, secure_program_data, secure_tree};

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
        // SAFETY: `owner` is a valid SID inside `sd`.
        let ok = unsafe {
            IsWellKnownSid(owner, WinLocalSystemSid) != 0
                || IsWellKnownSid(owner, WinBuiltinAdministratorsSid) != 0
        } || an_administrator(owner);
        // SAFETY: allocated by GetNamedSecurityInfoW.
        unsafe { LocalFree(sd) };
        Ok(ok)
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
    fn refuses_someone_elses_folder() {
        if unsafe { libc::geteuid() } == 0 {
            return;
        }
        // Owned by root, not us.
        let err = private_dir(Path::new("/usr")).unwrap_err();
        assert!(err.contains("another user"), "{err}");
    }
}
