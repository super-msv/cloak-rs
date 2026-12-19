//! Keeping what's in memory (vault keys, decrypted sessions and messages)
//! out of crash dumps.
//!
//! [`no_core_dumps`], first thing in each of cloak's programs, sets the
//! process's core size limit to 0:
//!
//! - **Linux**: no core file, and systemd-coredump keeps nothing (it
//!   honours the limit). The process stays "dumpable" (`PR_SET_DUMPABLE`
//!   is left alone): a process that isn't can't write its own
//!   `/proc/self/uid_map`, which `cloak run` and the sandbox need to set
//!   up their namespaces.
//! - **macOS and other Unix**: no core file; ReportCrash still writes a
//!   crash report, with the stack but not the memory.
//! - **Windows**: nothing; Windows Error Reporting may keep a minidump if
//!   it's set up to (`LocalDumps`).
//!
//! `CLOAK_CORE_DUMPS=1` leaves dumps as the system has them, to debug a
//! crash. Programs it starts inherit the limit (the soft one is 0; they
//! may raise it).

/// Turns crash dumps off for this process: see the [module](self).
///
/// ```
/// cloak_reqwest::crash::no_core_dumps();
/// # #[cfg(unix)]
/// assert!(cloak_reqwest::crash::core_dumps_off());
/// ```
pub fn no_core_dumps() {
    if std::env::var_os("CLOAK_CORE_DUMPS").is_some_and(|v| v == "1") {
        return;
    }
    off();
}

#[cfg(not(unix))]
fn off() {}

#[cfg(unix)]
fn off() {
    // SAFETY: plain syscalls on this process, with valid pointers.
    unsafe {
        let mut r = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        if libc::getrlimit(libc::RLIMIT_CORE, &mut r) == 0 {
            r.rlim_cur = 0;
            libc::setrlimit(libc::RLIMIT_CORE, &r);
        }
    }
}

/// Whether this process writes no core file (Unix: its core size limit is
/// 0).
#[cfg(unix)]
pub fn core_dumps_off() -> bool {
    let mut r = libc::rlimit {
        rlim_cur: 1,
        rlim_max: 1,
    };
    // SAFETY: a valid pointer to an rlimit.
    unsafe { libc::getrlimit(libc::RLIMIT_CORE, &mut r) == 0 && r.rlim_cur == 0 }
}
