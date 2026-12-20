//! A stand-in for the system, for simulation tests (feature `sim`, Linux):
//! once one is installed, the system layer's commands (`ip`, `nft`,
//! `resolvectl`, `mount`...) and its reads and writes of system files
//! (`/proc`, `/etc/resolv.conf`) go to it instead.

use std::io;
use std::sync::{Arc, Mutex};

/// The system, as the system layer sees it.
pub trait System: Send + Sync {
    /// Runs `program` with `args` (and `input` on its standard input);
    /// what it printed, or its error.
    fn run(&self, program: &str, args: &[&str], input: Option<&str>) -> io::Result<String>;
    /// A system file's text, if it's there.
    fn read(&self, path: &str) -> Option<String>;
    /// Writes a system file.
    fn write(&self, path: &str, text: &str) -> io::Result<()>;
    /// Whether a system path exists.
    fn exists(&self, path: &str) -> bool;
}

static CURRENT: Mutex<Option<Arc<dyn System>>> = Mutex::new(None);

/// Sends the system layer to `system` from now on (`None`: the real one).
pub fn install(system: Option<Arc<dyn System>>) {
    *CURRENT.lock().unwrap() = system;
}

pub(super) fn current() -> Option<Arc<dyn System>> {
    CURRENT.lock().unwrap().clone()
}
