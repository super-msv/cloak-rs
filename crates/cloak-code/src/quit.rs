//! Being asked to stop: SIGTERM or SIGHUP (on Windows, the console window
//! closing, logging off or shutting down). A turn that's running stops
//! the way Esc stops it, so what it did is saved; then the session saves
//! and leaves as it does at its end. If that takes longer than [`GRACE`],
//! the process ends anyway (the turn's steps were saved as they came).
//!
//! The terminal UI, `-p` and background sessions' hosts each start the
//! watch ([`watch`]); a turn stops itself when the signal comes
//! ([`quitting`]).

use std::sync::Once;
use std::sync::atomic::{AtomicI32, Ordering};
use std::time::Duration;

/// The signal that asked us to stop (0: none).
static QUIT: AtomicI32 = AtomicI32::new(0);
static NOTE: tokio::sync::Notify = tokio::sync::Notify::const_new();
static WATCH: Once = Once::new();

/// How long the session has, once asked to stop, to save and leave by
/// itself before the process ends anyway.
pub const GRACE: Duration = Duration::from_secs(3);

/// SIGHUP's number (the terminal went away; on Windows, its window
/// closed).
pub const HUP: i32 = 1;
/// SIGTERM's number (asked to stop; on Windows, logging off or shutting
/// down).
pub const TERM: i32 = 15;

/// The signal that asked the session to stop, if one did: the exit code
/// is 128 plus it.
pub fn signal() -> Option<i32> {
    Some(QUIT.load(Ordering::SeqCst)).filter(|&s| s != 0)
}

/// Asks the session to stop as signal `sig` would: what the watch does
/// when one comes.
pub fn ask(sig: i32) {
    QUIT.store(sig, Ordering::SeqCst);
    NOTE.notify_waiters();
}

/// Returns once the session has been asked to stop.
pub async fn quitting() {
    loop {
        let n = NOTE.notified();
        if signal().is_some() {
            return;
        }
        n.await;
    }
}

/// Starts watching for the signals (once per process; needs a tokio
/// runtime): when one comes, [`quitting`] returns; when [`GRACE`] has
/// passed, or a second one comes, `before_exit` runs (put the terminal
/// back) and the process ends with 128 plus the signal.
pub fn watch(before_exit: fn()) {
    if tokio::runtime::Handle::try_current().is_err() {
        return;
    }
    WATCH.call_once(|| watch_now(before_exit));
}

#[cfg(unix)]
fn watch_now(before_exit: fn()) {
    use tokio::signal::unix::{SignalKind, signal};
    let (Ok(mut term), Ok(mut hup)) = (
        signal(SignalKind::terminate()),
        signal(SignalKind::hangup()),
    ) else {
        return;
    };
    tokio::spawn(async move {
        let sig = tokio::select! {
            _ = term.recv() => TERM,
            _ = hup.recv() => HUP,
        };
        ask(sig);
        // A second one ends it at once.
        tokio::select! {
            _ = tokio::time::sleep(GRACE) => {}
            _ = term.recv() => {}
            _ = hup.recv() => {}
        }
        end(before_exit, sig);
    });
}

#[cfg(windows)]
fn watch_now(before_exit: fn()) {
    use tokio::signal::windows::{ctrl_close, ctrl_logoff, ctrl_shutdown};
    let (Ok(mut close), Ok(mut logoff), Ok(mut shutdown)) =
        (ctrl_close(), ctrl_logoff(), ctrl_shutdown())
    else {
        return;
    };
    tokio::spawn(async move {
        let sig = tokio::select! {
            _ = close.recv() => HUP,
            _ = logoff.recv() => TERM,
            _ = shutdown.recv() => TERM,
        };
        ask(sig);
        // Windows ends the process itself a few seconds after these.
        tokio::time::sleep(GRACE).await;
        end(before_exit, sig);
    });
}

#[cfg(not(any(unix, windows)))]
fn watch_now(_before_exit: fn()) {}

#[cfg(any(unix, windows))]
fn end(before_exit: fn(), sig: i32) -> ! {
    before_exit();
    crate::leftovers::clean_up();
    std::process::exit(128 + sig);
}
