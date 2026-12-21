//! The sandboxed desktop (Linux): a virtual X display of its own, and
//! its apps in cloak code's full sandbox.
//!
//! - The display: Xvfb (or Xephyr) on a free number, its own random
//!   cookie, no TCP ([`cloak_computer::virt`]).
//! - The apps: started in the session's sandbox kind with a policy of
//!   their own: a throwaway folder the only writable one (the browser's
//!   profile), your home replaced by an empty one, the display's socket
//!   and cookie the only window system they can reach (never your
//!   Wayland or X11 session), and the network only to a proxy of their
//!   own. That proxy takes connections from the sandbox's socket without
//!   a login (a browser with a window would ask for one) and decides them
//!   by the session's egress policy, over the VPN or Tor, logged as
//!   `computer`.
//! - Only the full sandbox (namespaces) can hold the network to that
//!   socket: elsewhere it doesn't start, saying why.

use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;

use cloak_computer::virt::{self, Server, VirtualDisplay};
use cloak_computer::{Kind as ScreenKind, Screen};

use super::Settings;
use crate::external::{Proc, own_group};
use crate::net::Network;
use crate::proxy::{self, Done, Record, Route};
use crate::sandbox::devices::{Allow, Group};
use crate::sandbox::{Level, Net, OwnDisplay, Policy, Sandbox};

/// A running sandboxed desktop: stopped (its apps, then its display,
/// then its folders) when dropped.
pub struct Desktop {
    _apps: Vec<Proc>,
    _proxy: Arc<proxy::Proxy>,
    _display: VirtualDisplay,
    folder: PathBuf,
}

impl Drop for Desktop {
    fn drop(&mut self) {
        crate::sandbox::remove_tree(&self.folder);
    }
}

/// The session's egress, logged as the computer's.
struct AsComputer(Arc<dyn proxy::Egress>);

impl proxy::Egress for AsComputer {
    fn approve<'a>(&'a self, host: &'a str, port: u16) -> proxy::Approval<'a> {
        self.0.approve(host, port)
    }
    fn open(&self, host: &str, port: u16, route: &Route) -> Result<Done, String> {
        self.0.open(host, port, route)
    }
    fn record(&self, record: Record) {
        self.0.record(record)
    }
    fn who(&self) -> String {
        "computer".into()
    }
    fn isolation(&self) -> Option<String> {
        // Its own circuit or stream, apart from the commands'.
        Some("cloak-code computer".into())
    }
}

/// Why the desktop can't start in this sandbox, if it can't.
pub fn refusal(level: &Level) -> Option<String> {
    match level {
        Level::Full => None,
        Level::Restricted(why) => Some(format!(
            "the sandboxed desktop needs the full sandbox (namespaces), so that its apps' \
             network reaches only cloak's proxy, and this one is restricted ({why}); use the \
             browser-only sandbox (`--computer browser`)"
        )),
        Level::Off(why) => Some(format!(
            "the sandboxed desktop runs only in cloak code's sandbox, which is off ({why}); \
             use the browser-only sandbox (`--computer browser`)"
        )),
        _ => Some("the sandboxed desktop runs only in the full Linux sandbox".into()),
    }
}

/// The browser's command line on the desktop: cloak's private flags
/// (the proxy, no lookups of its own, nothing in the background), with a
/// window the display's size, and no debugging port.
pub fn browser_argv(
    program: &Path,
    profile: &Path,
    proxy_port: u16,
    size: (u32, u32),
) -> Vec<String> {
    let mut argv = vec![program.to_string_lossy().into_owned()];
    argv.extend(
        crate::browser::launch::args(profile, proxy_port, true, true)
            .into_iter()
            .filter(|a| {
                a != "--headless=new"
                    && a != "--remote-debugging-pipe"
                    && !a.starts_with("--window-size=")
                    && a != "about:blank"
            }),
    );
    argv.extend([
        format!("--window-size={},{}", size.0, size.1),
        "--window-position=0,0".into(),
        "--disable-gpu".into(),
        "--test-type".into(),
        "--new-window".into(),
        "about:blank".into(),
    ]);
    argv
}

fn folder(runtime: &Path) -> Result<PathBuf, String> {
    use std::os::unix::fs::DirBuilderExt;
    let f = runtime.join(format!("computer-{:016x}", rand::random::<u64>()));
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&f)
        .map_err(|e| format!("{}: {e}", f.display()))?;
    Ok(f)
}

/// Starts the desktop: its display, its proxy, its apps.
pub async fn start(
    settings: &Settings,
    network: Arc<Network>,
    egress: Arc<dyn proxy::Egress>,
    runtime: &Path,
    session: &Sandbox,
) -> Result<(Desktop, Arc<dyn Screen>), String> {
    if let Some(why) = refusal(session.level()) {
        return Err(why);
    }
    let preferred = match settings.server.as_deref() {
        Some(s) => Some(
            Server::parse(s)
                .ok_or_else(|| format!("[computer] server = \"{s}\": it's `xvfb` or `xephyr`"))?,
        ),
        None => None,
    };
    let found = virt::find(preferred, None)?;
    let folder = folder(runtime)?;
    let size = settings.size;
    let display_dir = folder.join("display");
    let display = tokio::task::spawn_blocking({
        let found = found.clone();
        move || VirtualDisplay::start(&found, size, &display_dir)
    })
    .await
    .map_err(|e| e.to_string())??;
    let proxy = Arc::new(
        proxy::start_open(network, Arc::new(AsComputer(egress)), &folder.join("proxy"))
            .await
            .map_err(|e| format!("starting the desktop's proxy: {e}"))?,
    );
    let profile = folder.join("profile");
    std::fs::create_dir_all(&profile).map_err(|e| format!("{}: {e}", profile.display()))?;
    let mut policy = Policy::new(
        &profile,
        Vec::new(),
        Net::Proxy {
            port: proxy.port,
            socket: proxy.socket.clone(),
            auth: proxy.auth.clone(),
        },
    );
    policy.devices = vec![Allow::Group(Group::Display)];
    policy.display = Some(OwnDisplay {
        display: display.display(),
        xauthority: display.auth_file(),
    });
    let mut apps = Vec::new();
    for app in &settings.apps {
        let mut p = policy.clone();
        let argv = if app == "browser" {
            let program = crate::browser::launch::find(settings.browser.as_deref())?;
            crate::browser::launch::prepare_profile(&profile)?;
            p.home_readable
                .extend(crate::external::program_dirs(&program));
            if let Ok(real) = std::fs::canonicalize(&program)
                && let Some(dir) = real.parent().and_then(Path::parent)
            {
                p.home_readable.push(dir.to_path_buf());
            }
            Some(browser_argv(&program, &profile, proxy.port, size))
        } else {
            None
        };
        let sandbox = session.for_policy(p);
        let mut cmd = match argv {
            Some(argv) => sandbox.command_argv(&argv, &profile, &[])?,
            None => sandbox.command(app, &profile, &[])?,
        };
        cmd.stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true);
        own_group(&mut cmd);
        let child = sandbox
            .spawn(&mut cmd)
            .map_err(|e| format!("starting {app} on the desktop: {e}"))?;
        apps.push(Proc::new(child));
    }
    let screen = tokio::task::spawn_blocking({
        let cookie = display.cookie().clone();
        let display = display.display();
        move || {
            cloak_computer::x11::X11Screen::connect(
                &display,
                Some(&cookie),
                ScreenKind::Sandbox,
                &format!("a sandboxed desktop ({} {display})", found.server.program()),
            )
        }
    })
    .await
    .map_err(|e| e.to_string())??;
    // Give the apps a moment to show their windows.
    tokio::time::sleep(std::time::Duration::from_millis(800)).await;
    Ok((
        Desktop {
            _apps: apps,
            _proxy: proxy,
            _display: display,
            folder,
        },
        Arc::new(screen),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_browser_has_a_window_and_no_debugging_port() {
        let a = browser_argv(
            Path::new("/usr/bin/chromium"),
            Path::new("/p"),
            4242,
            (1280, 800),
        );
        let s = a.join(" ");
        assert!(!s.contains("--headless"), "{s}");
        assert!(!s.contains("remote-debugging"), "{s}");
        assert!(s.contains("--window-size=1280,800"));
        assert!(s.contains("--proxy-server=http://127.0.0.1:4242"));
        assert!(s.contains("--host-resolver-rules=MAP * ~NOTFOUND"));
        assert!(s.contains("--disable-quic"));
        assert_eq!(a.last().unwrap(), "about:blank");
        assert_eq!(
            a.iter().filter(|x| x.starts_with("--window-size")).count(),
            1
        );
    }

    #[test]
    fn only_the_full_sandbox() {
        assert!(refusal(&Level::Full).is_none());
        let r = refusal(&Level::Restricted("no user namespaces".into())).unwrap();
        assert!(r.contains("--computer browser") && r.contains("no user namespaces"));
        assert!(refusal(&Level::Off("--no-sandbox".into())).is_some());
    }
}
